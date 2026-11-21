"""Bounded background execution for slow optimizer runs.

SolverPool  runs ILP / NSGA-II in a fixed number of worker processes, so concurrent users cannot start more CPU-bound
            solves than there are workers. Waiting callers are capped too; past the cap the server answers 503.
Jobs        asynchronous requests (POST /api/jobs, then poll GET /api/jobs?id=...), stored in SQLite so results
            survive a restart; results are kept for `ttl` seconds after they finish.
"""
import json
import multiprocessing
import os
import sys
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from uuid import uuid4


def watch_parent(pid):
    """Worker initializer: exit when the server process dies. Without this, a killed server (Ctrl+Break, task
    manager, a crash) leaves its solver workers running on Windows, holding the console and pipes open."""
    def wait():
        if sys.platform == "win32":
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x00100000, False, pid)     # SYNCHRONIZE
            if handle:
                kernel32.WaitForSingleObject(handle, 0xFFFFFFFF)      # INFINITE
        else:
            while os.getppid() == pid:
                time.sleep(1)
        os._exit(0)

    threading.Thread(target=wait, daemon=True, name="watch-parent").start()


class Busy(Exception):
    """Too much queued work; the client should retry later (HTTP 503)."""


class SolverPool:
    def __init__(self, workers, max_waiting=None, wait_seconds=60):
        self.workers = workers
        self.lock = threading.Lock()
        self.executor = self._start() if workers else None
        self.slots = threading.BoundedSemaphore(max_waiting or max(4, workers * 4))
        self.wait_seconds = wait_seconds

    def _start(self):
        return ProcessPoolExecutor(self.workers, mp_context=multiprocessing.get_context("spawn"),
                                   initializer=watch_parent, initargs=(os.getpid(),))

    def run(self, fn, *args):
        if self.executor is None:           # workers=0: run in the request thread (tests, single-user)
            return fn(*args)
        if not self.slots.acquire(timeout=self.wait_seconds):
            raise Busy("The optimizer queue is full. Try again shortly.")
        try:
            for attempt in (1, 2):
                executor = self.executor
                try:
                    return executor.submit(fn, *args).result()
                except BrokenProcessPool:   # a worker died (e.g. out of memory): restart the pool once
                    with self.lock:
                        if self.executor is executor:
                            self.executor = self._start()
                    if attempt == 2:
                        raise
        finally:
            self.slots.release()

    def shutdown(self):
        if self.executor:
            self.executor.shutdown(cancel_futures=True)


class Jobs:
    """Asynchronous optimizer jobs, persisted in the inventory database so results survive a restart.
    Jobs still queued or running when the server stopped are marked failed on the next start."""

    COLUMNS = ("id", "owner", "kind", "status", "created", "started", "finished", "error", "result")

    def __init__(self, store, threads=4, max_active=16, ttl=900):
        self.store, self.ttl, self.max_active = store, ttl, max_active
        self.pool = ThreadPoolExecutor(threads, thread_name_prefix="job")
        self.lock = threading.Lock()
        with store.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
                created REAL NOT NULL, started REAL, finished REAL, error TEXT, result TEXT)""")
            db.execute("UPDATE jobs SET status = 'failed', finished = ?, error = 'The server restarted before this "
                       "job finished. Start it again.' WHERE status IN ('queued', 'running')", (time.time(),))

    def _update(self, jid, **fields):
        with self.store.connect() as db:
            db.execute(f"UPDATE jobs SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?", (*fields.values(), jid))

    def submit(self, owner, kind, fn, describe_error):
        now = time.time()
        with self.lock, self.store.connect() as db:
            db.execute("DELETE FROM jobs WHERE finished IS NOT NULL AND finished < ?", (now - self.ttl,))
            active = db.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued', 'running')").fetchone()[0]
            if active >= self.max_active:
                raise Busy("Too many optimizer jobs are running. Try again shortly.")
            jid = uuid4().hex
            db.execute("INSERT INTO jobs (id, owner, kind, status, created) VALUES (?, ?, ?, 'queued', ?)",
                       (jid, owner, kind, now))

        def run():
            self._update(jid, status="running", started=time.time())
            try:
                result = json.dumps(fn(), allow_nan=False)
            except Exception as exc:  # noqa: BLE001 - reported to the client through the job status
                self._update(jid, status="failed", error=describe_error(exc), finished=time.time())
            else:
                self._update(jid, status="done", result=result, finished=time.time())

        self.pool.submit(run)
        return {"id": jid, "kind": kind, "status": "queued", "created": now}

    def get(self, owner, jid):
        with self.store.connect() as db:
            row = db.execute(f"SELECT {', '.join(self.COLUMNS)} FROM jobs WHERE id = ? AND owner = ?",
                             (jid, owner)).fetchone()
        if row is None:
            raise KeyError(jid)
        job = {k: v for k, v in zip(self.COLUMNS, row) if v is not None and k != "owner"}
        if "result" in job:
            job["result"] = json.loads(job["result"])
        return job
