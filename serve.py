"""Supervise the planner server and restart it after atomic catalogue refreshes."""
import subprocess
import sys
from pathlib import Path


def main():
    args = sys.argv[1:] or ["8000", "--dataset", "real", "--no-browser"]
    command = [sys.executable, "-u", str(Path(__file__).with_name("server.py")), *args, "--reload-on-refresh"]
    while True:
        child = subprocess.Popen(command)
        try:
            code = child.wait()
        except KeyboardInterrupt:
            child.terminate()
            child.wait()
            return 0
        if code != 75:
            return code
        print("Catalogue refreshed; restarting the planner server.", flush=True)


if __name__ == "__main__":
    sys.exit(main())
