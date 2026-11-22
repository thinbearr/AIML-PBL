"""Encode every CVE description of the real dataset with a cybersecurity BERT.

Model: CySecBERT (markusbayer/CySecBERT; Bayer et al. 2022, arXiv 2212.02974): BERT-base, 109.5M parameters,
further pretrained on cybersecurity text. Each description becomes one 768-dimensional vector: the mean of the
encoder's last hidden states over its tokens (mean pooling). The vectors are features for src/model.py.

Outputs (data/processed/real/):
  desc_embeddings.npy       float16 [n_cves, 768], rows in the order of data/raw/cves_real.parquet
  desc_embedding_ids.npy    the matching CVE ids
  text_encoder/             the encoder and tokenizer (save_pretrained), so new CVEs can be scored offline

Resumable: chunks are cached in data/processed/real/emb_chunks/ and skipped on re-run.
Usage:  python src/text_embed.py            (uses an NVIDIA GPU when the CUDA build of PyTorch is installed;
                                             CPU works too, ~2 h; set EMBED_LIMIT=2000 for a quick benchmark)
"""
import hashlib
import sqlite3
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import dataset  # noqa: E402

MODEL_ID = "markusbayer/CySecBERT"
# 128 tokens cover 88% of descriptions completely (median 60); longer ones keep their first 128 tokens, where the
# weakness type and product are named. 256 was 1.3x slower on this CPU for little extra text.
MAX_TOKENS, BATCH, CHUNK = 128, 64, 4096


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def encode(texts, tok, enc, torch, device="cpu"):
    """Mean-pooled last hidden states for a list of strings (sorted by length for cheap padding).
    Runs in full float32 on CPU or GPU, so chunks computed on either device are interchangeable."""
    order = np.argsort([len(t) for t in texts], kind="stable")
    out = np.zeros((len(texts), enc.config.hidden_size), np.float32)
    with torch.inference_mode():
        for i in range(0, len(texts), BATCH):
            idx = order[i:i + BATCH]
            batch = tok([texts[k] for k in idx], padding=True, truncation=True, max_length=MAX_TOKENS,
                        return_tensors="pt").to(device)
            hidden = enc(**batch).last_hidden_state
            mask = batch["attention_mask"].unsqueeze(-1).to(hidden.dtype)
            out[idx] = ((hidden * mask).sum(1) / mask.sum(1).clamp(min=1)).float().cpu().numpy()
    return out


def cached_vectors(descriptions, ds):
    """Store vectors by text content. A corrected description is embedded on its next refresh."""
    texts = descriptions.fillna("").astype(str).tolist()
    keys = [hashlib.sha256(t.encode()).digest() for t in texts]
    needed = dict(zip(keys, texts))
    folder = ds.proc / "emb_chunks"
    folder.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(folder / "cysecbert128.sqlite3")
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS vectors (hash BLOB PRIMARY KEY, vector BLOB NOT NULL)")
        stored = {}
        for key, vector in conn.execute("SELECT hash, vector FROM vectors"):
            if key in needed:
                stored[key] = vector
        missing = [key for key in needed if key not in stored]
        if missing:
            import torch
            from transformers import AutoModel, AutoTokenizer
            source = ds.proc / "text_encoder"
            origin = source if source.exists() else MODEL_ID
            tok = AutoTokenizer.from_pretrained(origin)
            device = "cuda" if torch.cuda.is_available() else "cpu"
            enc = AutoModel.from_pretrained(origin).eval().to(device)
            if not source.exists():
                enc.save_pretrained(source)
                tok.save_pretrained(source)
            for start in range(0, len(missing), CHUNK):
                chunk = missing[start:start + CHUNK]
                arr = encode([needed[key] for key in chunk], tok, enc, torch, device)
                batch = [(key, vector.astype(np.float16).tobytes()) for key, vector in zip(chunk, arr)]
                with conn:
                    conn.executemany("INSERT OR IGNORE INTO vectors VALUES (?, ?)", batch)
                stored.update(batch)
                log(f"embedded {start + len(chunk)}/{len(missing)} new descriptions on {device}")
        return np.stack([np.frombuffer(stored[key], np.float16) for key in keys])
    finally:
        conn.close()


def main(name="real"):
    from publication import predictors
    ds = dataset(name)
    df = predictors(pd.read_parquet(ds.raw))
    limit = int(os.environ.get("EMBED_LIMIT", "0"))
    if limit:
        import torch
        from transformers import AutoModel, AutoTokenizer
        source = ds.proc / "text_encoder"
        origin = source if source.exists() else MODEL_ID
        device = "cuda" if torch.cuda.is_available() else "cpu"
        vectors = encode(df.description.head(limit).fillna("").tolist(), AutoTokenizer.from_pretrained(origin),
                         AutoModel.from_pretrained(origin).eval().to(device), torch, device)
        log(f"Benchmark encoded {len(vectors)} descriptions on {device}")
        return
    final, final_ids = ds.proc / "desc_embeddings.npy", ds.proc / "desc_embedding_ids.npy"
    ids = df.cve_id.to_numpy().astype(str)
    digest = hashlib.sha256("\n".join(df.description.fillna("")).encode()).hexdigest()
    fingerprint = ds.proc / "desc_embeddings.sha256"
    if (final.exists() and final_ids.exists() and np.array_equal(np.load(final_ids), ids)
            and fingerprint.exists() and fingerprint.read_text() == digest):
        log(f"study embeddings available for {len(df):,} CVEs")
        return
    vectors = cached_vectors(df.description, dataset("real"))
    np.save(final, vectors)
    np.save(final_ids, ids)
    fingerprint.write_text(digest)


if __name__ == "__main__":
    main()
