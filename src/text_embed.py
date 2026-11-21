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


def main():
    import torch
    from transformers import AutoModel, AutoTokenizer
    torch.set_num_threads(os.cpu_count() or 4)
    ds = dataset("real")
    df = pd.read_parquet(ds.raw, columns=["cve_id", "description"])
    limit = int(os.environ.get("EMBED_LIMIT", "0"))
    if limit:
        df = df.head(limit)
    final, final_ids = ds.proc / "desc_embeddings.npy", ds.proc / "desc_embedding_ids.npy"
    if not limit and final.exists() and final_ids.exists() and (ds.proc / "text_encoder").exists()             and np.array_equal(np.load(final_ids), df["cve_id"].to_numpy().astype(str)):
        log(f"description embeddings are up to date ({len(df):,} CVEs); nothing to do")
        return
    texts = df["description"].fillna("").astype(str).tolist()
    chunk_dir = ds.proc / "emb_chunks"
    chunk_dir.mkdir(parents=True, exist_ok=True)

    log(f"loading {MODEL_ID}")
    tok = AutoTokenizer.from_pretrained(MODEL_ID)
    device = "cuda" if torch.cuda.is_available() else "cpu"   # an NVIDIA GPU needs the CUDA build of PyTorch
    enc = AutoModel.from_pretrained(MODEL_ID).eval().to(device)
    n_params = sum(p.numel() for p in enc.parameters())
    where = torch.cuda.get_device_name(0) if device == "cuda" else f"CPU, {torch.get_num_threads()} threads"
    log(f"encoder ready: {n_params / 1e6:.1f}M parameters on {where}")

    n_chunks = (len(texts) + CHUNK - 1) // CHUNK
    t0, done = time.time(), 0
    for c in range(n_chunks):
        f = chunk_dir / f"chunk_{c:04d}_{CHUNK}.npy"
        if f.exists() and not limit:
            continue
        part = encode(texts[c * CHUNK:(c + 1) * CHUNK], tok, enc, torch, device)
        if not limit:
            np.save(f, part.astype(np.float16))
        done += len(part)
        rate = done / (time.time() - t0)
        left = sum(1 for k in range(c + 1, n_chunks) if not (chunk_dir / f"chunk_{k:04d}_{CHUNK}.npy").exists())
        log(f"chunk {c + 1}/{n_chunks}: {rate:.0f} descriptions/s, ~{left * CHUNK / max(rate, 1e-9) / 60:.0f} min left")
    if limit:
        log(f"benchmark only (EMBED_LIMIT={limit}); nothing saved")
        return

    emb = np.concatenate([np.load(chunk_dir / f"chunk_{c:04d}_{CHUNK}.npy") for c in range(n_chunks)])
    assert len(emb) == len(df)
    np.save(final, emb)
    np.save(final_ids, df["cve_id"].to_numpy().astype(str))
    out = ds.proc / "text_encoder"
    enc.save_pretrained(out)
    tok.save_pretrained(out)
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file()) / 1e6
    log(f"saved {emb.shape} embeddings ({emb.nbytes / 1e6:.0f} MB) and the encoder ({size:.0f} MB) to {ds.proc}")


if __name__ == "__main__":
    main()
