"""One-command pipeline.

  python run_pipeline.py                    synthetic study (generate data, train, simulate, backtest)
  python run_pipeline.py --dataset real     real study: build from the NVD/KEV/EPSS downloads, then train,
                                            simulate and backtest into data/processed/real and results/real
  python run_pipeline.py --dataset real --download   also run src/ingest_real.py first (resumable, slow)

Then serve with:  python server.py            (or set TRIAGE_DATASET=real / pass --dataset real)
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
import model, simulate, evaluate  # noqa: E402

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--dataset", choices=("synthetic", "real"), default="synthetic")
parser.add_argument("--download", action="store_true", help="download NVD/KEV/EPSS before building (real only)")
args = parser.parse_args()

if args.dataset == "real":
    import build_real
    import text_embed
    from common import load_config
    steps = [("build real data", build_real.main)]
    if load_config("real")["model"].get("text_embeddings"):
        steps.append(("CySecBERT description embeddings", text_embed.main))   # skipped when up to date
    if args.download:
        import runpy
        steps.insert(0, ("download", lambda: runpy.run_path(str(Path(__file__).parent / "src/ingest_real.py"),
                                                           run_name="__main__")))
else:
    import data_synth
    steps = [("synthetic data", data_synth.main)]
steps += [("model", lambda: model.main(args.dataset)), ("simulate", lambda: simulate.main(args.dataset)),
          ("evaluate", lambda: evaluate.main(args.dataset))]

if args.dataset == "real":
    from common import dataset
    from refresh import rescore
    ds = dataset("real")
    if args.download or (build_real.REAL / "nvd/cursor.json").exists():
        steps.append(("score post-study CVEs with the rebuilt planner", rescore))

for k, (name, fn) in enumerate(steps, 1):
    t = time.time()
    print(f"\n=== {k}/{len(steps)} {name} ({args.dataset}) ===")
    fn()
    print(f"({time.time() - t:.1f}s)")
