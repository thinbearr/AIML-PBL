# CLAUDE.md — orientation for AI assistants on this repository

Read **README.md → "Project context (read this first)"** before changing anything. It explains the problem, what is
live, every design decision and why, all results, what failed, and the open decisions.

## In one paragraph
Exploit-aware vulnerability prioritization (RVCE IS353IA project). Models predict P(CVE enters CISA KEV within 365 days)
from publication-time features; patches are scored as criticality × exposure × P(at least one of their CVEs is
exploited); ILP / Greedy / NSGA-II pick patches under an hour budget. A Python stdlib HTTP server (`server.py`) serves
the JSON API and the vanilla-JS site (`web/`). Two studies: `real` (NVD + KEV + EPSS, the main one) and `synthetic`.

## Commands
- Run the site: `start.bat` (Windows) or `python server.py 8000 --dataset real` → http://127.0.0.1:8000
- Tests (start real servers on free ports; real-study checks require hydrated LFS artifacts): `python -m unittest discover -s tests`
- Browser tests: `tests/test_browser.py` (Playwright, uses installed Chrome/Edge) needs `pip install -r requirements-browser.txt` and skips without it. CI sets `REQUIRE_BROWSER_TESTS=1`.
- CI: `.github/workflows/tests.yml` runs the tests with only the synthetic LFS files (real-study tests skip there).
- Rebuild the real study: `python run_pipeline.py --dataset real` (downloads, embeddings and the raw NVD cache are
  reused when present; a full model + backtest run takes ~15 min on CPU)
- Synthetic study: `python run_pipeline.py`
- Rerun exposure/effort sensitivity: `python src/evaluate.py --dataset real --sensitivity-only`.
- Rerun the hand-picked planner constants check (batching share, HA share, hop attenuation, mitigation strength): `python src/evaluate.py --dataset real --constants-only` → `results/real/constants_sensitivity.csv`.
- Rerun only the attack-path experiment (after changing `build_ext`/`ext_risk`): `python src/evaluate.py --dataset real --extended-only` (and `--dataset synthetic`).
- Compare pooled vs recent-year EPSS calibration: `python src/validation.py --calibration`.
- Report-only Day-0 value checks (CVEs without early EPSS; true-vendor upper bound): `python src/day0_value.py` → `results/real/day0_value.json`.
- Team password resets: `POST /api/workspaces/members/reset-password` requires an owner. Admin fallback: `python manage.py set-password USER`.
- Refresh live scores: `python src/refresh.py`; `python serve.py 8000 --dataset real --no-browser` reloads automatically. `--retrain` rebuilds the fixed study first.
- Re-download data: `python src/ingest_real.py` (NVD API key in the git-ignored `.env` as `NVD_API_KEY=...`)
- CySecBERT embeddings: `python src/text_embed.py`; needs `pip install -r requirements-text.txt`; uses an NVIDIA GPU
  if the CUDA build of PyTorch is installed (~12 min on a GTX 1660 Ti, ~2 h on CPU)

## Environment
- Python 3.12; pinned versions in `requirements.txt` (scikit-learn 1.5.1 is required to load the stored models;
  xgboost is required because `model.joblib` contains XGBoost models).
- Large files (`*.joblib`, `*.parquet`, `*.npy`, `*.safetensors` under `data/`) are in **Git LFS**. If a model file is a
  tiny text pointer, run `git lfs install` then `git lfs pull`.
- Never commit `.env`, `data/local/` (SQLite workspaces) or `data/raw/real/` (raw downloads); they are git-ignored.

## Rules that keep the results honest (do not break these)
1. **Never choose a model, threshold or setting by its 2024 test score.** Selection uses rolling validation on 2022
   and 2023 (`src/model.py`). If a rule changes after looking at test results, say so in the README.
2. **Features must be known at publication time.** EPSS counts only if published within 31 days of the CVE
   (`src/build_real.py`); KEV status is the label, never a feature.
3. **Compare like with like.** EPSS + ILP is the fair baseline for the model; EPSS-sorted only shows the optimizer's
   effect.
4. **Report what happened.** Results tables in README.md and `results/real/model_metrics.json` must match; if a
   change makes a number worse, report it.
5. After retraining, also run `simulate` and `evaluate` (the pipeline does), restart the server, run the tests, and
   update the README tables.

## Where things are
- Model bundles: `data/processed/real/model.joblib` (frozen 2024 benchmark: featurizer, all models, planner model, calibrator, EPSS stacker) and `data/processed/real/receipt_model.joblib` (Day-0 receipt-aware bundle trained strictly `<=2024`). `src/drift.py` runs in `src/refresh.py`: `drift_report` (vs enriched training data) routes receipts to the receipt model; `receipt_drift_report` (vs the bundle's 2024 `receipt_reference_profile`) monitors real change. Both are stored on `live_cves.parquet` with `model_route`.
- Metrics and backtest: `results/real/` (real), `results/` (synthetic). Config and assumptions: `config.yaml`.
- Upload matching: `src/inventory_import.py` (CSV plus CycloneDX, SPDX, Trivy, and Grype JSON SBOMs; `24,335` NVD product matching; `upstream_host`, `service_group`, `mitigation`), `src/versions.py`. Accounts/roles/backups: `src/inventory_store.py`,
  `manage.py`. Solver workers and async jobs: `src/jobs.py`, `src/planner_worker.py` (multi-hop `ext`, `batch_dt`, `robust_sigma`, `ha_groups`, `obj3` with its risk/downtime `tradeoffs`, `/api/waves`).
- Page code: `web/pages.js`, `web/pages2.js`, `web/upload.js`, `web/status.js` (`#/status`); pages read `REAL()` (from `web/app.js`) to follow the
  served dataset. Stat tiles use `fig()`/`figs()` in `web/app.js` with kinds styled in `web/design.css`; colour tokens for both themes, strategy colours and the header live in `web/shell.css` (loaded last).
- Overview (`#/intro`): `web/story.js` (sections, results, live budget slider), `web/story-model.js` (the pinned,
  scroll-driven model architecture on desktop, real study only), `web/story-trace.js` (the same nine steps as cards, for
  phones and reduced motion), `web/story-hero.js` (3D CVE cloud drawn on a 2D canvas, no three.js), `web/story.css`
  (scoped under `.story`). Both architecture views follow one exploited CVE (`D.cve`) to the patch that fixes it. `web/atlas.js` draws the exposure relief.
- Main page visuals: `web/scenes.js` + `web/scenes.css` (strategy race on the Overview, score builder on Risk model, budget fill on the Planner, evidence
  timeline on Limits). They draw API numbers only; the race must keep showing all backtested budgets, including 30% where EPSS + ILP leads.
  `.night` in `web/shell.css` is the dark section used by the Overview results and the host map.
- Pointer and scroll effects: `web/effects.js` + `web/effects.css` (loaded last, theme tokens only). Each reacts to the reader and settles, except the
  marquee, which loops and has a pause button. Reduced motion shows everything still. Do not animate `#view` itself: page turns move a fixed cover (`Motion.turn`).
- Ambient effects: `web/ambient.js` + `web/ambient.css` (loaded after effects): opening screen (gradient mesh, glass cards, circular text, changing
  headline, pointer trail), floating patches, page ring, picture strip, glass header, glow and page-turn wave styles. A CSS loop must use
  `animation-play-state:var(--play)` on or inside an element passed to `watch()`, so it stops off screen and with "Pause animations" (More menu,
  `localStorage["bulletin-loops"]`). Gallery pictures in `web/previews/` are screenshots: rerun `python scripts/build_previews.py` with the
  real-study site on port 8000 after a visible change.
- Planner settings are URL-backed in `web/app.js` and `web/pages2.js`. `web/planner-tools.js` supplies the printable
  list, the glossary with its in-text explanations, and the planner transitions. `web/motion.js` holds page turns, reveals and count-ups. `web/breach.js` controls the illustrative replay and loads `web/attack3d.js`/three.js
  on demand. Self-hosted WOFF2 fonts and OFL licenses live in `web/vendor/fonts/`.

## Open decisions (ask the team before acting)
- `python src/validation.py --stress` reports the post-hoc missing-enrichment experiment. Both rules select
  XGBoost. Keep `real.stress_selection` off until the team adopts the alternate policy.
- Operational post-2024 rows stay outside the fixed study. Null labels mean the full follow-up window is still open.

## Follow-up evidence and commands
- Historical features in the frozen real study may include later NVD enrichment. Do not call that study fully publication-time.
- `python src/publication_study.py --download` audits original receipt coverage and stops if training receipts are absent.
- `python src/publication_study.py --later-only` runs the declared Jan?Oct 2025 report-only test. No selection on this test.
- `python src/repair_oof.py` refits all preprocessing inside training folds, repairs stored scores and reruns simulate/evaluate.
- `python src/refresh.py --backfill-complete` recovers CVEs omitted by the old CVSS-v3 filter. Operational metadata corrections/withdrawals must not rewrite the frozen evaluation.
- Daily scheduling: `powershell -ExecutionPolicy Bypass -File scripts/install_refresh_task.ps1`; signed-in user only.
- `python manage.py verify-backup data/local/backups` performs a non-destructive restore rehearsal.
- `python src/pilot.py plan --help` / `report --help`: pilot data and outcomes stay under ignored data/local/.
- `python scripts/build_report.py` regenerates report/slides from saved results; see requirements-report.txt.
- Publication reconstruction is blocked by missing 2020?2022 receipts; real pilot data is explicitly deferred by the user.
