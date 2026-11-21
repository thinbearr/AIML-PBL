# Cost-Sensitive, Exploit-Aware Vulnerability Prioritization — Phase 2 prototype

Implements the pipeline from `Project-Synopsis.pdf` end to end (RVCE IS353IA, 1RV24IS067 / 1RV24IS069) and a
**live-demo website that explains the whole project** while it runs.

> **Two study datasets.** `synthetic` (the default, bundled) and `real` (built from NVD, CISA KEV and EPSS downloads,
> see [Real data](#real-data)). The server reports which one it serves in `/api/health` and the top bar. Synthetic
> results show the pipeline works; only the real dataset says anything about real-world performance.

## Getting the code and trained models

The trained models and datasets (~700 MB, including the CySecBERT encoder) are stored with **Git LFS**, so a normal
clone or pull downloads them. Install Git LFS once per machine (it ships with Git for Windows), then clone:

```powershell
git lfs install
git clone https://github.com/thinbearr/AIML-PBL
git lfs pull        # only needed if the clone was made before `git lfs install`
```

`git lfs ls-files` lists the large files. A file that is only a few hundred bytes of text starting with
`version https://git-lfs.github.com/spec/v1` means Git LFS was not installed when it was checked out.

## Run locally

The Python server serves the site and API together. The easiest start is **double-clicking `start.bat`**: it
installs the dependencies if needed and serves the real study when it has been built, otherwise the synthetic one.
`start.bat 8000 synthetic` forces the synthetic study; `start_demo.bat` runs the same server in the background.
From a terminal, run the following and open [the planner](http://127.0.0.1:8000/#/planner).

```powershell
python server.py 8000 --no-browser --dataset real   # real study (after building it, below)
python server.py 8000 --no-browser                  # synthetic study
```

Where things are stored:

| What | Synthetic study | Real study |
|---|---|---|
| Trained models (forest, tree, calibrator, EPSS stacker) | `data/processed/model.joblib` | `data/processed/real/model.joblib` |
| Every CVE with its model score | `data/processed/scored_cves.parquet` | `data/processed/real/scored_cves.parquet` |
| Test metrics, calibration, feature importance | `results/model_metrics.json` and other files in `results/` | `results/real/` |
| Backtest results | `results/backtest_*.csv` | `results/real/backtest_*.csv` |
| Raw downloads (git-ignored) | — | `data/raw/real/` (NVD, KEV, EPSS) |

The NVD API key (`NVD_API_KEY` in the git-ignored `.env`) is only used by `src/ingest_real.py` to download NVD
faster (50 instead of 5 requests per 30 s). Training never uses the network.

For a fresh Windows environment, the tested setup uses Python 3.12 and scikit-learn 1.5.1 for the bundled model.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py 8000 --no-browser
```

`python run_pipeline.py` regenerates the synthetic model, scores and evaluation. Restart the server after a rebuild.

## Real data

```powershell
# 1. Optional but much faster: free key from https://nvd.nist.gov/developers/request-an-api-key
#    Put NVD_API_KEY=... in .env (git-ignored) or set it in the environment.
python src/ingest_real.py                    # NVD 2019-2024, CISA KEV, EPSS 2021-2025 (resumable, ~140 MB)
python run_pipeline.py --dataset real        # build -> CySecBERT -> train -> simulate -> backtest
                                             # (CySecBERT: ~12 min on an NVIDIA GPU, ~2 h on CPU; skipped when cached)
python server.py --dataset real
```

Artifacts go to `data/raw/cves_real.parquet`, `data/raw/cve_affected_real.parquet` (NVD CPE version ranges),
`data/raw/real_manifest.json` (source dates and counts), `data/processed/real/` and `results/real/`. The synthetic
artifacts are never overwritten. Choices that differ from the synthetic study, all recorded in the manifest:

* **Label:** added to CISA KEV within 365 days of publication. KEV launched on 2021-11-03, so a CVE whose whole
  365-day window ended before that could never be labelled positive. Those CVEs (published before 2020-11-03) are
  dropped rather than counted as unexploited; keeping them gave 2019 zero positives out of 17,305 CVEs.
* **Censoring:** only CVEs published at least 365 days before the downloaded KEV catalog's release date.
* **Splits** (`config.yaml` → `real:`): train ≤ 2022, validate 2023, test 2024.
* **EPSS at decision time:** the first snapshot on or after publication, if it is at most 31 days later (EPSS
  started 2021-04-14; snapshots are monthly after that). Otherwise `epss_known = 0`, because a later snapshot already
  reflects exploitation after the decision. The 2024-12-01 snapshot was refused by both EPSS hosts at download time,
  so early-December 2024 CVEs use the 2025-01-01 one. Re-running `ingest_real.py` fills gaps.
* **Models:** logistic regression, decision tree, random forest, gradient boosting and XGBoost on the
  publication-time features (CVSS vector, CWE, vendor/product frequency, 100 TF-IDF description terms, reference
  count), plus three deep-learning text models built on **CySecBERT** (see below): random forest, XGBoost and a
  linear probe on the same features plus the meaning of the description.
* **Model selection — rolling temporal validation:** each candidate is fitted on the years before 2022 and scored on
  2022, then fitted up to 2022 and scored on 2023; the planner uses the best mean PR-AUC. The test year (2024) plays
  no part. The first real-data run used 2023 alone and picked XGBoost + CySecBERT, which then dropped on 2024; one
  year was not enough, so the rule was revised to two years before the final results. That revision was made after
  seeing a test result, and is reported here for that reason.
* **EPSS stacking:** the chosen model and the EPSS percentile at decision time are combined by a 3-parameter
  logistic regression fitted on the validation year (`real.stack_epss`). EPSS is legitimate here because it is known
  when the patch decision is made. As a raw forest feature it helped little (PR-AUC 0.154 → 0.160): EPSS v1/v2 in the
  training years and v3 in the test year use different scales. The percentile is stable across versions. The
  synthetic study keeps EPSS as a baseline only, because there it is a noisy copy of the hidden ground truth.
  Training-period CVEs get 5-fold out-of-fold scores, so uploads that match old CVEs never see in-sample
  (overconfident) probabilities.
* **Product:** each CVE is attributed to its most frequent CPE product, except that one of the 40 supported products
  with version ranges wins (CVE-2021-44228 is `log4j`, not one of the Cisco products that bundle it).

### Deep-learning text model: CySecBERT

`src/text_embed.py` reads every CVE description with **CySecBERT** (`markusbayer/CySecBERT`, Bayer et al. 2022,
arXiv 2212.02974): a BERT-base transformer with 109.5M parameters, further pretrained on cybersecurity text,
Apache-2.0. Each description becomes a 768-number meaning vector (mean of the last hidden states over its first 128
tokens, which cover 88% of descriptions completely). The vectors are reduced to 64 principal components (81.8% of
the variance, fitted on the training years) and added to the classic features.

* **GPU:** with the CUDA build of PyTorch it runs on an NVIDIA GPU: 116,369 descriptions in about 12 minutes on a
  GTX 1660 Ti (~175/s), versus ~2 hours on a 6-core CPU (~16/s). GPU and CPU vectors agree (cosine similarity
  1.000000). Install `requirements-text.txt` for this step only; the site and training read the cached vectors.
* **Artifacts** (`data/processed/real/`, stored with Git LFS): `text_encoder/` 439 MB (weights + tokenizer, so new
  CVEs can be encoded offline), `desc_embeddings.npy` 179 MB, `model.joblib` 21 MB (all trained classifiers,
  calibrator, PCA, EPSS stacker), `scored_cves.parquet` 19 MB. About 657 MB in total.

### Real-data results (NVD downloaded 2026-11-21, KEV catalog 2026.11.20, EPSS 2021-04-14 to 2025-01-01)

116,369 CVEs (2020-11-03 to 2024-12-31), 581 labelled exploited (0.50%). Train 47,925 / validation 28,815 /
test 39,629 CVEs with 149 test positives. EPSS at decision time is known for 88% of CVEs. Full numbers are in
`results/real/model_metrics.json`.

| Model | 2022 val | 2023 val | Mean (selection) | **2024 test** PR-AUC |
|---|---|---|---|---|
| **XGBoost** (chosen) | 0.372 | 0.355 | **0.363** | 0.187 |
| XGBoost + CySecBERT | 0.296 | 0.363 | 0.330 | 0.190 |
| Gradient boosting | 0.288 | 0.274 | 0.281 | 0.134 |
| Random forest + CySecBERT | 0.154 | 0.218 | 0.186 | **0.206** |
| Random forest | 0.146 | 0.186 | 0.166 | 0.154 |
| CySecBERT linear probe | 0.028 | 0.064 | 0.046 | 0.040 |
| Logistic regression | 0.023 | 0.055 | 0.039 | 0.035 |

| Planner probability, test year 2024 | PR-AUC | Recall@100 | Brier |
|---|---|---|---|
| **XGBoost + EPSS, stacked (used by the planner)** | **0.314** | **0.322** | **0.00304** |
| EPSS at decision time alone | 0.265 | 0.302 | — |
| CVSS score | 0.010 | 0.020 | — |

What the model results say:

* **The stacked planner beats EPSS alone** (0.314 vs 0.265 PR-AUC; recall@100 0.322 vs 0.302).
* **CySecBERT makes the forest better and more robust:** random forest 0.154 → 0.206 on 2024 (+34%), the best
  single model on the test year. It was not chosen, because selection never looks at the test year.
* **2024 is different, and the data shows why.** About 1 in 5 CVEs published in 2024 (18.8%) has no product data
  (CPE) in NVD, versus 0% in 2021–2023: NVD's 2024 enrichment backlog. The boosted models lean on vendor/product
  frequency and fall from ~0.36 on validation to ~0.19 on 2024; the CySecBERT features read the description, which
  still names the product. Validation years cannot reveal a shift that only starts in the test year.

The backtest uses 20 simulated inventories built from real 2024 CVEs, with each patch scored by the probability that
at least one of its CVEs is exploited. The table shows the share of host/product exposures to a later-KEV CVE
that the plan patches. Each fix counts once, however many CVEs it closes.

| Budget | Random | CVSS-sorted | EPSS-sorted | EPSS + ILP | ML + Greedy | ML + ILP | ML + NSGA-II |
|---|---|---|---|---|---|---|---|
| 10% | 9.5 | 10.8 | 13.3 | 25.7 | 30.7 | **35.0** | 34.7 |
| 20% | 19.2 | 27.0 | 24.0 | 46.5 | **50.6** | 50.5 | 49.8 |
| 30% | 48.8 | 60.4 | 60.6 | **63.6** | 63.0 | 62.2 | 62.0 |

How to read this honestly:

* **The optimizer matters most.** The same ILP and risk model roughly doubles what score-sorting achieves at
  10–20% (EPSS + ILP 46.5 vs EPSS-sorted 24.0).
* **The model adds a smaller, budget-dependent gain.** EPSS + ILP is the like-for-like test. Per inventory, ML + ILP
  is ahead by +9.3 points at 10% and +4.0 at 20% (20 of 20 inventories each), and behind by 1.5 at 30%
  (0 of 20). All inventories draw on the same 149 exploited 2024 CVEs, so this shows stability across network
  layouts, not across years.
* The planner only patches the 40 supported products, whose CVEs keep their product data, so the 2024 data gap hurts
  the all-CVE PR-AUC more than the planning task.
* Counting host–CVE instances instead (`coverage_mean` in `results/real/backtest_summary.csv`) favours patches
  that close many KEV CVEs at once. It is reported alongside, not as the headline.
* Hosts, costs and topology are still simulated. The attack-path NSGA-II variant removes 84.3% of attack-path
  risk at 20%, about the same as ILP (84.2%).

## Uploading inventories and scanner findings

`POST /api/upload` (or the upload page) accepts a CSV. Header names are matched case-insensitively and one file can
mix row kinds. The report says how many host/product pairs were matched each way.

| Row kind | Columns | Which CVEs are attached |
|---|---|---|
| Scanner findings | `host` + `cve` (one or several ids per cell, e.g. a Nessus/Qualys/OpenVAS export) | Exactly those CVEs, grouped into one patch per host and product. Ids not in the study dataset are listed as unknown |
| Versioned inventory | `host` + `software` + `version` (or a version inside the name, e.g. "OpenSSL 1.1.1k") | CVEs whose NVD CPE version range contains that version. Needs the real dataset; "Windows Server 2019" matches only that edition |
| Unversioned inventory | `host` + `software` | Every open (test-period) CVE of the product is **assumed** present. Counted separately and flagged in the report |

Optional columns: `exposure` (internet/dmz/internal), `criticality` (1-5 or low…critical), `effort_hours` and
`downtime_hours` (measured values; blank cells fall back to the per-type estimates in `config.yaml`), and
`requires` (a product on the same host that must be patched first, or `os`). Uploads no longer invent random
dependencies: without a `requires` column there are none. `web/sample_inventory.csv` shows the format.

Version comparison handles dotted numbers, letter patch levels (`1.1.1k`) and pre-releases (`2.0rc1`). It is not a
complete implementation of every vendor's scheme.

A CVE present in two products on one host (OpenSSL bundled in Node.js, say) is counted once, under the product NVD
attributes it to. Components whose fixes ship only in the OS update (IIS on Windows) are reported as *serviced by
the OS*; their CVEs are already in the Windows patch.

## Backend modes

**Local (default).** Each browser profile gets one workspace through an HTTP-only cookie, shared by its tabs.
Uploading or generating an inventory replaces the previous one for that browser. The SQLite database
(`data/local/workspaces.sqlite3`, or `--db` / `$TRIAGE_DB_PATH`) stores the recipe (seed and host count, or the
uploaded CSV columns used for matching) and rebuilds the inventory after a restart. This checkout is under
OneDrive, so OneDrive may sync uploaded inventories; point `--db` elsewhere to avoid that.

**Team (`--team`).** Sign-in is required for every page and API call except `/api/health`. Users belong to named
workspaces with a role: *viewer* reads plans, *editor* also replaces the inventory, *owner* also manages members.

```powershell
python manage.py add-user alice                    # prompts for a password (10+ characters)
python manage.py create-workspace "Prod" --owner alice
python manage.py add-user bob
python manage.py set-member "Prod" bob viewer
python server.py 8443 --team --host 0.0.0.0 --certfile cert.pem --keyfile key.pem --backup-dir D:\triage-backups
```

* Passwords are hashed with scrypt; only SHA-256 digests of session tokens are stored. Sessions last 12 hours.
  Five failed sign-ins per client and username within five minutes return 429.
* `--team` on a non-loopback address refuses to start without `--certfile/--keyfile` (TLS 1.2+, HSTS, `Secure`
  cookies). Use a certificate from your organisation's CA, or a reverse proxy that terminates TLS.
* Owners manage members from the "Members" button or `POST /api/workspaces/members`. A workspace always keeps an owner.
* **Backups:** `--backup-dir` writes a consistent online copy (SQLite backup API) at startup and every
  `--backup-hours` (default 24), keeping `--backup-keep` copies (default 14). `python manage.py backup DIR` does the
  same on demand. To restore, stop the server and copy a backup over the database file.

**Solver workers.** ILP and NSGA-II run in `--workers` processes (default 2). Identical concurrent requests share one
solve. At most four waiting solves per worker are queued; beyond that the API answers 503 with `Retry-After`.
Workers exit if the server process dies. For long runs, `POST /api/jobs` with
`{"kind": "plan" | "strategies" | "pareto" | "replay", ...plan parameters}` returns `202` and a job id; poll
`GET /api/jobs?id=…` until `status` is `done`. Jobs are stored in the SQLite database, visible only to their
workspace, and kept 15 minutes after finishing. A job interrupted by a restart is reported as failed.

| Request | Purpose |
|---|---|
| `GET /api/health` | Storage check, dataset, mode, TLS and worker count |
| `GET /api/session`, `POST /api/login`, `POST /api/logout` | Team-mode session |
| `GET/POST /api/workspaces`, `POST /api/workspaces/select`, `GET/POST /api/workspaces/members` | Team-mode workspaces and roles |
| `GET /api/meta` | Current inventory ID, dataset and model provenance |
| `POST /api/upload` | JSON `{csv, name}`; returns the match report and inventory metadata |
| `POST /api/inventory` | Generate a simulated network from optional `seed` and `hosts` |
| `GET /api/plan`, `/api/strategies`, `/api/replay`, `/api/pareto`; `POST/GET /api/jobs` | Patch selections, synchronously or as jobs |
| `GET /api/host`, `/api/patch`, `/api/cve` | Inspect a host, patch, or CVE in context |
| `GET /api/cves`, `/api/data`, `/api/model`, `/api/threshold`, `/api/compare`, `/api/whatif` | Study corpus, model and backtest |

Pass the `inventory_id` from `/api/meta` on inventory reads (query) and writes (JSON) to detect stale edits; `409`
means someone else replaced the inventory. Tests: `python -m unittest discover -s tests -v` (HTTP integration in
local and team mode, HTTPS with a generated certificate, importer and version unit tests).

## What real-world use still needs

1. **Evaluation breadth.** Real-data results come from one test year (2024, 149 exploited CVEs) on simulated
   networks. A rolling evaluation over several years, and a pilot on a real asset inventory with measured patch
   hours, would show whether the model's small edge over EPSS + ILP holds.
2. **Product coverage.** The simulator and unversioned matching know 40 products (9% of real CVEs). Findings uploads
   accept any NVD product, but effort estimates are per software type unless `effort_hours` is supplied.
3. **Frontend copy.** Several explanatory pages still describe the synthetic study in static text (for example,
   "roughly twice as many" on the evidence page, which predates the risk-aggregation fix). The charts, tables, top-bar
   label and API responses follow the served dataset.
4. **Operations.** There is no self-service password reset or SSO; administrators use `manage.py`. A multi-server
   deployment needs a shared database and job queue instead of one SQLite file.

## The demo site (tabs in the menu)
1. **The problem** – why CVSS-first fails, headline backtest result
2. **Exploit model** – DT / RF / LogReg / Gradient boosting vs CVSS & EPSS, calibration, live FN:FP cost slider
3. **Network & risk** – tiered network graph, risk/cost formulas, host drill-down
4. **Bring your own data** – upload a host/software CSV; the pipeline runs on it (terminal-style log, name matching report)
5. **Patch planner** – live budget / strategy / downtime / dependency controls, patch table, per-patch reasoning, hindsight reveal, CSV export
6. **Optimizer lab** – live NSGA-II with progressive Pareto front, gap to ILP, attack-path objective
7. **Backtest evidence** – 6 strategies × 3 budgets × 20 inventories; synopsis success criteria computed live
8. **Limits & roadmap** – what is simulated, what is not claimed, Phase 3 list

Four more pages still exist in the code but are hidden from the menu: `#/pipeline` (How it works), `#/data`
(Data & labels), `#/cves` (Explain a CVE) and `#/extend` (Extensions). Type that address after the port to open one.

**Bring your own network (step 7):** drop in a CSV of hosts and software (`web/sample_inventory.csv` is a ready
example; columns `host`, `software`, optional `exposure`, `criticality`). The server normalises names such as
"Windows Server 2019" or "Apache HTTP Server 2.4.51" to the 40 supported products, reports anything it cannot match,
attaches the model-scored open CVEs, builds the patches and dependencies, and from then on the planner, network view
and optimizers all run on the uploaded inventory. "Reset to synthetic network" goes back. (Hindsight/KEV outcomes
still come from the synthetic labels, so they only mean something on the synthetic network.)

"New inventory" (top bar) regenerates the simulated network (seed, 200–500 hosts) and re-runs every optimizer.

## Code map
| Stage | File |
|---|---|
| Synthetic NVD/KEV/EPSS stand-in, label rule, censoring | `src/data_synth.py`, `config.yaml` |
| Real data: download, then join NVD + KEV + EPSS with version ranges and a manifest | `src/ingest_real.py`, `src/build_real.py` |
| CySecBERT description embeddings (GPU if available) | `src/text_embed.py` |
| Dataset switch (artifact paths, real-data splits) | `src/common.py`, `run_pipeline.py --dataset` |
| LogReg / Decision Tree / Random Forest / Gradient boosting / XGBoost / CySecBERT models, rolling temporal selection, EPSS stacking, isotonic calibration | `src/model.py` |
| Network simulator, risk & cost model, dependencies, topology | `src/simulate.py` |
| Random / CVSS / EPSS rankings, Greedy, ILP (scipy HiGHS), NSGA-II (numpy), attack-path objective | `src/optimize.py` |
| Backtest, extended + robustness experiments | `src/evaluate.py` |
| Upload parsing, version matching, scanner findings | `src/inventory_import.py`, `src/versions.py` |
| Persistence, accounts, roles, backups | `src/inventory_store.py`, `manage.py` |
| Solver worker processes and async jobs | `src/jobs.py`, `src/planner_worker.py` |
| Server (JSON API + static site, local or team mode, HTTPS) | `server.py`, `web/` (`web/account.js` for sign-in) |

## Phase status
* **Phase 1 (done):** data schema, labels, models, simulator, optimizers.
* **Phase 2 (this):** backtest on 20 inventories, attack-path extension, noise robustness, per-CVE explanations,
  gradient boosting, interactive demo with guided walkthrough.
* **Phase 3 (in progress):** real NVD + KEV + EPSS data and re-run of all results (done, see Real data); SHAP and XGBoost; sensitivity over
  exposure weights / effort hours; optional Exploit-DB + live feed with cached fallback; final report, slides, viva.

Deviations from the synopsis: ILP via `scipy.optimize.milp` (not PuLP); NSGA-II is hand-written (not pymoo);
gradient boosting is scikit-learn's `HistGradientBoostingClassifier` (not XGBoost); per-CVE explanation uses
occlusion (not SHAP); charts are hand-written SVG (no Plotly/Streamlit).
