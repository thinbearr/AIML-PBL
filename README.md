# Cost-Sensitive, Exploit-Aware Vulnerability Prioritization

Implements the pipeline from `Project-Synopsis.pdf` end to end (RVCE IS353IA, 1RV24IS067 / 1RV24IS069): predict which
CVEs will be exploited, turn that into risk per host and patch, and choose the patches that remove the most risk
within a limited budget of patch hours. A **live website explains and runs the whole project**.

> **Two study datasets.** `real` (NVD + CISA KEV + EPSS, the main study) and `synthetic` (a generated stand-in kept
> for comparison). The server reports which one it serves in `/api/health` and the top bar; `start.bat` serves the
> real study when it is built.

## Project context (read this first)

This section is the full picture for a new team member or an AI assistant working on the repository. Details and
commands follow in the later sections.

### The problem and the approach

Teams patch by CVSS severity, but CVSS barely predicts which vulnerabilities get exploited (PR-AUC 0.010 on 2024 CVEs,
where random is ~0.005). The project:

1. **Predicts** P(a CVE is added to the CISA KEV catalog within 365 days of publication), from information available
   when the CVE is published (CVSS vector, CWE, vendor/product, description) plus EPSS within 31 days. **Validity caveat:** the frozen historical study uses enriched NVD records; original publication fields are used for live scoring. These distributions differ substantially (see the later-period check below).
2. **Translates** that into risk: a patch = update product P on host H. Its benefit is
   `criticality × exposure weight × P(at least one of its CVEs is exploited)`, each CVE weighted by C/I/A impact. Its
   cost is effort hours plus a downtime penalty.
3. **Optimizes:** choose patches under a budget of hours, a downtime window and prerequisites (an app patch may need
   the host's OS patch first). Strategies: Random, CVSS-sorted, EPSS-sorted, EPSS + ILP, ML + Greedy, ML + ILP
   (exact, scipy HiGHS), ML + NSGA-II (genetic, hand-written).
4. **Backtests:** 20 simulated networks built from the held-out test-year CVEs; a plan is scored on how many
   exposures to CVEs that *actually* entered KEV later it patched.

### What is live right now

| Piece | Current choice |
|---|---|
| Served study | `real` (`start.bat`, or `python server.py --dataset real`) |
| Planner probability (real) | **XGBoost** on 146 historical NVD features, **stacked with the EPSS percentile** by a 3-parameter logistic regression → test PR-AUC **0.314** |
| How XGBoost was chosen | Rolling temporal validation: best mean PR-AUC over 2022 and 2023 (never the 2024 test year) |
| CySecBERT | Trained and evaluated; RF + CySecBERT is the **best model on 2024** (0.206 alone, 0.408 stacked with EPSS) but is **not** the planner, because selection does not look at the test year. See *Open decisions* |
| Planner probability (synthetic) | Logistic regression (calibrated), chosen by the same rule |
| Optimizer default | ML + ILP at 20% of total patch hours, 25% downtime window, dependencies on |

### How we got here (decisions and why)

1. **Started synthetic.** The first prototype generated 15,000 fake CVEs with the real schema. That proved the
   pipeline but said nothing about reality.
2. **Real data.** `src/ingest_real.py` downloads NVD 2019–2024 (149,281 CVEs with CVSS v3, including CPE version
   ranges), the CISA KEV catalog and EPSS history from its launch (2021-04-14). An NVD API key (in the git-ignored
   `.env`, only used for downloading) raises NVD's rate limit tenfold.
3. **Label bias found and fixed.** KEV launched on 2021-11-03, so a 2019 CVE could never be labelled exploited within
   a year (2019 had 0 positives out of 17,305). CVEs whose label window does not overlap the KEV catalog are dropped:
   116,369 CVEs remain, 581 exploited (0.50%).
4. **EPSS leakage fixed.** EPSS counts only if published within 31 days of the CVE. A later snapshot already reflects
   exploitation that happened after the decision.
5. **Risk aggregation fixed.** Patch benefit used to be the *sum* of CVE risks, so a Windows cumulative update closing
   ~1,850 low-probability CVEs outranked everything. It is now the probability that at least one CVE is exploited.
   Coverage is also reported per exposure (each fix counts once), not only per host–CVE instance.
6. **Fair baseline added.** "EPSS-sorted" ignores cost, so beating it mostly measured the optimizer. **EPSS + ILP**
   uses the same optimizer with EPSS instead of our model: the like-for-like model comparison.
7. **EPSS stacking.** EPSS as a raw forest feature barely helped (0.154 → 0.160; its scale changed between EPSS v1/v2
   and v3). A logistic stacker on the EPSS *percentile* plus the model's score beat both (forest + EPSS 0.374).
8. **Deep learning: CySecBERT.** A 109.5M-parameter BERT pretrained on cybersecurity text encodes every
   description (768 numbers, reduced to 64 components). Embedding ran on the GPU (GTX 1660 Ti, CUDA PyTorch): ~12 min
   instead of ~2 h on CPU. XGBoost was added at the same time (synopsis Phase 3).
9. **Model selection, revised once.** Choosing on 2023 alone picked XGBoost + CySecBERT, which fell from 0.363 to
   0.190 on 2024. The rule became rolling validation over 2022 and 2023, decided before the final results, and the
   revision is disclosed here because it followed a look at a test result. Rolling validation picked plain XGBoost.
10. **Why 2024 surprised every validation rule.** 18.8% of 2024 CVEs have no product (CPE) data in NVD, versus 0% in
    2021–2023: NVD's 2024 enrichment backlog. Models leaning on vendor/product frequency (XGBoost, gradient boosting)
    fell from ~0.36 to ~0.19; the CySecBERT forest, which reads the description text, held up best.

### Full results — real study (test year 2024, 39,629 CVEs, 149 exploited)

| Model | 2022 val | 2023 val | Mean (selection) | 2024 test PR-AUC | Recall@100 | Stacked with EPSS (test) |
|---|---|---|---|---|---|---|
| **XGBoost** (chosen) | 0.372 | 0.355 | **0.363** | 0.187 | 0.222 | **0.314** (planner) |
| XGBoost + CySecBERT | 0.296 | 0.363 | 0.330 | 0.190 | 0.222 | 0.327 |
| Gradient boosting | 0.288 | 0.274 | 0.281 | 0.134 | 0.174 | 0.287 |
| Random forest + CySecBERT | 0.154 | 0.218 | 0.186 | **0.206** | 0.228 | **0.408** |
| Random forest | 0.146 | 0.186 | 0.166 | 0.154 | 0.208 | 0.374 |
| CySecBERT linear probe | 0.028 | 0.064 | 0.046 | 0.040 | 0.060 | 0.266 |
| Logistic regression | 0.023 | 0.055 | 0.039 | 0.035 | 0.054 | 0.245 |
| Decision tree (for readable rules) | — | 0.102 | — | 0.031 | 0.121 | — |
| EPSS alone | | | | 0.265 | 0.302 | |
| CVSS alone | | | | 0.010 | 0.020 | |

The "stacked with EPSS" column was computed for analysis after the run (the stacker fitted on 2023 for each model);
only the planner's row is part of the pipeline. Planner Brier score 0.00304. Train 47,925 / validation 28,815 / test
39,629 CVEs.

Backtest (20 networks, % of exposures to later-exploited CVEs patched; paired per network vs EPSS + ILP):

| Budget | Random | CVSS-sorted | EPSS-sorted | EPSS + ILP | ML + Greedy | ML + ILP | ML + NSGA-II | ML + ILP vs EPSS + ILP |
|---|---|---|---|---|---|---|---|---|
| 10% | 9.5 | 10.8 | 13.3 | 25.7 | 30.7 | **35.0** | 34.7 | +9.3 pts, wins 20/20 |
| 20% | 19.2 | 27.0 | 24.0 | 46.5 | **50.6** | 50.5 | 49.8 | +4.0 pts, wins 20/20 |
| 30% | 48.8 | 60.4 | 60.6 | **63.6** | 63.0 | 62.2 | 62.0 | −1.5 pts, wins 0/20 |

Attack-path extension (20% budget, non-linear multi-hop objective): NSGA-II 85.5% of attack-path risk removed, ILP 85.4%,
Greedy 82.8%. (The earlier one-hop objective gave 84.3%, 84.2% and 81.5%.)

### Full results — synthetic study (test 5,102 CVEs, 88 exploited)

| Model | 2021 val | 2022 val | Mean | Test PR-AUC |
|---|---|---|---|---|
| **Logistic regression** (chosen) | 0.082 | 0.130 | **0.106** | 0.090 |
| XGBoost | 0.105 | 0.106 | 0.106 | 0.091 |
| Gradient boosting | 0.095 | 0.095 | 0.095 | 0.081 |
| Random forest | 0.093 | 0.070 | 0.082 | 0.093 |
| EPSS alone / CVSS alone | | | | 0.214 / 0.046 |

Backtest at 20%: ML + ILP 31.6% of exposures, EPSS + ILP 31.4%, EPSS-sorted 22.7%, CVSS-sorted 20.7%. On synthetic data
the model is level with EPSS; the gain comes from the optimizer. Attack-path (multi-hop): NSGA-II 68.3%, ILP 67.4%
(one-hop objective: 66.5%, 65.7%).

### What worked and what did not

* **Worked:** the ILP optimizer (doubles score-sorting at 10–20% budgets); stacking with EPSS (helps every model);
  CySecBERT with a forest (+34% PR-AUC and the most robust to missing data); version-aware matching; the fair
  EPSS + ILP baseline that keeps the evaluation honest.
* **Did not:** boosted models on 2024 (data shift); linear models, including the BERT linear probe (~0.04); CVSS as a
  predictor; the planner at a 30% budget (slightly behind EPSS + ILP); single-year validation. On initial
  (publication-day) NVD records the model alone scores 0.036 against EPSS 0.271, and even the true vendor would add only
  about 0.003 PR-AUC (`results/real/day0_value.json`). Under a tight 10% downtime limit the planner loses its lead
  over EPSS + ILP (`results/real/constants_sensitivity.csv`).

### Open decisions

1. **Planner selection policy.** The opt-in missing-product stress test also selects XGBoost. The team can decide
   whether to adopt this policy for future model comparisons. The default uses normal rolling validation.
2. **Live inventory coverage.** Run the incremental refresh below to score post-2024 CVEs. The published study and
   the operational catalogue have separate observation windows.
3. **Real-data files in Git.** Models and datasets are in Git LFS (GitHub free quota: 10 GiB storage and 10 GiB
   download per month for the repository owner); push retrained models occasionally, not after every experiment.

### Repository map

| Path | What it is |
|---|---|
| `src/ingest_real.py`, `src/build_real.py` | Download NVD/KEV/EPSS; build `data/raw/cves_real.parquet`, version ranges and `real_manifest.json` |
| `src/text_embed.py` | CySecBERT description embeddings (GPU when available, resumable) |
| `src/model.py` | All models, rolling selection, EPSS stacker, out-of-fold scores, per-model export |
| `src/simulate.py`, `src/optimize.py`, `src/evaluate.py` | Risk/cost model and network simulator, optimizers, backtest |
| `src/inventory_import.py`, `src/versions.py` | Upload parsing: version matching, scanner findings, operational columns |
| `src/inventory_store.py`, `src/jobs.py`, `src/planner_worker.py`, `manage.py` | Storage, accounts and roles, backups, solver workers |
| `server.py`, `web/` | API and website |
| `data/processed/real/model.joblib` | Bundle the server loads: featurizer, every fitted model, chosen planner model, calibrator, EPSS stacker |
| `data/processed/real/models/<model>.joblib` + `.json` | Each trained model on its own, with a card of its scores (8 real, 5 synthetic in `data/processed/models/`) |
| `data/processed/real/text_encoder/`, `desc_embeddings.npy` | CySecBERT weights (439 MB) and the 768-d vector of every description (179 MB) |
| `results/real/`, `results/` | Metrics (`model_metrics.json`), backtest, calibration, robustness, Pareto results |
| `config.yaml` | Every assumption: splits, costs, exposure weights, solver settings; `real:` holds real-study overrides |
| `tests/` | Automated tests: HTTP integration (local and team mode, HTTPS), importer, versions, models |

Common commands: `start.bat` (or `python server.py 8000 --dataset real`); `python -m unittest discover -s tests`;
`python run_pipeline.py --dataset real` to rebuild (uses cached downloads and embeddings when present).

GitHub Actions (`.github/workflows/tests.yml`) runs the same tests on Ubuntu with Python 3.12 for every push to
`main` and every pull request. It downloads only the synthetic study's LFS files (about 14 MB, cached between runs) to
spare the LFS quota, so the real-study checks skip there; run the full suite locally after `git lfs pull`.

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
python src/ingest_real.py                    # incremental NVD, original receipts, KEV and EPSS through today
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
  and again during the November 2026 refresh. The official GitHub archive also lacks that day. The next available monthly snapshot is January 1, subject to the same 31-day rule. The downloader retries gaps on each refresh.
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
  (overconfident) probabilities. The CVE detail API returns the stored out-of-fold probability and labels its source. For those rows, the explanation describes the final fitted base classifier.
* **Product:** each CVE is attributed to its most frequent CPE product, except that one of the 40 supported products
  with version ranges wins (CVE-2021-44228 is `log4j`, not one of the Cisco products that bundle it).

### Explaining a CVE

`/api/cve` returns ranked `contrib` entries with `group` and `delta`. For tree planners the additional `shap`
object includes the method, baseline, output, units and grouped contributions. The baseline plus all group deltas
equals the base classifier's output (XGBoost log odds or forest positive-class probability). CySecBERT principal
components form the “Description meaning (CySecBERT)” group for text models. The EPSS stacker acts afterward.
SHAP 0.49.1 supports the project's NumPy pin. Forest explanations use TreeExplainer with 80 sampled training rows as an interventional background.
This avoids an additivity failure observed with the fitted CySecBERT forest under the path-dependent method. XGBoost 3.4's vector
intercept needs XGBoost's native exact TreeSHAP implementation. Other classifier families retain group occlusion.

### Calibration history

The deployed EPSS stacker already fits on the last labelled validation year. After examining the 2024 reliability
curve, we compared that policy with pooling all available forward predictions. For the 2023 validation check, each
base classifier trained on years before its prediction year. The recent stacker fitted on 2022 predictions and the
pooled stacker on 2021–2022. **Lower 2023 Brier score selected the recent-year policy**. For the 2024 report, both
policies then refitted using their respective histories through 2023.

| Calibration history | 2023 validation Brier | 2024 Brier | 2024 PR-AUC |
|---|---:|---:|---:|
| Most recent year | **0.003440** | **0.003038** | **0.314** |
| Pooled years | 0.003456 | 0.003199 | 0.283 |

The deployed planner's highest 2024 quantile predicted **3.29%**, with **2.75%** observed. The next quantile
predicted **0.10%**, with **0.48%** observed. Calibration error changes direction across the distribution.
The deployed curve is shown on the Risk model page. Both ten-bin curves, including bin sizes, are in
`results/real/calibration_comparison.csv`. Reproduce with `python src/validation.py --calibration`.

### Missing-product stress test

We added this experiment **after observing the 18.8% product-data gap in the 2024 test cohort**. It measures
sensitivity to missing enrichment. It does not provide an independent test of a rule specified before 2024.
In each validation year, select 20% of rows without replacement using seed 42 plus the year. Set product frequency
to the fitted frequency for “unknown” and vendor frequency to zero. Use identical rows for every candidate.
The selection score averages normal and stressed PR-AUC across 2022 and 2023. For this experiment, each XGBoost
fold also estimates its positive-class weight strictly from that fold's training labels.

| Candidate | 2022 stressed | 2023 stressed | Four-condition mean |
|---|---:|---:|---:|
| XGBoost | 0.340 | 0.308 | **0.342** |
| XGBoost + CySecBERT | 0.295 | 0.330 | 0.323 |
| Gradient boosting | 0.263 | 0.220 | 0.261 |
| Random forest + CySecBERT | 0.150 | 0.184 | 0.176 |
| Random forest | 0.134 | 0.139 | 0.151 |
| CySecBERT linear probe | 0.027 | 0.066 | 0.046 |
| Logistic regression | 0.022 | 0.055 | 0.039 |

The winner, XGBoost, scored **0.187** on 2024 and **0.314** with the EPSS stacker. Random masking did not reproduce
the full 2024 distribution shift. Run `python src/validation.py --stress` to repeat the diagnostic using the saved
final fits. Set `real.stress_selection: true` to select by this rule during an explicit rebuild. The default is false.

### Refreshing the operational catalogue

Run `python src/refresh.py` from the checkout using the environment with the text dependencies installed.
The downloader resumes new publication windows, overlaps its last UTC day for NVD modifications and records
withdrawals. It rechecks missing EPSS snapshots, downloads current daily snapshots and renews KEV after 24 hours.
The local CySecBERT encoder embeds new publication descriptions. A content-keyed cache survives interrupted runs.
The refresh atomically publishes `data/processed/real/live_cves.parquet` with scores, matching ranges and source
dates. Restart the real server to load it. A real pipeline rebuild also rescores the operational catalogue when its raw cache exists. `--retrain` explicitly rebuilds the fixed study and runs its backtest first.

CVEs published after December 2024 enter inventories and scanner uploads. A full 365 days of follow-up relative to
the KEV release makes a post-study outcome observable. Younger rows carry a null label and the site displays
“not yet observable”, even for an early KEV entry. Neither group enters model selection or the 2024 backtest.
A live prediction uses the description, v3 vector, CWE and reference count in NVD's original receipt. Missing
receipt fields use unknown categories, empty text, zero references or the training-period median CVSS. Vendor and
product frequencies use unknown when publication CPEs are unavailable. Current NVD mappings serve inventory matching.
Live EPSS uses the latest snapshot if it falls within 31 days after publication, otherwise the first eligible historical
snapshot. Historical study features were extracted from downloaded NVD records and may include retrospective enrichment.
The reported metrics therefore describe the frozen historical study. Operational scoring now includes CVEs without CVSS v3; missing-value policy is documented below.

| Bundled operational refresh | CVEs | KEV follow-up |
|---|---:|---|
| Operational rows outside the frozen study, through 2026-11-22 | 150,888 | KEV release 2026-11-20 |
| Mature operational | 42,327 | 167 positives |
| Unlabelled | 108,561 | Outcomes pending |

The latest EPSS snapshot is 2026-11-22. All 150,888 operational rows have a planner probability;
150,876 have a nonempty original receipt description. Recovered older CVEs
outside the frozen study are included with explicit missing-value fallbacks. The 116,369 historical study rows
remain available, giving **267,257** scored CVEs in the real server.
`/api/health` reports the loaded operational snapshot.

In **Windows Task Scheduler**, create a daily task. Set **Program/script** to the absolute path printed by
`python -c "import sys; print(sys.executable)"`, **Add arguments** to `src/refresh.py` and **Start in** to the
checkout directory. Choose “Do not start a new instance” for overlapping runs. The server reads the new snapshot at
startup. Schedule its normal service restart after successful refresh. Keep retraining a separate, deliberate run.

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
* Hosts, costs and topology are still simulated. The attack-path NSGA-II variant removes 85.5% of attack-path
  risk at 20%, about the same as ILP (85.4%).

### Exposure and effort sensitivity

Each row uses the same 20 test inventories and the same absolute hour budget (20% of each baseline inventory's
total cost). Downtime limits and prerequisites stay fixed. Each exposure experiment scales one zone's weight.
Effort experiments scale all base effort hours together, retaining the downtime penalty.

| Assumption | Factor | ML + ILP exposure coverage | EPSS + ILP | Paired gap (points) |
|---|---:|---:|---:|---:|
| Baseline | 1.0 | 50.52% | 46.53% | +3.99 |
| Internet | 0.5 | 50.35% | 47.10% | +3.25 |
| Internet | 1.5 | 50.47% | 46.06% | +4.41 |
| DMZ | 0.5 | 50.22% | 46.70% | +3.52 |
| DMZ | 1.5 | 50.07% | 46.03% | +4.03 |
| Internal | 0.5 | 49.48% | 44.40% | +5.08 |
| Internal | 1.5 | 49.72% | 47.60% | +2.12 |
| Base effort | 0.5 | 61.07% | 62.42% | **−1.35** |
| Base effort | 1.5 | 42.32% | 36.92% | +5.40 |

Halving effort lets both strategies cover more exposures. EPSS + ILP leads in that scenario. Run
`python src/evaluate.py --dataset real --sensitivity-only` to rebuild `results/real/sensitivity_summary.csv`.
`/api/whatif` and the Extensions page serve this table.

### Hand-picked planner constants

Four planner constants were set by hand, not fitted:
- the downtime share of a batched host's shorter patches (15%);
- the share of an HA group allowed offline at once (half);
- the per-hop attack-path attenuation (0.5);
- the compensating-control weights.

`python src/evaluate.py --dataset real --constants-only` changes one constant at a time on the same 20 inventories at
a 20% hour budget. It writes `results/real/constants_sensitivity.csv`, with per-inventory rows in
`constants_runs.csv`. No inventory data has HA groups or controls, so the check assigns them at random: about 40% of
each tier's hosts in groups of 2–4, and a control on about 30% of internet and DMZ hosts. As in the planner, ILP picks
are refilled through `enforce_constraints` when batching or HA limits are on. Gaps are paired means over the
inventories with 95% intervals (normal approximation).

| Constant (default first) | Values | ML + ILP − EPSS + ILP exposure coverage (points) | EPSS + ILP ahead |
|---|---|---|---|
| Batching share, 25% downtime limit | 0.15 · 0 · 0.3 · 0.5 · 1.0 | +3.99 ±0.41 at every value (no plan changes) | 0 of 20 |
| Batching share, 10% downtime limit | 0.15 | **−1.09 ±0.49** | 16 of 20 |
| | 0 · 0.3 · 0.5 | −1.29 ±0.31 · −0.94 ±0.41 · −0.64 ±0.35 | 19 · 16 · 14 of 20 |
| | 1.0 (no batching saving) | −0.17 ±0.28 | 13 of 20 |
| HA share offline | 0.5 · 0 (one host) · 0.75 | +4.14 ±0.44 · +4.42 ±0.39 · +4.01 ±0.41 | 0 of 20 |
| Mitigation strength | 1.0 · 0.5 · 1.5 | +4.03 ±0.39 · +3.97 ±0.38 · +3.91 ±0.48 | 0 of 20 |

| Hop attenuation | 0.5 (default) | 0 | 0.25 | 0.75 |
|---|---:|---:|---:|---:|
| ILP, attack-path risk removed | 85.43% | 84.22% | 84.87% | 85.93% |
| NSGA-II − ILP (points) | +0.10 ±0.12 | +0.02 ±0.20 | +0.03 ±0.14 | +0.07 ±0.19 |

* **The reported conclusions do not depend on these constants.** The ML − EPSS gap stays between +3.9 and +4.4
  points. NSGA-II stays within 0.1 points of ILP on the attack-path objective at every hop value. The 0.5 row
  reproduces the attack-path result above.
* **The batching share changes nothing at the default 25% downtime limit**, because the hour budget binds before
  downtime: every value gives the same plans. HA share and mitigation strength change 4–7% of the plan (93–96%
  overlap with the default plan) without moving the gap.
* **New, and negative: under a 10% downtime limit the model's lead over EPSS disappears.** Without batching the two
  tie (−0.17 ±0.28). With batching on, EPSS + ILP leads by about one point at every share. This setting was added
  after the 25% runs showed batching had no effect. It was used to choose nothing, and the constants are unchanged.

## Uploading inventories and scanner findings

`POST /api/upload` (or the upload page) accepts a CSV. Header names are matched case-insensitively and one file can
mix row kinds. The report says how many host/product pairs were matched each way.

| Row kind | Columns | Which CVEs are attached |
|---|---|---|
| Scanner findings | `host` + `cve` (one or several ids per cell, e.g. a Nessus/Qualys/OpenVAS export) | Exactly those CVEs, grouped into one patch per host and product. Ids not in the study dataset are listed as unknown |
| Versioned inventory | `host` + `software` + `version` (or a version inside the name, e.g. "OpenSSL 1.1.1k") | CVEs whose NVD CPE version range contains that version. Needs the real dataset; "Windows Server 2019" matches only that edition |
| Unversioned inventory | `host` + `software` | Every open (test or post-study) CVE of the product is **assumed** present. Counted separately and flagged in the report |

Optional columns: `exposure` (internet/dmz/internal), `criticality` (1-5 or low…critical), `effort_hours` and
`downtime_hours` (measured values; blank cells fall back to the per-type estimates in `config.yaml`), and
`requires` (a product on the same host that must be patched first, or `os`). Uploads no longer invent random
dependencies: without a `requires` column there are none. `web/sample_inventory.csv` shows the format.

Windows Server uploads accept `os_build` or `kb` alongside the edition, for example
`host,software,os_build` followed by `srv1,Windows Server 2019,10.0.17763.5329`. The equivalent
`KB5034127` also works in the level column or software name. The importer compares exact builds and inclusive
or exclusive NVD bounds within the matching edition. Edition-only NVD entries remain possible matches.
`report.matching.windows_build_fallback` lists rows with unresolved builds or ranges. IIS on a Windows host
continues to appear under “serviced by the OS”. The offline KB lookup contains 537 build/KB pairs from the
[Microsoft Windows Server release history](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info).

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
* Team owners can `POST /api/workspaces/members/reset-password` with a JSON object containing `username` and
  `password` (at least 10 characters). The target must be in the active workspace. Account passwords apply across
  workspaces, so resetting another member requires ownership of every workspace they belong to. Successful resets
  revoke all of the target's sessions in the same SQLite transaction. An administrator can reset shared accounts
  using `python manage.py set-password USER`.
* **Backups:** `--backup-dir` writes a consistent online copy (SQLite backup API) at startup and every
  `--backup-hours` (default 24), keeping `--backup-keep` copies (default 14). `python manage.py backup DIR` does the
  same on demand. Backups contain account hashes, sessions and inventory recipes. Protect the backup directory
  with the same access controls as the database.

  For restore, stop all processes using the target database. Preserve the old database and any matching journal,
  WAL and SHM files together in a separate directory. Copy the selected backup to a clean path and start the
  server with `--db PATH` and its usual team/TLS options. Verify `/api/health`, sign-in and a known workspace's
  inventory before directing users back. The model and data files come from the matching Git/LFS revision.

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
local and team mode, HTTPS with a generated certificate, importer and version unit tests). `tests/test_browser.py` opens every page in a real browser and checks the planner, patch
panel, print view and breach replay; it needs `pip install -r requirements-browser.txt` and skips itself otherwise.

## What real-world use still needs

1. **Evaluation breadth.** Real-data results come from one test year (2024, 149 exploited CVEs) on simulated
   networks. Another test year, and a pilot on a real asset inventory with measured patch hours, would show whether
   the model's edge over EPSS + ILP holds.
2. **Operational calibration.** The post-study population has different source completeness. Its scores use the
   existing fitted model. Calibration on these new records needs a separate prospective evaluation.
3. **Product coverage.** The simulator and unversioned matching know 40 products (9% of real CVEs). Findings uploads
   accept any NVD product, but effort estimates are per software type unless `effort_hours` is supplied.
4. **Operations.** There is no self-service password reset or SSO; workspace owners use the reset API and administrators use `manage.py`. A multi-server
   deployment needs a shared database and job queue instead of one SQLite file.

## The demo site (tabs in the menu)
1. **Overview** – scroll-driven ranking diagram, nine-step model architecture that opens block by block and follows one exploited CVE to its patch, and headline backtest results
2. **Risk model** – every model vs CVSS and EPSS, the model-selection table (rolling validation), the CySecBERT encoder
   and artifact sizes, calibration, live FN:FP cost slider
3. **Network & risk** – tiered host atlas, on-demand 3D towers, connected patch/host drill-down and an illustrative
   before/after breach replay with play, pause, scrub and skip
4. **Patch planner** – live budget / strategy / downtime / dependency controls, patch table, per-patch reasoning,
   hindsight reveal (per exposure and per host–CVE instance), animated re-planning, shareable URL settings,
   print-ready full patch list, CSV export and remediation JSON
5. **Optimizer lab** – live NSGA-II with progressive Pareto front, gap to ILP, attack-path objective
6. **Backtest evidence** – 7 strategies × 3 budgets × 20 networks, per-fix / per-instance toggle, success criteria and
   an honest reading computed from the results
7. **Upload inventory** – inventory CSV (with versions) or scanner export; the match report shows how every CVE was
   attached; sample buttons for both
8. **Limits & roadmap** – what is simulated, what is not claimed, phase list

Hidden pages (type the address after the port): `#/pipeline` (How it works), `#/data` (Data & labels, with sources),
`#/cves` (Explain a CVE), `#/extend` (Extensions), `#/replay` (Strategy replay), `#/status` (System status: service
health, live-refresh state, the live CVE catalogue, loaded-inventory settings, both Drift Guard reports and a background
jobs panel for `/api/jobs`; the data pill in the top bar links here and shows a green, amber or red health dot). Every
page follows the served dataset. "New inventory" (top bar) regenerates the simulated network (seed, 200–500 hosts) and
re-runs every optimizer.

Headline numbers are drawn as figures (`fig()` in `web/app.js`, styles in `web/design.css`, colours in `web/shell.css`). Each one carries its kind
(model quality, plan outcome, hindsight check, effort and time, live monitoring, volume, setting, public score) as a
coloured icon and label; says whether higher or lower is better; and shows signed differences against the
fair baseline (for example EPSS + ILP) with a meter and reference ticks where a scale exists. Strategy colours are one
validated palette (light and dark) shared by every chart.

The main pages open on a visual drawn from the API: the Overview results race every strategy through the 10%, 20% and 30% backtest budgets
(EPSS + ILP leads at 30% and the page says so), Risk model adds up any CVE's score factor by factor, the Planner lays the selected patches
along the hour budget with a draggable limit, Optimizers starts a run by itself, and Limits shows which months each result rests on.

Effects follow the reader: a spotlight finds the exploited CVEs in a field of dots, nearby CVEs on the globe link up under the pointer, the limits
scroll sideways, and buttons, cards and the menu respond to the mouse. They use the theme's colours and stop with reduced motion.
The opening headline, glass cards, floating patches, page ring and picture strip move on their own; "Pause animations" in the More menu stops
them and is remembered. The gallery pictures are screenshots made by `scripts/build_previews.py`.

The planner stores the budget, strategy, downtime and toggles in the URL fragment. Reload, Back and Forward restore
the settings. Print plan prints the complete current patch list with settings, totals and generation date. The first use of
CVSS, EPSS, KEV, ILP, PR-AUC and NSGA-II on a page explains the term on hover, focus or tap; the More menu has the full glossary. IBM Plex Sans, IBM Plex Mono and Source Serif 4 are self-hosted
Latin WOFF2 subsets (OFL licenses in `web/vendor/fonts/`). The opening CVE cloud is drawn in 3D on a 2D canvas.
Phones and reduced motion get the architecture as cards. Three.js is loaded
when 3D towers are requested, and the atlas remains available without WebGL. Reduced motion leaves the data,
navigation and controls available. The synthetic Model impact section shows available aggregate ranking, calibration
and backtest metrics when the per-CVE test prediction export is absent.

## Code map
| Stage | File |
|---|---|
| Synthetic NVD/KEV/EPSS stand-in, label rule, censoring | `src/data_synth.py`, `config.yaml` |
| Real data: download, then join NVD + KEV + EPSS with version ranges and a manifest | `src/ingest_real.py`, `src/build_real.py` |
| CySecBERT description embeddings (GPU if available) | `src/text_embed.py` |
| Dataset switch (artifact paths, real-data splits) | `src/common.py`, `run_pipeline.py --dataset` |
| LogReg / Decision Tree / Random Forest / Gradient boosting / XGBoost / CySecBERT models, rolling temporal selection, EPSS stacking, isotonic calibration | `src/model.py` |
| Day-0 NVD receipt parser (`CVSS v3/v4/v2`, URL tags), Drift Guard (PSI + missingness), receipt-aware operational model | `src/publication.py`, `src/drift.py`, `src/receipt_model.py` |
| Network simulator, risk & cost model, explicit `upstream_host` DAG, `service_group` HA, `mitigation` weights | `src/simulate.py` |
| Random / CVSS / EPSS rankings, Greedy, ILP (scipy HiGHS), 2/3-obj NSGA-II, multi-hop attack paths, batch downtime, robust SOCP cost, HA limits, Wave 1/2/3 schedule | `src/optimize.py` |
| Backtest, extended + robustness experiments | `src/evaluate.py` |
| Upload parsing (`CSV`, `CycloneDX`, `SPDX`, `Trivy`, `Grype`), `24,335` NVD product matching, version matching | `src/inventory_import.py`, `src/versions.py` |
| Persistence, accounts, roles, backups | `src/inventory_store.py`, `manage.py` |
| Solver worker processes and async jobs | `src/jobs.py`, `src/planner_worker.py` |
| Server (JSON API + static site, local or team mode, HTTPS) | `server.py`, `web/` (`web/account.js` for sign-in) |

## Phase status
* **Phase 1 (done):** data schema, labels, models, simulator, optimizers.
* **Phase 2 (done):** backtest on 20 inventories, attack-path extension, noise robustness, per-CVE explanations,
  gradient boosting, interactive demo.
* **Phase 3:** done — real NVD + KEV + EPSS data and every result re-run; XGBoost; CySecBERT text model (GPU);
  rolling temporal model selection; EPSS stacking; version-aware and scanner-findings import; team mode, HTTPS,
  backups. Grouped TreeSHAP explanations are available. Exposure and effort sensitivity is complete. Left —  final report, slides, viva.

Deviations from the synopsis: ILP via `scipy.optimize.milp` (not PuLP); NSGA-II is hand-written (not pymoo);
gradient boosting is scikit-learn's `HistGradientBoostingClassifier`, alongside XGBoost; per-CVE explanations use grouped TreeSHAP for XGBoost and random forests, with group occlusion for other classifiers; charts are hand-written SVG (no Plotly/Streamlit).

The preceding implementation passed 30 tests; the follow-up implementation passes 39 tests, including real-study HTTP routes, a real CySecBERT
forest explanation, unknown-outcome uploads, Windows build matching and owner password resets.


## Follow-up implementation and evidence (22 November 2026)

The following work was added after the original 2024 results were inspected. No replacement model was selected
from either the 2024 test or the later-period scores. The protocol in
[publication-study-protocol.json](docs/publication-study-protocol.json) was committed before its first scoring run.

### Publication-time reconstruction: implemented workflow, archive blocker

`python src/publication_study.py --download` downloads historical initial-receipt events, audits coverage and
builds an isolated study. The NVD history endpoint returned **no initial receipts for the 2020?2022 training period**,
16.0% coverage in 2023 and 100% in 2024. See `data/raw/publication_manifest.json`. Training therefore stops explicitly.
A verified archive of original records is still needed; enriched records cannot fill that gap honestly.
This corrects earlier documentation's blanket description of the historical features as publication-time values.

`python src/publication_study.py --later-only` evaluates the frozen planner on **2025-01-01 through 2025-10-31**,
using original receipt predictors and historical EPSS within 31 days. All 365-day windows are observable against
KEV release 2026-11-20 (rerun against KEV release 2026-12-17: same 158 positives). This is a report-only test, not a
model-selection fold.

39,639 CVEs, 158 positives; receipt coverage 100.0%.

| Later-period model | PR-AUC (95% CVE interval) | Brier |
|---|---|---|
| Frozen legacy XGBoost + EPSS | 0.015 [0.012, 0.023] | 0.004135 |
| Receipt-aware XGBoost + CySecBERT + EPSS (`receipt_model.joblib`, pre-2025 trained) | 0.249 [0.191, 0.324] | 0.003631 |
| Receipt-aware model alone, before the EPSS stacker (uncalibrated) | 0.036 [0.027, 0.052] | — |
| EPSS baseline | 0.271 [0.205, 0.352] | 0.003456 |

The later test exposes a combined temporal and input-distribution shift. It does not isolate a causal explanation.
During verification after preliminary scoring, provider-prefixed CVSS vectors and the legacy model's missing-CVSS
median were corrected, and the operational archive was backfilled for CVEs previously excluded by the CVSS-v3 filter.
Those are disclosed data/parser corrections, not tuning choices. Adding CVSS v4.0/v2 parsing to the receipt parser later
also changed the frozen model's inputs, which moved its score from 0.019 [0.013, 0.036] to 0.015 [0.012, 0.023].

Historical `<=2023` training rows contain later enrichment (`0%` unknown CPE vendor/product), whereas 2025 initial NVD receipts arrive with `100%` unknown CPEs, `27.2%` missing CVSS vectors, `25.8%` missing CWE, and `CVSS v4.0` records the original parser skipped. Keeping `model.joblib` frozen for the 2024 benchmark, `src/publication.py` now parses `CVSS v4.0`/`v2` and reference domains (`github`, `exploit-db`, `patchstack`, `msrc`, `kernel`), `src/drift.py` monitors missingness shift and CVSS PSI, and `src/receipt_model.py` trains only on pre-2025 data (`<=2023` masked to receipt-like missingness + `2024` receipts; 2024 validation chose `xgb_receipt` `0.0463` over `hgb_receipt` `0.0448`). **This model was designed after the 2025 collapse had been seen**, so the 2025 window is not a blind test for it. Its masking rates (35% of vectors and 28% of CWEs removed) approximate receipt missingness and were set by hand. On the 2025 Jan–Oct cohort (`39,639` CVEs) the stacked receipt model scores `0.249` against EPSS `0.271` (paired gap `-0.022` `[-0.088, +0.037]`; the interval includes zero). On its own it scores `0.036`, well below EPSS (paired gap `-0.235` `[-0.316, -0.166]`): the stacked score is almost entirely the EPSS input. The receipt model removes the collapse; it does not add predictive value over EPSS on initial records. Results are in `results/publication/later_period.json`.
The entire 2025 calendar year is not yet observable; the declared window intentionally ends in October.

**Stacker correction (18 December 2026).** The receipt model's EPSS stacker was fitted on 2024 scores from a model
trained on `<=2023` (300 trees), but applied to the final model refit on `<=2024` (350 trees, different class weight),
so its weights did not match the scores it received. The stacker is now fitted on 2024 scores from the final recipe,
each 2024 quarter scored by a model trained on `<=2023` plus the earlier 2024 quarters. The classifier itself is
unchanged. Stacker weights moved from `0.577 / 6.22 / -1.78` (model logit / EPSS percentile / EPSS known) to
`0.671 / 6.02 / -1.69`. In order of events: the first correction used random 5-fold 2024 scores and lowered the
2025 score from `0.269` to `0.214`; on seeing that, we checked on 2024 alone whether random folds are optimistic. They
are (2024 PR-AUC `0.077` with random folds vs `0.063` forward in time), because random folds let the model train on
CVEs from the same weeks it scores. Forward-in-time folds match deployment and the project's rolling validation, so
they were kept. The 2025 window was seen before that second choice; it is reported, not used for selection. The
stacked score moved from `0.269` (mismatched stacker) to `0.249` (corrected).

### Can publication-time data add value where EPSS cannot? (report only)

`python src/day0_value.py` runs two checks and writes `results/real/day0_value.json`. Nothing is selected from them.

**Before EPSS arrives.** CVEs with no EPSS score within 31 days of publication cannot be ranked by EPSS at all.

| Period | CVEs without early EPSS | Exploited among them | Model PR-AUC on them | EPSS on them |
|---|---|---|---|---|
| 2024 test (frozen study) | 5,345 (13.5%) | 21 of 149 (14.1%) | 0.077 [0.014, 0.208] (XGBoost, no EPSS input) | 0.004 (random) |
| 2025 Jan–Oct (initial receipts) | 983 (2.5%) | 0 of 158 | not measurable | — |

On 2024 the model ranks these CVEs about 20 times better than chance (paired gap over EPSS `+0.073`
`[+0.010, +0.204]`, only 21 positives). The 2024 study features include later NVD enrichment, so this is an upper
estimate. By 2025 EPSS covered 97.5% of new CVEs within 31 days and none of the uncovered ones were exploited, so the
gap the model could fill has almost closed.

**Vendor upper bound.** Initial NVD records never carry a CPE vendor. Adding the *true*, later-enriched vendor
(frequency, smoothed KEV rate and KEV count, out-of-fold on training) to the receipt model raises its 2024 validation
PR-AUC only from `0.045` to `0.049` (mean of 3 seeds). Extracting the vendor from the description text cannot do better
than the true vendor, so that extractor was **not built**. The gap between the frozen study (`0.187` without EPSS on
2024) and initial records (`0.045`) comes from fields NVD adds later, chiefly the reference count, not from vendor names.

### Uncertainty and training-score correction

`python -c "import sys; sys.path.insert(0,'src'); import uncertainty; uncertainty.frozen_study()"` writes paired
CVE and inventory intervals. There are 2,000 bootstrap replicates, seed 42. CVE sampling is stratified with fixed
class counts and shared row draws across models. It holds the fitted models fixed and does not account for vendor
correlation or future shifts. Inventory intervals instead resample network seeds with CVEs fixed.

- 2024 planner AP: **0.314**, 95% interval **[0.238, 0.396]**.
- Paired AP gap versus EPSS: **+0.049**, interval **[-0.036, +0.136]**; the point advantage is uncertain.
- ML + ILP exposure-coverage gaps at 10/20/30% budgets: **+9.3 [8.8, 9.7]**, **+4.0 [3.6, 4.4]**,
  **-1.5 [-1.9, -1.1]** percentage points, conditional on the fixed test CVEs.

Training-row scores now fit vocabulary, frequencies, missing-value median, scaling and optional PCA inside each OOF
fold. `python src/repair_oof.py` repairs the selected planner's stored training probabilities and reruns simulate and
evaluate. The deployed fitted model and held-out 2024 scores are unchanged. These retrospective cross-fitted scores
still use a calibrator fitted on later validation data; they are not causal historical deployment scores.

### Operational catalogue and explanations

The downloader retains non-rejected CVEs without CVSS v3. Run `python src/refresh.py --backfill-complete` once to
recover records omitted by the old filter; completed windows are cached. Missing publication numeric CVSS uses the
training median; categories stay unknown. Display CVSS fallback is 5.0 and unknown impact uses maximum impact weight;
neither is an observed score. API responses include `cvss_missing`.

Current product/range corrections and withdrawals affect uploaded inventories while frozen study rows and probabilities
remain available for reproducible evaluation. Windows unresolved matches now include CVE IDs for vendor/scanner review.
The API preserves grouped base TreeSHAP and adds `stack_explanation`: exact interventional Shapley values for the
three logistic-stacker inputs, in final probability units. Base feature explanations and nonlinear stacker explanations
are distinct. Stored training scores are explicitly distinguished from full fitted-model explanations.

### Scheduled operation and recovery

- `powershell -ExecutionPolicy Bypass -File scripts/install_refresh_task.ps1` installs a daily **03:00** task with
  missed-run catchup, no overlap, and a six-hour limit. It runs while the current Windows user is signed in, through
  pythonw when available. It was installed and verified Ready on this checkout. Add `-Remove` to uninstall.
- `python serve.py 8000 --dataset real --no-browser` supervises the server and reloads it after an atomic live-catalogue
  update. `start.bat` uses this supervisor. A reconnect may be needed for an in-flight request at restart.
- `data/local/refresh_status.json` records running/success/failure and, on failure, the error message (`detail`).
  `/api/health` and the website show stale (>48 hours) and failed-refresh indicators. They are local/dashboard alerts;
  no email delivery is configured.
- The scheduled refresh had not succeeded since 22 November 2026. On 18 December every NVD request failed with
  `CERTIFICATE_VERIFY_FAILED: certificate has expired`: NVD now serves a newer Let's Encrypt chain, and the Windows
  certificate store still held an expired ISRG Root X2 certificate (cross-signed by ISRG Root X1, expired 2025-09-15),
  which OpenSSL preferred over the valid chain.
  `ingest_real.tls_context()` now leaves expired certificates out of the Windows store it trusts; certificate errors
  fail at once instead of retrying.
- `python manage.py verify-backup data/local/backups` backs up the live SQLite database, restores to an isolated
  temporary file, checks integrity/foreign keys and compares all table contents. The rehearsal passed without
  overwriting production. Existing backup/restore instructions below still apply.

### Real pilot workflow (data deferred by the team)

```
python src/pilot.py plan data/local/pilot_inventory.csv --output data/local/pilot-001 --budget-hours 20 --downtime-hours 4
# Fill the generated outcomes.csv with measured success/failed/skipped status, effort, downtime and notes.
python src/pilot.py report data/local/pilot-001
```

The frozen plan records input/model/catalogue hashes, matching assumptions and both ML/EPSS ILP plans. Budget units
are the existing effort-plus-downtime-penalty cost convention; downtime is also constrained separately. Outcome reports
include pending observations, estimation errors and budget overruns. Use a new output directory for each pilot.
No patch is installed by this CLI. No real-world savings, scanner-verified closure or causal baseline advantage is
claimed without measured pilot evidence. The user chose to supply pilot data later.

### Report, slides and viva

Conventional [final report](docs/final_report.pdf), [slides](docs/presentation.pdf), editable HTML versions in `docs/`,
and [viva preparation](docs/viva.md) describe the implemented system, synopsis deviations and negative findings.
Regenerate with `python scripts/build_report.py` after final evidence changes (optional `requirements-report.txt`).
The Spaces slide editor failed before saving content; local PDF slides and editable HTML are supplied instead.
The website's evidence page and `/api/model` expose the same intervals and later-period regression.

Remaining evidence gaps: verified historical publication records; real pilot observations when supplied; usable vendor
bounds for unresolved Windows CVEs; dependence-aware and retraining uncertainty. Startup/GA latency targets from the
synopsis are not newly certified by these experiments.

### Drift Guard, SBOM Ingestion & Non-Linear Optimizer Upgrades

- **Distribution-shift Drift Guard (`src/drift.py`, `src/refresh.py`):** Two checks run before scoring `live_cves.parquet`. *Routing* compares new records with the enriched training data: initial NVD receipts never carry CPE vendor/product (`0.0% -> 100.0%`, `AV=unknown 0.0% -> 27.2%`), so every receipt batch goes to `XGBoost + CySecBERT + Receipt + EPSS` (`receipt_model.joblib`). *Monitoring* compares them with the 2024 initial receipts that model was trained on (`receipt_reference_profile` in the bundle), so it flags real change rather than the receipt format. On 18 December 2026 (`170,166` CVEs) it reports `moderate`: missing CWE fell from `91.5%` in 2024 receipts to `25.2%`; missing CVSS vectors (`34.4% -> 27.2%`) and CVSS scores (`PSI 0.025`) are stable. Absolute missingness levels only count when the reference is below them, shifts count in both directions, and CVSS scores filled in for records without a vector are left out of the PSI (they had pushed the routing PSI to `0.1997`; it is `0.098` without them). `/api/health`, `/api/model` and the Risk Model page show both checks (`drift`, `receipt_drift`).
- **Enterprise SBOM / Scanner Upload & Full Catalog (`src/inventory_import.py`, `server.py`, `web/upload.js`):** Accepts CycloneDX, SPDX, Trivy, and Grype JSON alongside CSV (these formats carry no exposure or criticality, so Trivy, Grype and CycloneDX findings default to `internet` / criticality 4 and SPDX packages to `internal` / 3) (with sample Trivy JSON generator `/api/sample_sbom`), lifts the 40-product upload limit on the real dataset to match across all `24,335` NVD products (`7,468` with open post-2022 CVEs), and parses optional `upstream_host`, `service_group`, and `mitigation` (`waf` ×0.50, `allowlist` ×0.55, `segmented` ×0.60, `mfa` ×0.70, `edr` ×0.75 on exposure; combined controls multiply, floored at ×0.25; assumed weights, not measured) columns (`topology_source="given"` when `upstream_host` is supplied).
- **Non-Linear Multi-Objective Optimization & Wave Rollout (`src/optimize.py`, `src/planner_worker.py`, `server.py`, `web/pages.js`):** Adds transitive multi-hop attack-path propagation (`build_ext`), same-host reboot downtime consolidation (`batch_dt`), HA service-group concurrency limits (`ha_groups`), chance-constrained effort uncertainty (`robust_sigma`), 3-objective NSGA-II (`(-risk, cost, downtime)` via `obj3`), and phased Wave 1 / 2 / 3 scheduling + JSON remediation playbook export (`/api/waves`). ILP is linear, so with batching, robust budget or HA limits switched on, the ILP (and EPSS + ILP) picks are refilled through a constraint-aware greedy pass (`enforce_constraints`) to keep every plan feasible. In the planner, 3-objective mode still returns the highest-risk-removed plan within budget, and now also lists up to five other in-budget plans from the same front that no other plan beats on both risk removed and downtime (`tradeoffs` in `/api/plan`, table "Risk vs downtime within this budget"). On the real-data inventory at a 20% budget (25% downtime limit): `60.4%` of modelled risk at `104.9 h` downtime, `51.1%` at `61.1 h`, `44.8%` at `40.1 h`, `33.9%` at `12.8 h`, `8.5%` at `0 h`. Other strategies ignore the mode, and the page says so. Multi-hop propagation changed the attack-path objective, so the attack-path results above were rerun with `python src/evaluate.py --dataset real --extended-only` (and `--dataset synthetic`).

Final follow-up verification: 39 baseline + 9 upgrade unit/HTTP integration tests pass; JavaScript syntax checks (`node --check`) pass across all `web/*.js` files. The pilot fixture is local test data, not a real pilot.
