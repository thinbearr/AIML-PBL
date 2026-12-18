# Viva preparation

**What does the model predict?** Addition to CISA KEV within 365 days of publication. It does not predict every exploitation event, and absence from KEV does not prove safety.

**Why average precision?** Only about 0.5% of the frozen study is positive. Accuracy would reward predicting everything negative. Average precision summarizes ranking quality for that rare positive class.

**Why is the planner XGBoost when the text forest has a better test score?** Selection uses the mean 2022/2023 validation AP. Choosing the text forest from its 2024 score would use the held-out test to select the model.

**What does EPSS predict?** FIRST's EPSS estimates exploitation in the next 30 days. Our target is KEV addition within 365 days. We compare ranking and use the historical percentile in a logistic stacker; the two targets are not interchangeable.

**What is the fair planning baseline?** EPSS + ILP with identical costs, constraints and risk aggregation. Comparing only with EPSS-sorted confounds the optimizer's benefit with the model's benefit.

**Why not sum CVE probabilities in a cumulative patch?** A sum can let thousands of small risks overwhelm a few high risks. The patch benefit uses the probability of at least one impactful CVE event, multiplied by criticality and exposure. Independence is an assumption.

**Does ML always beat EPSS?** No. At a 30% budget it loses in the frozen 2024 benchmark, and the paired 2024 CVE-level AP interval crosses zero. On 2025 initial NVD receipts (`n=39,639`), the frozen enrichment-trained model drops to `0.015` PR-AUC. The receipt-aware model stacked with EPSS scores `0.249` [0.191, 0.324] against EPSS `0.271` (paired gap `-0.022`, interval [-0.088, +0.037] includes zero). It was `0.269` before we fixed its stacker, which had been fitted to scores from a different model than the one deployed. On its own, before the EPSS stacker, the receipt model scores only `0.036`: the stacked score is almost entirely EPSS. It removes the collapse; it does not beat EPSS.

**Why did the 2025 score collapse, and what did the receipt model change?** Historical NVD records (`<=2023`) were enriched after publication (`0%` unknown CPE vendor/product), whereas initial 2025 receipts arrive with `100%` unknown CPE vendor/product, `27%` missing CVSS vectors, and `CVSS v4.0` vectors that the earlier parser skipped. `src/receipt_model.py` trains only on pre-2025 data (`<=2023` masked to receipt-like missingness + `2024` receipts; 2024 validation chose `xgb_receipt` `0.0463` over `hgb_receipt` `0.0448`) on inputs that exist in initial records. It was designed after the 2025 collapse had been seen, so 2025 is not a blind test for it. `src/drift.py` runs two checks: against the enriched training data it detects receipts (every batch, since receipts never carry CPEs) and routes them to the receipt model; against the 2024 receipts that model was trained on it monitors real change. In December 2026 it reports one: missing CWE fell from 91.5% in 2024 receipts to 25.2%.

**Then where does the model add value on new CVEs?** Mainly where EPSS has no score yet. In the 2024 test year, 13.5% of CVEs (21 of 149 exploited) had no EPSS within 31 days; the model ranked them at `0.077` PR-AUC against `0.004` for chance, a wide interval because there are only 21 positives, and with enriched 2024 features. By 2025 EPSS covered 97.5% of new CVEs within 31 days and none of the uncovered ones were exploited. We also tested whether recovering the vendor from descriptions would help: even the true vendor raised the receipt model's 2024 validation PR-AUC only from `0.045` to `0.049`, so we did not build it (`python src/day0_value.py`).

**Why use NSGA-II when ILP already solves single-budget knapsack?** Linear ILP cannot express these non-linear cross-host and cross-patch constraints (in the planner, ILP picks are refilled through a constraint-aware greedy pass when they are switched on): (1) multi-hop attack-path propagation where patching an internet ingress reduces risk transitively on DMZ and internal tiers, (2) host-level reboot downtime consolidation (`max + 0.15 * remainder`), (3) high-availability (`service_group`) concurrency limits preventing simultaneous downtime across peer nodes, (4) chance-constrained robust effort (`cost + 1.645 * sigma * sqrt(sum cost^2)`), and (5) true 3-objective Pareto fronts over `(-risk_removed, effort, downtime)` (the planner lists the in-budget risk/downtime trade-offs, e.g. 60.4% of risk at 104.9 h downtime or 51.1% at 61.1 h on the real inventory at a 20% budget) plus phased Wave 1/2/3 rollout scheduling.

**The batching 0.15, HA half-offline, hop 0.5 and control weights are hand-picked. Do the results depend on them?** Not at the reported settings (`python src/evaluate.py --dataset real --constants-only`). Changing one at a time on the 20 inventories keeps ML + ILP ahead of EPSS + ILP by +3.9 to +4.4 points, and NSGA-II within 0.1 points of ILP on the attack-path objective. At the 25% downtime limit the hour budget binds first, so the batching share changes no plan. The check also found a weakness: with a 10% downtime limit EPSS + ILP draws level (−0.17 ±0.28 without batching) or leads by about one point with batching on.

**What is the main validity gap?** Historical NVD training records contain post-publication enrichment rather than archival Day-0 receipts. Operational predictions use initial receipt fields (`<=2024` Day-0 masked training + `2024` real receipts) routed dynamically via Drift Guard while keeping the frozen 2024 benchmark untouched for reproducibility.

**Why are recent labels null?** A negative label needs the entire 365-day observation window. A recent CVE's outcome is not yet observable even when no KEV addition is currently recorded.

**What do the confidence intervals mean?** CVE intervals resample the fixed test rows, stratified by class. Inventory intervals resample simulated networks while holding the CVEs fixed. Neither covers model refitting uncertainty or future drift.

**How does the explanation relate to the probability?** TreeSHAP explains the base classifier's features. A separate exact Shapley calculation over three inputs explains the logistic stacker's final probability. Training-row stored OOF scores can differ from the final fitted model explanation.

**Is there evidence of real patching savings?** Not yet. The pilot workflow freezes plans and accepts measured outcomes, but real inventory and outcomes are deferred. A successful operator-reported patch is not proof that an attack was prevented.

**What changed from the synopsis?** The dashboard is a standard-library Python server with vanilla JS; ILP uses scipy/HiGHS; NSGA-II is implemented locally; EPSS became a stacker input as well as a baseline. These deviations and all post-test experiment changes are disclosed.

**Suggested demonstration:** show data provenance and unknown recent labels; upload a versioned inventory; inspect unresolved Windows matches; compare ML + ILP and EPSS + ILP at equal budgets; inspect base and stacker explanations; show the 30% loss, later regression and confidence intervals; finish with the deferred pilot workflow.
