# Viva preparation

**What does the model predict?** Addition to CISA KEV within 365 days of publication. It does not predict every exploitation event, and absence from KEV does not prove safety.

**Why average precision?** Only about 0.5% of the frozen study is positive. Accuracy would reward predicting everything negative. Average precision summarizes ranking quality for that rare positive class.

**Why is the planner XGBoost when the text forest has a better test score?** Selection uses the mean 2022/2023 validation AP. Choosing the text forest from its 2024 score would use the held-out test to select the model.

**What does EPSS predict?** FIRST's EPSS estimates exploitation in the next 30 days. Our target is KEV addition within 365 days. We compare ranking and use the historical percentile in a logistic stacker; the two targets are not interchangeable.

**What is the fair planning baseline?** EPSS + ILP with identical costs, constraints and risk aggregation. Comparing only with EPSS-sorted confounds the optimizer's benefit with the model's benefit.

**Why not sum CVE probabilities in a cumulative patch?** A sum can let thousands of small risks overwhelm a few high risks. The patch benefit uses the probability of at least one impactful CVE event, multiplied by criticality and exposure. Independence is an assumption.

**Does ML always beat EPSS?** No. At a 30% budget it loses in the frozen benchmark. The paired 2024 CVE-level AP interval crosses zero. The later publication-input test is substantially worse than EPSS.

**What is the main validity gap?** Historical NVD records may contain later enrichment. Operational predictions use initial receipt fields. NVD returned no initial receipt events for the training years, so the isolated historical publication study stops rather than train on substituted enriched fields.

**Why are recent labels null?** A negative label needs the entire 365-day observation window. A recent CVE's outcome is not yet observable even when no KEV addition is currently recorded.

**What do the confidence intervals mean?** CVE intervals resample the fixed test rows, stratified by class. Inventory intervals resample simulated networks while holding the CVEs fixed. Neither covers model refitting uncertainty or future drift.

**How does the explanation relate to the probability?** TreeSHAP explains the base classifier's features. A separate exact Shapley calculation over three inputs explains the logistic stacker's final probability. Training-row stored OOF scores can differ from the final fitted model explanation.

**Is there evidence of real patching savings?** Not yet. The pilot workflow freezes plans and accepts measured outcomes, but real inventory and outcomes are deferred. A successful operator-reported patch is not proof that an attack was prevented.

**What changed from the synopsis?** The dashboard is a standard-library Python server with vanilla JS; ILP uses scipy/HiGHS; NSGA-II is implemented locally; EPSS became a stacker input as well as a baseline. These deviations and all post-test experiment changes are disclosed.

**Suggested demonstration:** show data provenance and unknown recent labels; upload a versioned inventory; inspect unresolved Windows matches; compare ML + ILP and EPSS + ILP at equal budgets; inspect base and stacker explanations; show the 30% loss, later regression and confidence intervals; finish with the deferred pilot workflow.
