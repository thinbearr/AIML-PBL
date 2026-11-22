"""Generate the conventional academic report, PDF slides, editable HTML, and viva notes from saved evidence.

Optional document dependencies: reportlab, pypdf, pymupdf. No models are trained by this command.
"""
import html
import json
from pathlib import Path

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs"


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def build():
    metrics = read("results/real/model_metrics.json")
    later = read("results/publication/later_period.json")
    uncertainty = read("results/real/cve_uncertainty.json")
    inv = read("results/real/inventory_uncertainty.json")
    summary = pd.read_csv(ROOT / "results/real/backtest_summary.csv")
    sensitivity = pd.read_csv(ROOT / "results/real/sensitivity_summary.csv")
    p, e = later["models"]["legacy_planner"], later["models"]["epss"]
    interval = lambda x: f"[{x[0]:.3f}, {x[1]:.3f}]"
    authors = "Madhur Rishi Sikarwar (1RV24IS067) and Mayur M Deekshith (1RV24IS069)"
    title = "Cost-Sensitive, Exploit-Aware Vulnerability Prioritization"
    pages = []
    def page(heading, paragraphs, table=None):
        pages.append({"title": heading, "paragraphs": paragraphs, "table": table})
    page(title, ["Final technical report | IS353IA | Academic year 2026-2027", authors,
        "Department of Information Science and Engineering, RVCE", "Evidence snapshot: 22 November 2026",
        "This report describes the implemented system, its measured results and its remaining validity limitations. It is not a claim of deployment success on a real organization. The real inventory pilot workflow is ready; measured pilot observations will be supplied later.",
        "Abstract. The system predicts addition to CISA KEV within 365 days and turns CVE probabilities into host/product patch benefits. Greedy, ILP and NSGA-II select feasible plans under effort, downtime and dependency constraints. The frozen 2024 study reports planner PR-AUC 0.314 and a 4.0 percentage-point exposure-coverage improvement over EPSS + ILP at a 20% budget. These findings are conditional on simulated inventories and historically enriched NVD features. A later-period test with original receipt features exposes a substantial distribution mismatch, reported below. A publication-time training replacement is blocked by missing historical receipt records."])
    page("1. Problem, objectives and scope", [
        "A severity ranking does not account for patch effort or the likelihood that a vulnerability enters an exploitation catalog. The project asks which host/product updates should be selected when a maintenance window cannot accommodate all updates. Each selected patch may close several CVEs and may require an operating-system update first.",
        "The prediction target is precisely P(CVE added to CISA KEV within 365 days of publication). KEV membership is a proxy for observed exploitation, not a complete record of every attack. A negative label means no qualifying catalog addition was observed; it does not prove that the vulnerability was never exploited.",
        "The implementation covers ingestion, feature preparation, model comparison, calibration, inventory matching, risk aggregation, optimization, temporal backtesting, explanations, and a local/team web application. It reads public vulnerability data and user-provided inventory exports. It does not scan networks or install patches.",
        "Research success is assessed against severity and EPSS baselines at equal budgets. EPSS + ILP is the primary planning comparator because it isolates the model difference while holding the optimizer constant. Inventories, costs and topology in the published benchmark remain simulated."])
    page("2. Data provenance and observability", [
        "The frozen real study contains 116,369 CVEs and 581 positive outcomes. Training contains 47,925 CVEs through 2022; validation contains 28,815 CVEs from 2023; the 2024 test contains 39,629 CVEs and 149 positives. Historical CVEs earlier than 2020-11-03 are excluded because their one-year outcome window precedes the KEV launch.",
        "A label becomes observable only after the full 365-day window has elapsed relative to the KEV catalog release. More recent CVEs have a null label. The API and interface display 'Not yet observable', rather than treating these records as negatives.",
        "EPSS uses the first archived snapshot on or after publication, at most 31 days later. Otherwise epss_known is zero. Operational refresh may use the latest snapshot only inside that same window. This is a bounded decision-time convention, not a claim that EPSS was available at the publication instant. FIRST describes EPSS as a probability of exploitation in the next 30 days; its horizon differs from this project's 365-day KEV target [1].",
        "The historical study retains the original downloaded NVD feature values. Those may contain enrichment added after publication. Live scoring instead extracts fields from initial NVD receipt events. The mismatch is an explicit validity limitation, not a hidden preprocessing detail.",
        "The receipt archive query returned 0% coverage for 2020-2022, 16.0% for 2023 and 100% for 2024. The isolated publication study refuses to train with no training-period receipts. Completing that study requires another verifiable historical archive; current enriched values cannot substitute for missing original values."])
    page("3. Models, selection and calibration", [
        "Candidate models are logistic regression, a readable decision tree, random forest, histogram gradient boosting and XGBoost. Text variants use CySecBERT description embeddings (768 dimensions), reduced to 64 PCA components for random forest, XGBoost and a linear probe. CySecBERT is a domain-adapted cybersecurity language model [2].",
        "The deployed base model is selected by the highest mean average precision over rolling validation years 2022 and 2023. The 2024 test does not select the model. XGBoost was selected; random forest with CySecBERT performed better on 2024 but was not promoted on that basis.",
        "The planner's logistic stacker combines the base-model log odds, EPSS percentile and EPSS availability. It is fitted on the most recent validation year. The recent-year versus pooled calibration experiment selects by validation Brier score. The deployed recent-year approach reports test Brier 0.003038; pooled calibration reports 0.003199 and lower test PR-AUC.",
        "Training-row probabilities now refit TF-IDF vocabulary, vendor/product frequencies, missing-value median, optional PCA and the classifier inside each of five stratified folds. These are cross-fitted retrospective scores, not a causal historical deployment simulation; the final calibrator still uses the later validation year. Held-out 2024 scores and the deployed model file remain unchanged.",
        "Protocol disclosure. Rolling selection was introduced after an earlier test observation. The optional 20% missing-enrichment stress experiment was also added after the 2024 gap was observed and remains OFF by default. Both rules selected XGBoost in the saved diagnostic. The later evaluation protocol was committed before its first scoring run, after the 2024 results were already known."])
    model_rows = [["Model", "2022 val", "2023 val", "2024 AP"]]
    for k in ("xgboost","xgboost_bert","gradient_boosting","rf_bert","random_forest","bert_logreg","logreg","decision_tree"):
        m = metrics[k]
        model_rows.append([metrics["_meta"]["model_names"][k], f"{m['fold_a_pr_auc']:.3f}" if "fold_a_pr_auc" in m else "--", f"{m['val_pr_auc']:.3f}", f"{m['pr_auc']:.3f}"])
    model_rows += [["Planner: XGBoost + EPSS", "", "", f"{metrics['planner']['pr_auc']:.3f}"], ["EPSS baseline", "", "", f"{metrics['epss_baseline']['pr_auc']:.3f}"]]
    u = uncertainty["models"]["planner"]
    page("4. Frozen 2024 prediction results", [
        "AP denotes average precision, reported as PR-AUC throughout this project. Accuracy is not a headline metric because the positive class is rare. The table includes the readable decision tree, which is not a planner-selection candidate.",
        f"The planner's 95% CVE-bootstrap AP interval is {interval(u['pr_auc_ci95'])}. Its paired AP difference against EPSS is {u['paired_ap_gap']:.3f}, with interval {interval(u['paired_ap_gap_ci95'])}. The interval crosses zero, so the point estimate alone does not establish a reliable CVE-level improvement.",
        "Intervals use 2,000 paired stratified CVE bootstrap replicates with seed 42, conditional on the observed class counts and fitted models. They exclude retraining uncertainty, vendor-level correlation and future distribution shift. Model Brier scores are stored alongside AP; raw uncalibrated classifier Brier values should not be confused with the planner's calibrated Brier score."], model_rows)
    page("5. Patch benefits and constrained optimization", [
        "For CVE j on a host, q_j = p_j multiplied by normalized C/I/A impact. A patch's benefit is criticality × exposure_weight × (1 - product_j(1 - q_j)). This union formula limits the domination of cumulative updates that close many low-probability CVEs. It assumes independent CVE events; correlated vulnerabilities can violate that assumption.",
        "The configured exposure weights are internet 1.0, DMZ 0.6 and internal 0.3. Cost equals effort hours plus downtime hours × criticality × downtime penalty. The user-facing hour budget therefore represents the model's cost-hour convention, while a separate constraint limits downtime. Supplied effort and downtime measurements replace configured estimates.",
        "The linear ILP maximizes total patch benefit under cost, downtime and prerequisite constraints. Greedy supplies a fast heuristic. NSGA-II searches for cost/risk tradeoffs and supports the nonlinear attack-path extension. ILP is solved with scipy/HiGHS; NSGA-II is implemented in the repository. Every returned plan is checked for feasibility.",
        "The benchmark compares Random, CVSS-sorted, EPSS-sorted, EPSS + ILP, ML + Greedy, ML + ILP and ML + NSGA-II on the same inventories. The attack-path extension changes the objective and is reported separately from the additive ILP comparison."])
    coverage = [["Budget", "ML + ILP", "EPSS + ILP", "Paired gap, 95% interval"]]
    for record in inv["budgets"]:
        b = record["budget_frac"]
        get = lambda strategy: summary[(summary.budget_frac==b)&(summary.strategy==strategy)].iloc[0]
        ml, ep = get("ml_ilp"), get("epss_ilp")
        coverage.append([f"{b:.0%}",f"{ml.exposure_mean:.1f}% ± {ml.exposure_std:.1f}",f"{ep.exposure_mean:.1f}% ± {ep.exposure_std:.1f}",f"{record['mean_gap_points']:+.1f} {interval(record['gap_ci95'])}"])
    worst = sensitivity.loc[sensitivity.gap_points.idxmin()]
    page("6. Planning results and sensitivity", [
        "Exposure coverage counts each host/product fix containing at least one later-KEV CVE once. The table shows mean and standard deviation across 20 simulated inventories. Paired gap intervals resample inventory seeds while keeping the CVEs and model fixed. These are different from the CVE-bootstrap intervals on the previous page.",
        "At a 30% budget the deployed ML + ILP strategy underperforms EPSS + ILP. The project therefore does not claim universal dominance. The same result must remain visible in the report, README and website.",
        f"Sensitivity varies exposure weights and base effort by ±50% with a fixed absolute budget. The weakest saved case is {worst.parameter} × {worst.factor:g}: ML coverage {worst.ml_ilp:.2f}%, EPSS coverage {worst.epss_ilp:.2f}%, gap {worst.gap_points:+.2f} percentage points. Cost assumptions can reverse the comparison.",
        "Runtime figures depend on the local machine and concurrent work. The stored run-level files retain timings; this report does not claim that the synopsis's startup and interactive genetic-algorithm latency targets have been independently achieved."], coverage)
    page("7. Later-period check and distribution mismatch", [
        f"The declared later test is 2025-01-01 through 2025-10-31, using KEV release {later['kev_release'][:10]}. All outcomes have a complete 365-day window. The current evaluated cohort contains {later['n']:,} CVEs and {later['positives']} positive outcomes. Receipt coverage is {later['receipt_coverage']:.1%}.",
        f"The frozen planner scores AP {p['pr_auc']:.3f}, 95% interval {interval(p['pr_auc_ci95'])}, and Brier {p['brier']:.6f}. EPSS scores AP {e['pr_auc']:.3f}, interval {interval(e['pr_auc_ci95'])}, and Brier {e['brier']:.6f}. The paired AP gap is {p['paired_ap_gap']:+.3f}, interval {interval(p['paired_ap_gap_ci95'])}.",
        "This test uses original receipt fields, whereas the historical model learned from enriched records. The result exposes a combined temporal and feature-distribution shift; it cannot identify the individual causal contribution of each. No model or setting has been selected using these later test scores, and no default switch was made.",
        "During verification, two implementation corrections were made after preliminary scoring: provider-prefixed CVSS vectors are parsed correctly, and missing CVSS uses the trained historical median for the frozen legacy model. The operational archive was also backfilled to recover CVEs previously excluded for missing CVSS v3. Final results include these disclosed data/parser corrections. Preliminary outputs are not treated as separate confirmatory tests.",
        "A fully publication-time historical replacement remains incomplete. The implemented isolated workflow, protocol hash and receipt coverage manifest make the blocker reproducible. A future reconstruction must verify original values before fitting models, and must declare a fresh evaluation period if any selection policy changes."])
    page("8. Operational scoring, matching and explanations", [
        "Incremental ingestion downloads new NVD publication windows and last-modified windows, refreshes KEV when the cache is older than a day, and retries missing EPSS snapshots. Initial receipt events supply model predictors; current NVD CPE records supply inventory matching metadata. These two uses are intentionally separated.",
        "CVEs without CVSS v3 are now retained. Their absent publication-time numeric score uses the training median; categories remain unknown. The operational display uses a documented fallback score of 5.0, and unknown impact receives the maximum impact weight to avoid silently dropping uncertain vulnerabilities. Neither fallback is asserted to be an observed CVSS score.",
        "Current corrections and withdrawals update operational inventory matching, while the historical evaluation and its stored probabilities remain frozen. Windows Server matching accepts an OS build or known KB number and uses NVD range bounds when they exist. Unresolved matches remain possible exposures and include explicit CVE identifiers for manual checking. IIS is serviced through the host operating system.",
        "Grouped TreeSHAP explains the tree classifier, including the CySecBERT components where used. A separate exact three-input Shapley calculation explains the logistic EPSS stacker's final probability. The API preserves contrib: [{group, delta}] and adds stack_explanation. It does not incorrectly describe nonlinear composition of base TreeSHAP as exact full-pipeline feature SHAP.",
        "For training CVEs, the API returns stored out-of-fold probabilities and explicitly distinguishes the final fitted model's explanation. Withdrawn CVEs may remain visible as frozen historical records but do not enter new operational inventories."])
    page("9. Pilot workflow and operations", [
        "The pilot CLI freezes the inventory input hash, model hash, catalogue hash, matching report and both ML + ILP and EPSS + ILP plans under explicit budgets. It exports an outcome template for the selected ML plan. The report reconciles success, failure, skipped patches, measured effort and downtime, pending observations, estimation errors and budget overruns.",
        "The user has deferred real pilot data. No real patch success rate, measured cost saving or real-world exploitation reduction is reported. The unexecuted baseline is a planning counterfactual, not a measured causal comparison. Operator-reported success is also not equivalent to scanner-verified vulnerability closure.",
        "SQLite remains the persistence layer. Owners can reset passwords only within their authorized workspace scope; active sessions are revoked. Consistent online backups use SQLite's backup API. The restore rehearsal copies a backup into an isolated database, checks integrity and foreign keys, compares every table, and leaves the production database untouched.",
        "The installed Windows task runs daily at 03:00 while the owner is signed in, with missed-run catchup and overlapping runs disabled. The refresh writes a local status record; health/API and website show stale or failed refreshes. serve.py supervises server.py and restarts it after a completed atomic catalogue replacement. A brief reconnect may be needed for an in-flight request; persisted workspaces survive.",
        "Reproduction: run python -m unittest discover -s tests; python src/refresh.py for incremental scoring; python serve.py 8000 --dataset real --no-browser for supervised serving; python manage.py verify-backup data/local/backups for a restore rehearsal. Training is opt-in through --retrain. Credentials, raw downloads and pilot data stay outside git."])
    page("10. Synopsis alignment and remaining work", [
        "The implemented project covers the synopsis's data pipeline, cost-sensitive models, calibrated probabilities, simulator, three optimizers, backtests, sensitivity analysis, explanations and dashboard. It additionally includes CySecBERT, XGBoost, inventory uploads, live scoring, accounts and operational backups.",
        "Several implementation choices differ from the proposal: the web application uses a Python standard-library server and vanilla JavaScript instead of Streamlit; ILP uses scipy/HiGHS instead of PuLP or OR-Tools; NSGA-II is implemented locally instead of using pymoo/DEAP. EPSS is now both a fair baseline and a stacker input, whereas the original synopsis proposed using it only as a baseline.",
        "The main unresolved research requirement is historical publication-time reconstruction. The archive coverage audit prevents an invalid replacement fit. Additional future work includes a real inventory pilot after data arrives, stronger dependence-aware uncertainty estimates, and vendor evidence for Windows CVEs with no usable build ranges. These limitations cannot be removed by adding UI features.",
        "The defensible conclusion is that the project implements and tests a complete prioritization pipeline and shows conditional benefits in a frozen retrospective benchmark. It does not yet establish robust superiority for fresh CVEs or verified operational savings. The later test regression and the uncertain CVE-level advantage are part of the result.",
        "References and evidence. [1] FIRST EPSS: https://www.first.org/epss/ . [2] Bayer et al., CySecBERT, 2022: https://arxiv.org/abs/2212.02974 . NVD API: https://nvd.nist.gov/developers/vulnerabilities . CISA KEV feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json . Local evidence: results/real/model_metrics.json, cve_uncertainty.json, inventory_uncertainty.json, sensitivity_summary.csv; results/publication/later_period.json; data/raw/publication_manifest.json; docs/publication-study-protocol.json."])
    slides = [
        {"title":title, "paragraphs":["IS353IA | RVCE | 22 November 2026", authors, "Predict KEV addition, then choose feasible patch plans."]},
        {"title":"The planning problem", "paragraphs":["A CVSS ranking ignores patch effort, downtime and dependencies.","Estimate P(CVE enters KEV within 365 days).", "Choose host/product updates under a limited maintenance budget."]},
        {"title":"Data and outcome windows", "paragraphs":["Frozen study: 116,369 CVEs; 581 positives.","Train through 2022, validate on 2023, test on 2024.","Recent CVEs have unknown outcomes until all 365 days are observable.","Historical enrichment and publication-time inputs are different distributions."]},
        {"title":"Model selection and calibration", "paragraphs":["Rolling 2022/2023 validation selected XGBoost.","Logistic stacker combines model log odds, EPSS percentile and availability.","CySecBERT models are evaluated; a better 2024 score does not authorize promotion.","Optional stress selection remains off."]},
        {"title":"2024 model evidence", "paragraphs":["Planner AP 0.314; EPSS AP 0.265; CVSS AP 0.010.", f"Planner AP 95% interval: {interval(u['pr_auc_ci95'])}.",f"Paired AP gap interval vs EPSS: {interval(u['paired_ap_gap_ci95'])}.","The point-estimate advantage is uncertain at CVE level."]},
        {"title":"Risk and optimization", "paragraphs":["Patch benefit = criticality × exposure × P(at least one impactful CVE exploited).", "Greedy, ILP and NSGA-II enforce budget, downtime and prerequisite constraints.","EPSS + ILP is the like-for-like comparison.","Independence and cost assumptions remain limitations."]},
        {"title":"Planning results", "paragraphs":["Mean exposure coverage over 20 simulated inventories.","10% budget: ML + ILP 35.0%; EPSS + ILP 25.7%.","20% budget: ML + ILP 50.5%; EPSS + ILP 46.5%.","30% budget: ML + ILP 62.2%; EPSS + ILP 63.6%.","The model does not win at every budget."]},
        {"title":"Later-period regression", "paragraphs":[f"January-October 2025: {later['n']:,} CVEs, {later['positives']} positive outcomes.",f"Publication inputs: frozen planner AP {p['pr_auc']:.3f}; EPSS AP {e['pr_auc']:.3f}.",f"Paired gap 95% interval: {interval(p['paired_ap_gap_ci95'])}.","Report-only test; no replacement selected from this result."]},
        {"title":"Publication-time training blocker", "paragraphs":["NVD receipt coverage: 0% in 2020-2022, 16% in 2023, 100% in 2024.","The separate training workflow stops when original training records are absent.","A verified historical archive is needed before retraining.","Preliminary scoring exposed parser/fallback bugs; corrections are disclosed."]},
        {"title":"Live scoring and explanation", "paragraphs":["Incremental NVD/KEV/EPSS refresh; retained CVEs without CVSS v3.","Current ranges and withdrawals update inventory matching.","TreeSHAP explains base groups; exact stacker Shapley explains final probability.","Windows build uncertainty is explicit; IIS is serviced by the OS."]},
        {"title":"Pilot and operations", "paragraphs":["Pilot workflow freezes plans and reconciles measured outcomes.","Real pilot data is deferred; no operational savings are claimed.","Daily refresh, stale-data indicators and supervised server reload.","SQLite backup passed isolated restore verification."]},
        {"title":"Conclusion and viva discussion", "paragraphs":["The prioritization pipeline is implemented and tested.","Retrospective gains are conditional on data and cost assumptions.","Publication-time distribution shift is the main research limitation.","Next evidence: verified historical features and measured pilot outcomes."]}
    ]
    OUT.mkdir(exist_ok=True)
    font_path = Path("C:/Windows/Fonts/arial.ttf")
    font = "Helvetica"
    if font_path.exists():
        pdfmetrics.registerFont(TTFont("ArialReport", str(font_path)))
        font = "ArialReport"
    def pdf(items, target, slides=False):
        size = (960,540) if slides else A4
        margin = 45 if slides else 48
        doc = SimpleDocTemplate(str(target), pagesize=size, rightMargin=margin,leftMargin=margin,topMargin=margin,bottomMargin=margin)
        styles = getSampleStyleSheet()
        heading = ParagraphStyle("Heading", fontName=font, fontSize=30 if slides else 21, leading=37 if slides else 27, textColor=colors.HexColor("#173B55"), spaceAfter=22)
        body = ParagraphStyle("Body", fontName=font,fontSize=20 if slides else 10.5,leading=28 if slides else 15,spaceAfter=16 if slides else 11)
        cell = ParagraphStyle("Cell", parent=body,fontSize=8.5,leading=12,spaceAfter=0)
        flow=[]
        for idx,item in enumerate(items):
            if idx: flow.append(PageBreak())
            flow.append(Paragraph(html.escape(item["title"]),heading))
            for para in item["paragraphs"]: flow.append(Paragraph(html.escape(para),body))
            if item.get("table"):
                rows=[[Paragraph(html.escape(str(value)),cell) for value in row] for row in item["table"]]
                width=size[0]-2*margin
                widths=[width*.44]+[width*.56/(len(rows[0])-1)]*(len(rows[0])-1)
                table=Table(rows,colWidths=widths,repeatRows=1,hAlign="LEFT")
                table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#DFEAF1")),("VALIGN",(0,0),(-1,-1),"TOP"),("BOTTOMPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),7),("LINEBELOW",(0,0),(-1,0),.8,colors.HexColor("#173B55")),("LINEBELOW",(0,1),(-1,-1),.3,colors.HexColor("#CBD5DF"))]))
                flow.append(table)
        def footer(canvas,document):
            canvas.setFont(font,9);canvas.setFillColor(colors.HexColor("#526779"))
            canvas.drawString(margin,23,"IS353IA | Exploit-aware patch prioritization")
            canvas.drawRightString(size[0]-margin,23,str(document.page))
        doc.build(flow,onFirstPage=footer,onLaterPages=footer)
    def html_file(items,target,slides=False):
        css="body{font-family:Arial,sans-serif;color:#173B55;background:#eef2f5;margin:0}section{background:white;max-width:900px;padding:60px;margin:24px auto;page-break-after:always}h1{font-size:32px}p{font-size:18px;line-height:1.55;color:#24394a}table{border-collapse:collapse;width:100%}td,th{padding:10px;border-bottom:1px solid #cad5df;text-align:left}th{background:#dfeaf1}@media print{body{background:white}section{margin:0;box-shadow:none}}"
        if slides: css+="section{height:600px;overflow:auto}h1{font-size:42px}p{font-size:26px}"
        content=[]
        for item in items:
            text="<h1>"+html.escape(item["title"])+"</h1>"+"".join("<p>"+html.escape(p)+"</p>" for p in item["paragraphs"])
            if item.get("table"):
                text+="<table>"+"".join("<tr>"+"".join(f"<{'th' if i==0 else 'td'}>{html.escape(str(v))}</{'th' if i==0 else 'td'}>" for v in row)+"</tr>" for i,row in enumerate(item["table"]))+"</table>"
            content.append("<section>"+text+"</section>")
        target.write_text('<!doctype html><html lang="en"><meta charset="utf-8"><title>'+title+'</title><style>'+css+'</style>'+"".join(content)+"</html>",encoding="utf-8")
    pdf(pages,OUT/"final_report.pdf")
    pdf(slides,OUT/"presentation.pdf",True)
    html_file(pages,OUT/"final_report.html")
    html_file(slides,OUT/"presentation.html",True)
    (OUT/"report_content.json").write_text(json.dumps({"report":pages,"slides":slides},indent=2,ensure_ascii=False),encoding="utf-8")
    print("Generated report, slides and editable HTML in docs/")


if __name__ == "__main__":
    build()
