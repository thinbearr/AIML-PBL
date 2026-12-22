"""Retake the page pictures used by the two galleries (Overview "Go deeper" and the pipeline page).

Run it after a visible design change, with the real study being served:
    python server.py 8000 --dataset real --no-browser
    python scripts/build_previews.py [http://localhost:8000]
Needs requirements-browser.txt. Writes web/previews/*.jpg.
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parents[1] / "web" / "previews"
BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://localhost:8000"
# name, route, element that must be ready, element to centre (None: the top of the page)
SHOTS = [
    ("model", "model", ".sb-sum.done", None),
    ("network", "network", ".risk-host", None),
    ("optimizers", "pareto", "#o-kpis .fig", None),
    ("planner", "tool?s=planner", "#pl-table tr.click", None),
    ("limits", "roadmap", ".tl-band", None),
    ("cves", "cves", "#c-contrib", None),
    ("data", "data", "#d-year svg", None),
    ("status", "status", ".figs", None),
    ("race", "intro", ".rc-lanes", ".rc-lanes"),
    ("relief", "intro", ".atlas canvas", ".atlas"),
    ("score", "model", ".sb-sum.done", ".sb-rows"),
    ("curve", "intro", "#curve .ln", ".curve-wrap"),
    ("map", "network", ".risk-host", ".risk-map"),
    ("front", "pareto", "#o-kpis .fig", "#o-chart"),
    ("hours", "tool?s=planner", "#pl-table tr.click", "#pl-fill"),
    ("calibration", "model", "#m-cal svg", "#m-cal"),
]


def main():
    OUT.mkdir(exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome")
        for name, route, ready, centre in SHOTS:
            page = browser.new_page(viewport={"width": 1280, "height": 800}, device_scale_factor=.625, reduced_motion="reduce")
            page.goto(f"{BASE}/#/{route}")
            page.locator(ready).first.wait_for(state="attached", timeout=60_000)
            page.wait_for_timeout(700)
            if centre:
                page.add_style_tag(content=".chrome{visibility:hidden}")
                page.evaluate("s => document.querySelector(s).scrollIntoView({ block: 'center', behavior: 'instant' })", centre)
                page.wait_for_timeout(500)
            page.screenshot(path=str(OUT / f"{name}.jpg"), type="jpeg", quality=82)
            page.close()
            print(name, (OUT / f"{name}.jpg").stat().st_size // 1024, "KB")
        browser.close()


if __name__ == "__main__":
    main()
