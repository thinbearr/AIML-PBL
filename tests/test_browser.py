"""Open the site in a real browser: every page, the planner, the patch panel, print, and the Overview on both studies.

Optional: needs `pip install -r requirements-browser.txt` and Chrome, Edge or `playwright install chromium`.
Without them these tests skip, except where REQUIRE_BROWSER_TESTS=1 is set (CI), where a missing browser is a failure.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_team import stop

try:
    from playwright.sync_api import Error, sync_playwright
except ImportError:
    sync_playwright = None

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "data/processed/real"
REQUIRED = os.environ.get("REQUIRE_BROWSER_TESTS") == "1"
PAGES = ["intro", "model", "network", "pareto", "roadmap", "tool", "pipeline", "data", "cves", "extend", "replay", "status"]
BROKEN = r"/Could not load|Something went wrong|\bundefined\b|\bNaN\b/"


def launch(playwright):
    """The bundled Chromium if it is installed, otherwise the Chrome or Edge already on the machine."""
    problem = None
    for channel in (None, "chrome", "msedge"):
        try:
            return playwright.chromium.launch(channel=channel)
        except Error as exc:
            problem = exc
    if REQUIRED:
        raise problem
    raise unittest.SkipTest("No Chromium, Chrome or Edge could be started")


class BrowserCase(unittest.TestCase):
    """One server and one browser per class; a fresh context (no saved theme or settings) per test."""
    dataset = "synthetic"

    @classmethod
    def setUpClass(cls):
        if cls is BrowserCase:
            raise unittest.SkipTest("base class")
        if sync_playwright is None:
            if REQUIRED:
                raise RuntimeError("playwright is not installed")
            raise unittest.SkipTest("playwright is not installed (requirements-browser.txt)")
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        cls.browser = launch(playwright)
        cls.addClassCleanup(cls.browser.close)
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)   # Windows: a stopping solver worker can hold the file a moment longer
        cls.addClassCleanup(folder.cleanup)
        server = subprocess.Popen([sys.executable, "-u", "server.py", "0", "--dataset", cls.dataset, "--no-browser", "--workers", "1",
                                   "--db", str(Path(folder.name) / "db.sqlite3")], cwd=ROOT, stdout=subprocess.PIPE, text=True)
        cls.addClassCleanup(stop, server)
        for line in server.stdout:
            if line.startswith("Demo running at "):
                cls.base = line.split()[3].rstrip("/")
                break
        else:
            raise RuntimeError("The server exited before announcing a port")

    def open(self, route, width=1280, height=850, **options):
        """Open a page and fail the test later if the browser reported any error or loaded anything from another site."""
        context = self.browser.new_context(viewport={"width": width, "height": height}, **options)
        self.addCleanup(context.close)
        page = context.new_page()
        page.set_default_timeout(60_000)
        self.problems = []
        page.on("pageerror", lambda error: self.problems.append(f"script error: {error}"))
        page.on("console", lambda message: self.problems.append(f"console: {message.text}") if message.type == "error" else None)
        page.on("request", lambda request: None if request.url.startswith((self.base, "data:", "blob:"))
                else self.problems.append(f"request to another site: {request.url}"))
        page.goto(f"{self.base}/#/{route}")
        return page

    def settled(self, page, route):
        """Wait until the route shows real content: no loading placeholder left and more than a heading on screen."""
        page.wait_for_function("id => location.hash.startsWith('#/' + id) && !document.querySelector('#view .skel')"
                               " && document.querySelector('#view').innerText.length > 200", arg=route)


class SiteTest(BrowserCase):
    def test_every_page_opens_without_errors(self):
        for width, height in ((1280, 850), (390, 844)):
            page = self.open("intro", width, height)
            for route in PAGES:
                with self.subTest(route=route, width=width):
                    page.evaluate("id => { location.hash = '#/' + id }", route)
                    self.settled(page, route)
                    found = page.evaluate(f"() => document.querySelector('#view').innerText.match({BROKEN})?.[0] ?? null")
                    self.assertIsNone(found, f"{route} shows {found!r}")
                    ids = page.evaluate("() => { const n = {}; document.querySelectorAll('[id]').forEach(e => n[e.id] = (n[e.id] || 0) + 1);"
                                        " return Object.keys(n).filter(id => n[id] > 1) }")
                    self.assertEqual(ids, [], f"{route} repeats element ids")
                    page.evaluate("() => { document.scrollingElement.scrollLeft = 500 }")
                    self.assertEqual(page.evaluate("() => document.scrollingElement.scrollLeft"), 0, f"{route} scrolls sideways")
            self.assertEqual(self.problems, [])

    def test_planner_replans_and_remembers_its_settings(self):
        page = self.open("tool?s=planner&pct=20")
        solved = "pct => ST.plan?.pct === pct && document.querySelector('#pl-main')?.getAttribute('aria-busy') === 'false'"
        page.wait_for_function(solved, arg=20)
        before = page.evaluate("() => ST.plan.n_selected")
        # a fast drag: only the last value may end up on screen
        page.evaluate("() => { const s = document.querySelector('#pct'); for (const v of [22, 25, 28, 31, 35]) {"
                      " s.value = v; s.dispatchEvent(new Event('input', { bubbles: true })) } s.dispatchEvent(new Event('change', { bubbles: true })) }")
        page.wait_for_function(solved, arg=35)
        self.assertGreater(page.evaluate("() => ST.plan.n_selected"), before)
        self.assertIn("35% plan", page.inner_text("#pl-status"))
        self.assertIn("pct=35", page.url)
        page.reload()
        page.wait_for_function(solved, arg=35)
        self.assertEqual(page.input_value("#pct"), "35")
        self.assertEqual(self.problems, [])

    def test_patch_panel_names_the_patch_and_leads_to_the_map(self):
        page = self.open("tool?s=planner")
        row = page.locator("#pl-table tr.click").first
        row.wait_for()
        patch = page.evaluate("() => ST.plan.plan.reduce((best, r) => r.benefit > best.benefit ? r : best)")
        row.click()
        follow = page.locator("[data-follow-patch]")
        follow.wait_for()
        shown = page.evaluate("() => ({ title: document.querySelector('#drawer-title').textContent, label: document.querySelector('#dk').textContent })")
        self.assertIn(f"#{patch['patch_id']}", shown["label"])
        self.assertEqual(shown["title"], f"{patch['product']} on {patch['host']}")
        follow.click()
        page.wait_for_function("id => document.querySelector('#drawer.open #walk-patch')?.value === String(id)", arg=patch["patch_id"])
        self.assertEqual(page.inner_text("#drawer-title"), patch["host"])
        self.assertEqual(self.problems, [])

    def test_printed_plan_lists_every_patch(self):
        page = self.open("tool?s=planner&pct=10")
        page.wait_for_function("() => ST.plan?.pct === 10 && document.querySelector('.print-plan')")
        page.emulate_media(media="print")
        self.assertEqual(page.locator(".print-plan tbody tr").count(), page.evaluate("() => ST.plan.n_selected"))
        self.assertTrue(page.locator(".print-plan h1").is_visible())
        self.assertFalse(page.locator("#chrome").is_visible())

    def test_breach_replay_compares_before_and_after(self):
        page = self.open("network")
        page.locator(".breach-btn").click()
        page.locator("[data-skip]").click()
        page.wait_for_function("() => document.querySelector('.breach-phase')?.textContent === 'Comparison'")
        before, after = (int(page.inner_text(f".breach-readout .{side} b")) for side in ("before", "after"))
        self.assertLessEqual(after, before)
        self.assertEqual(self.problems, [])

    def test_terms_explain_themselves_and_theme_is_remembered(self):
        page = self.open("roadmap")
        self.settled(page, "roadmap")
        term = page.locator("#view .gloss").first
        term.focus()
        page.wait_for_function("() => document.querySelector('#tt')?.style.opacity === '1'")
        self.assertIn(term.inner_text(), page.inner_text("#tt"))
        self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "light")
        page.locator("#theme").click()
        page.reload()
        self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "dark")


class SceneTest(BrowserCase):
    """The main visual of each page must show the API's numbers, including where our model does not lead."""

    def test_race_shows_every_backtested_budget_as_it_is(self):
        page = self.open("intro")
        page.locator(".rc-lanes").scroll_into_view_if_needed()
        rows = page.evaluate("async () => (await api('/api/compare')).summary")
        for budget in sorted({r["budget_frac"] for r in rows}):
            fixed = {r["strategy"]: r["exposure_mean"] for r in rows if r["budget_frac"] == budget}
            lead = fixed["ml_ilp"] - fixed["cvss_sorted"]
            shown = f"{'−' if lead < 0 else '+'}{abs(lead):.1f}"
            page.locator(f"[data-go='{budget}']").click()
            page.wait_for_function("t => document.querySelector('.rc-big').textContent === t", arg=shown)
            self.assertIn("EPSS is ahead" if fixed["epss_ilp"] > fixed["ml_ilp"] else "points less", page.inner_text(".rc-verdict"))
            order = page.evaluate("() => [...document.querySelectorAll('.rc-lane')].sort((a, b) => a.style.getPropertyValue('--row') - b.style.getPropertyValue('--row')).map(e => e.dataset.k)")
            self.assertEqual(order, sorted(order, key=lambda k: -fixed[k]))
        self.assertEqual(self.problems, [])

    def test_score_builder_explains_an_example_and_rejects_a_bad_id(self):
        page = self.open("model")
        page.locator(".sb-sum.done").wait_for()
        cve = page.input_value("#sb-id")
        chance = page.evaluate("async id => (await api('/api/cve', { id })).p_exploit", cve)
        page.wait_for_function("t => document.querySelector('.sb-big').textContent === t", arg=f"{chance * 100:.1f}%")
        page.fill("#sb-id", "log4j")
        page.locator(".sb-field .btn").click()
        self.assertIn("Type a full CVE id", page.inner_text(".sb-msg"))
        self.assertEqual(self.problems, [])

    def test_dragging_the_budget_line_replans(self):
        page = self.open("tool?s=planner&pct=20")
        page.wait_for_function("() => ST.plan?.pct === 20")
        page.locator("#pl-fill").scroll_into_view_if_needed()
        stage = page.locator(".bf-stage").bounding_box()
        page.mouse.move(stage["x"] + stage["width"] / 2, stage["y"] + 60)
        page.mouse.down()
        page.mouse.move(stage["x"] + stage["width"] * .75, stage["y"] + 60, steps=6)
        page.mouse.up()
        page.wait_for_function("() => ST.plan?.pct === 30")
        self.assertEqual(page.input_value("#pct"), "30")
        self.assertIn("30%", page.text_content(".bf-line"))
        self.assertEqual(self.problems, [])

    def test_optimizer_runs_by_itself_and_limits_show_the_timeline(self):
        page = self.open("pareto")
        page.locator("#o-kpis .fig").first.wait_for()
        self.assertGreater(page.locator("#o-chart circle").count(), 10)
        page.evaluate("() => { location.hash = '#/roadmap' }")
        page.locator(".tl-band").first.wait_for()
        self.assertGreaterEqual(page.locator(".tl-band").count(), 3)
        self.assertEqual(self.problems, [])


class EffectsTest(BrowserCase):
    """Pointer and scroll effects follow the reader, settle afterwards and never hide content."""

    def test_buttons_and_cards_follow_the_pointer_and_settle(self):
        page = self.open("intro")
        button = page.locator(".s-actions .cta").first
        page.wait_for_timeout(1200)   # the opening has finished
        box = button.bounding_box()
        page.mouse.move(box["x"] + box["width"] - 6, box["y"] + box["height"] / 2)
        self.assertNotEqual(button.evaluate("e => e.style.translate"), "")
        page.mouse.down()
        self.assertEqual(page.locator(".s-actions .ripple").count(), 1)
        page.mouse.move(5, 400)
        page.mouse.up()
        self.assertEqual(button.evaluate("e => e.style.translate"), "")
        page.wait_for_function("() => !document.querySelector('.ripple')")
        page.evaluate("() => { location.hash = '#/model' }")
        page.locator(".sb-sum.done").wait_for()   # the builder above the cards has its full height
        card = page.locator(".figs > .fig").first
        card.scroll_into_view_if_needed()
        page.wait_for_timeout(900)
        box = card.bounding_box()
        page.mouse.move(box["x"] + 30, box["y"] + 30)
        page.mouse.move(box["x"] + 12, box["y"] + 12)
        self.assertIn("rotateX", card.evaluate("e => e.style.transform"))
        page.mouse.move(2, 2)
        self.assertEqual(card.evaluate("e => e.style.transform"), "")
        self.assertEqual(self.problems, [])

    def test_spotlight_marquee_and_sideways_limits(self):
        page = self.open("intro", 1280, 850)
        show = page.locator(".sp-cap .btn")
        show.wait_for()
        show.click()
        self.assertRegex(page.inner_text("[data-found]"), r"^\d+ of [\d,]+ dots were exploited")
        if page.locator(".mq-row").count():   # needs at least five exploited CVEs in the sample
            page.locator(".mq .iconbtn").click()
            page.mouse.move(2, 2)
            self.assertEqual(page.evaluate("() => getComputedStyle(document.querySelector('.mq-row')).animationPlayState"), "paused")
        if page.locator("#limit-list li").count() > 3:
            page.wait_for_function("() => parseFloat(document.querySelector('#s-limits').style.height) > innerHeight")
            page.evaluate("() => { const s = document.querySelector('#s-limits'); scrollTo({ top: s.getBoundingClientRect().bottom + scrollY - innerHeight, behavior: 'instant' }) }")
            page.wait_for_function("() => { const r = document.querySelector('#limit-list li:last-child').getBoundingClientRect(); return r.left > 0 && r.right <= innerWidth }")
        self.assertEqual(self.problems, [])

    def test_one_switch_stops_every_loop(self):
        page = self.open("intro")
        page.locator(".ring-turn").wait_for()
        page.locator(".morenav > summary").click()
        page.locator(".loops-link").click()
        self.assertEqual(page.text_content(".loops-link"), "Play animations")
        looping = "() => document.getAnimations().filter(a => a.effect.getTiming().iterations === Infinity && a.playState === 'running').length"
        self.assertEqual(page.evaluate(looping), 0)
        page.reload()   # the choice is remembered
        page.locator(".ring-turn").wait_for()
        self.assertEqual(page.evaluate(looping), 0)
        self.assertEqual(self.problems, [])

    def test_galleries_show_their_pictures_and_open_pages(self):
        page = self.open("intro")
        page.locator(".ring-ctl [data-d='1']").click()
        page.wait_for_function("() => Math.abs(parseFloat(document.querySelector('.ring-turn').style.getPropertyValue('--turn')) % 45) < .1")
        page.evaluate("() => { location.hash = '#/pipeline' }")
        page.locator(".strip-row").scroll_into_view_if_needed()
        page.wait_for_function("() => [...document.querySelectorAll('.strip-row ul:first-child img')].slice(0, 3).every(i => i.complete && i.naturalWidth)")
        page.locator(".strip-row a").nth(1).focus()
        page.keyboard.press("Enter")
        page.locator(".sb-out").wait_for(state="attached")
        self.assertIn("#/model", page.url)
        page.wait_for_function("() => !document.querySelector('.turn')")   # the page turn cleans up after itself
        self.assertEqual(self.problems, [])

    def test_reduced_motion_shows_everything_still(self):
        page = self.open("intro", reduced_motion="reduce")
        page.locator(".sp-cap .btn").wait_for()
        self.assertIn("dots were exploited", page.inner_text("[data-found]"))
        self.assertEqual(page.locator("#s-limits.sideways").count(), 0)
        box = page.locator(".s-actions .cta").first.bounding_box()
        page.mouse.move(box["x"] + 4, box["y"] + 4)
        self.assertEqual(page.locator(".s-actions .cta").first.evaluate("e => e.style.translate"), "")
        running = page.evaluate("() => document.getAnimations().filter(a => a.playState === 'running').length")
        self.assertEqual(running, 0)
        self.assertEqual(self.problems, [])

    def test_a_link_opens_the_score_of_the_cve_it_names(self):
        page = self.open("intro")
        cve = page.evaluate("async () => (await api('/api/data')).sample[1].cve_id")
        page.evaluate("id => { location.hash = '#/model?cve=' + id }", cve)
        page.wait_for_function("id => document.querySelector('.sb-rec b')?.textContent === id", arg=cve)
        self.assertEqual(self.problems, [])


class RealOverviewTest(BrowserCase):
    """The architecture is the real study's model, so it needs that study's Git LFS files."""
    dataset = "real"

    @classmethod
    def setUpClass(cls):
        for path in (REAL / "model.joblib", REAL / "scored_cves.parquet", REAL / "desc_embeddings.npy"):
            if not path.exists() or path.stat().st_size < 256:
                raise unittest.SkipTest(f"Real study artifact unavailable: {path.name}")
        super().setUpClass()

    def test_architecture_opens_step_by_step_around_one_exploited_cve(self):
        page = self.open("intro")
        page.wait_for_function("() => document.querySelectorAll('#s-arch.pinned .ac-step').length === 9")
        for step in range(9):
            page.evaluate("i => { const a = document.querySelector('#s-arch'), top = a.getBoundingClientRect().top + scrollY;"
                          " scrollTo({ top: top + (i + .9) / 9 * (a.offsetHeight - innerHeight), behavior: 'instant' }) }", step)
            page.wait_for_function("i => document.querySelector('.ac-step.on')?.dataset.i === String(i)", arg=step)
        cve = page.inner_text(".ac-step[data-i='0'] b")
        self.assertRegex(cve, r"^CVE-\d{4}-\d+$")
        self.assertIn(cve, page.text_content(".node[data-k='plan']"), "the patch step must be about the same CVE")
        self.assertIn("Label: added to CISA KEV", page.text_content(".node[data-k='cve']"))
        self.assertGreaterEqual(page.locator(".mq-row > li:first-child li").count(), 5)
        self.assertGreater(page.evaluate("() => parseFloat(document.querySelector('#s-limits').style.height)"), 1000)
        self.assertEqual(self.problems, [])

    def test_phones_and_reduced_motion_get_the_cards(self):
        for options in ({"width": 390, "height": 844}, {"reduced_motion": "reduce"}):
            with self.subTest(**options):
                page = self.open("intro", **options)
                page.wait_for_function("() => document.querySelectorAll('#s-arch.cards .ac-step').length === 9")
                self.assertEqual(self.problems, [])


if __name__ == "__main__":
    unittest.main()
