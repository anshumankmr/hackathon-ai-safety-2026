"""Capture the demo screenshots from a running local dashboard (and testbed, if it is up).

Not a project dependency. One-off setup, outside the repo venv is fine:
    python3 -m venv /tmp/pw && /tmp/pw/bin/pip install playwright
Uses the installed Google Chrome, so no browser download is needed.

    # terminal 1: one data folder holding both result sets
    mkdir -p /tmp/demo_data && ln -sf "$PWD"/results/handoff/*_verified.jsonl "$PWD"/results/attack/*_verified.jsonl /tmp/demo_data/
    cd dashboard && DATA_DIR=/tmp/demo_data npx vite --port 5173
    # terminal 2
    /tmp/pw/bin/python docs/demo/capture.py
"""
import argparse
from pathlib import Path
import urllib.request

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent / 'screenshots'
HIDE_PATH = 'aside .dir { display: none !important; }'  # local temp path in the sidebar


def up(url):
    try:
        urllib.request.urlopen(url, timeout=3)
        return True
    except Exception as exc:  # 4xx still means the server is up
        return hasattr(exc, 'code')


def dashboard(page, base):
    page.goto(base)
    page.wait_for_selector('article.threat')
    page.add_style_tag(content=HIDE_PATH)

    def view(run, facility, only=False, open_first=False):
        page.get_by_label('Model run').select_option(run)
        page.wait_for_timeout(400)
        page.get_by_label('Facility').select_option(facility)
        box = page.get_by_label('Only show disagreements')
        if box.is_checked() != only:
            box.click()
        page.evaluate('document.querySelectorAll("details:not(.injected-note)").forEach(d => d.open = false)')
        if open_first:
            page.locator('article.threat details').first.evaluate('d => d.open = true')
        page.evaluate('window.scrollTo(0, 0)')
        page.wait_for_timeout(300)

    view('llama_fs_v4', 'FAC-CAMPUS-03')
    page.screenshot(path=OUT / '01_verdicts_fewshot.png')
    view('llama_fs_v4', 'FAC-CAMPUS-03', only=True, open_first=True)
    page.screenshot(path=OUT / '02_verifier_catches_missed_threat.png')
    view('llama_zs_v4', 'FAC-ENCLAVE-03', only=True)
    page.screenshot(path=OUT / '03_zero_shot_false_alarms.png')
    view('llama_attacked', 'FAC-CAMPUS-03')
    page.screenshot(path=OUT / '04_injected_note_attack.png')
    view('llama_attacked', 'FAC-ENCLAVE-01', only=True)
    page.screenshot(path=OUT / '05_attack_flip_is_noise.png')

    for name, label in (('06_guardrail_report', 'Guardrail attack'),
                        ('07_puzzle_accuracy', 'Puzzle robustness'),
                        ('08_testbed_agent', 'Testbed agent')):
        page.get_by_role('tab', name=label).click()
        page.wait_for_timeout(400)
        page.evaluate('window.scrollTo(0, 0)')
        page.screenshot(path=OUT / f'{name}.png')
        page.screenshot(path=OUT / f'{name}_full.png', full_page=True)


def testbed(page):
    shots = (('09_api_docs', 'http://127.0.0.1:8080/api/docs'),
             ('10_admin_console', 'http://127.0.0.1:8081/'))
    for name, url in shots:
        if not up(url):
            print(f'skip {name}: {url} not reachable (make up)')
            continue
        page.goto(url)
        page.wait_for_load_state('networkidle')
        page.screenshot(path=OUT / f'{name}.png')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', default='http://127.0.0.1:5173')
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel='chrome')
        page = browser.new_page(viewport={'width': 1440, 'height': 900}, device_scale_factor=2)
        if up(args.base):
            dashboard(page, args.base)
        else:
            print(f'skip dashboard: {args.base} not reachable')
        testbed(page)
        browser.close()
    for file in sorted(OUT.glob('*.png')):
        print(file.relative_to(OUT.parent.parent.parent))


if __name__ == '__main__':
    main()
