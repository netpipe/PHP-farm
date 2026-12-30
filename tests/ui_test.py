#!/usr/bin/env python3
"""ui_test.py URL OUTDIR : the panel in a real browser: log in, start the Alpine VM, open the screen view, type"""
import sys, time
from playwright.sync_api import sync_playwright
URL, OUT = sys.argv[1], sys.argv[2]
P = F = 0
def ok(n, c, i=""):
    global P, F
    c = bool(c); print(("PASS " if c else "FAIL ") + n + ("" if c or not i else "  [" + str(i)[:200] + "]"), flush=True); P += c; F += (not c)
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1400, "height": 950}); errs = []
    pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(URL); pg.click("#tabReg"); pg.fill("#aUser", "admin1"); pg.fill("#aPass", "secret123"); pg.click("#aSubmit")
    pg.wait_for_selector("#dash:not([hidden])", timeout=15000)
    ok("header tells the truth about KVM", "no KVM" in pg.text_content("#chipBackend"), pg.text_content("#chipBackend"))
    pg.click("#btnNew"); pg.fill("#mName", "alp1"); pg.select_option("#mOs", "alpine-3.20"); pg.fill("#mRam", "256"); pg.fill("#mDisk", "1")
    pg.click("#createForm button[type=submit]"); pg.wait_for_selector(".vm[data-id] [data-act=start]", timeout=10000)
    ok("stopped VM card offers 'start from ISO'", pg.locator(".vm [data-act=start_iso]").count() == 1)
    pg.click(".vm [data-act=start]"); pg.wait_for_selector(".vm [data-act=screen]", timeout=20000)
    ok("running VM card has a 'screen' button", True)
    pg.click(".vm [data-act=screen]"); pg.wait_for_selector("#scr.open", timeout=5000)
    pg.wait_for_function("document.getElementById('scrImg').naturalWidth >= 640", timeout=20000)
    ok("screen view shows the VM's display", pg.evaluate("document.getElementById('scrImg').naturalWidth") >= 640)
    # wait for the login prompt on the VM screen (watch the serial console in the background through the API)
    end = time.time() + 180
    while time.time() < end:
        out = pg.evaluate("api('console',{id:S.vms[0].id}).then(j=>j.output)")
        if "login:" in out: break
        time.sleep(3)
    time.sleep(3)
    pg.click("#scrImg")
    SHIFTED = {">": "Period", "|": "Backslash", "_": "Minus", ":": "Semicolon"}
    PLAIN = {" ": "Space", "/": "Slash", ".": "Period", "-": "Minus"}
    def type_like_a_person(text):          # real key codes, Shift held for capitals / symbols
        for ch in text:
            if ch.isalpha(): code = "Key" + ch.upper()
            elif ch.isdigit(): code = "Digit" + ch
            else: code = SHIFTED.get(ch) or PLAIN[ch]
            shift = ch.isupper() or ch in SHIFTED
            if shift: pg.keyboard.down("Shift")
            pg.keyboard.press(code)
            if shift: pg.keyboard.up("Shift")
    type_like_a_person("root"); pg.keyboard.press("Enter"); time.sleep(6)
    type_like_a_person("echo TYPED IN THE BROWSER > /dev/ttyS0"); pg.keyboard.press("Enter")
    end = time.time() + 40; got = False
    while time.time() < end and not got:
        got = "TYPED IN THE BROWSER" in pg.evaluate("api('console',{id:S.vms[0].id}).then(j=>j.output)"); time.sleep(2)
    ok("typing in the browser's screen view reaches the VM", got)
    time.sleep(2)
    note = pg.text_content("#scrNote")
    ok("status line shows size + update speed", "frames/s" in note and "ms per update" in note, note)
    pg.screenshot(path=OUT + "/panel-screen-view.png")
    pg.keyboard.press("Escape"); time.sleep(0.2); pg.keyboard.press("Escape"); time.sleep(0.5)
    ok("Esc twice closes the screen view", not pg.locator("#scr.open").count())
    pg.wait_for_timeout(3500)
    pg.screenshot(path=OUT + "/panel-dashboard.png")
    title = pg.evaluate("(document.querySelector('.vm canvas')||{}).title||''")
    ok("VM card graph shows real CPU", "CPU" in title, title)
    ok("no JavaScript errors", not errs, errs)
    pg.evaluate("api('vm_power',{id:S.vms[0].id,op:'kill'})"); time.sleep(1)
    b.close()
print("\n%d passed, %d failed" % (P, F)); sys.exit(1 if F else 0)
