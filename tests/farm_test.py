#!/usr/bin/env python3
"""farm_test.py URL PANEL_DIR TESTS_DIR : PHP-farm against real QEMU (Alpine ISO in PANEL_DIR/isos/alpine-3.20.iso)"""
import sys, time, re, os, base64, struct, threading, json
sys.path.insert(0, sys.argv[3])
from farm_client import Farm
URL, DIR = sys.argv[1], sys.argv[2]
P = F = 0
def ok(n, c, i=""):
    global P, F
    c = bool(c); print(("PASS " if c else "FAIL ") + n + ("" if c or not i else "  [" + str(i)[:300] + "]"), flush=True); P += c; F += (not c)
def wait_console(f, vid, pattern, timeout):
    end = time.time() + timeout; out = ""
    while time.time() < end:
        out = f.call("console", id=vid).get("output", "")
        if re.search(pattern, out): return out
        time.sleep(2)
    return out
def cmdline(pid):
    try: return open("/proc/%d/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode()
    except Exception: return ""
VM_PIDS = []

f = Farm(URL)
ok("register first user (admin)", f.call("register", username="admin1", password="secret123").get("ok"))
vm = f.call("vm_create", name="alp1", os="alpine-3.20", vcpu=1, ram=256, disk=1); vid = vm["id"]
vms = f.call("vms")
ok("VM list says an ISO is present (start-from-ISO button shown)", vms["vms"][0]["iso"] is True, vms["vms"][0])
ok("KVM state reported honestly (no /dev/kvm here)", vms.get("kvm") is False and f.call("stats").get("kvm") is False)
t0 = time.time(); r = f.call("vm_power", id=vid, op="start")
ok("VM starts from a deep install folder (sockets moved to a short path)", r.get("state") == "running", r)
pid = [v for v in f.call("vms")["vms"] if v["id"] == vid][0]["pid"]; VM_PIDS.append(pid)
cl = cmdline(pid)
ok("QEMU runs with explicit acceleration (-accel tcg here; kvm when /dev/kvm is usable)", "-accel tcg" in cl, cl[:200])
ok("boot order disk first, CD second (installer only while the disk is empty)", "-boot order=cd " in cl + " " and "once=d" not in cl, re.findall(r"-boot \S+", cl))
ok("serial output goes to a log file (chardev logfile)", "logfile=" in cl and "-vga std" in cl and "usb-tablet" in cl)
ok("socket path short enough", all(len(m) < 108 for m in re.findall(r"path=([^,]+)", cl)), re.findall(r"path=([^,]+)", cl))
out = wait_console(f, vid, r"login:", 180)
ok("console shows the boot loader lines printed while nobody watched (ISOLINUX)", "ISOLINUX" in out, out[-300:])
ok("guest reached the login prompt", "login:" in out, out[-200:])
ok("console names the accelerator in use", "TCG emulation" in out)

# ---- console: a 20-line burst, one line per second
f.call("console", id=vid, input="root\r"); time.sleep(4)
f.call("console", id=vid, input="for i in $(seq 1 20); do echo LINE$i; sleep 1; done\r")
seen = set(); end = time.time() + 30
while time.time() < end and len(seen) < 20:
    time.sleep(1.5)
    seen |= set(re.findall(r"^LINE(\d+)\r?$", f.call("console", id=vid)["output"], re.M))
ok("console caught all 20 lines of a burst (none lost between polls)", len(seen) == 20, sorted(seen, key=int))

# ---- screen
j = f.call("screen", id=vid)
png = base64.b64decode(j.get("img", "data:,").split(",", 1)[1]) if j.get("img") else b""
ok("screen: a real PNG of the VM's display", png[:8] == b"\x89PNG\r\n\x1a\n" and j.get("w", 0) >= 640, {k: j.get(k) for k in ("w", "h", "error")})
open(os.path.join(DIR, "..", "screen1.png"), "wb").write(png)
t = time.time(); f.call("screen", id=vid, have=j["hash"]); dt = (time.time() - t) * 1000
ok("screen update fast enough for a live view (%.0f ms)" % dt, dt < 250, dt)
# a text console blinks its cursor, so pause the VM to get a truly unchanged picture
import socket
qsock = re.search(r"-qmp unix:([^,]+)", cl).group(1)
def qmp(cmd):
    s_ = socket.socket(socket.AF_UNIX); s_.connect(qsock); fh = s_.makefile("rw")
    def rd():
        while True:
            l = json.loads(fh.readline())
            if "event" not in l: return l
    rd(); fh.write(json.dumps({"execute": "qmp_capabilities"}) + "\n"); fh.flush(); rd()
    fh.write(json.dumps({"execute": cmd}) + "\n"); fh.flush(); r_ = rd(); s_.close(); return r_
qmp("stop"); time.sleep(0.3)
a = f.call("screen", id=vid); b = f.call("screen", id=vid, have=a["hash"])
qmp("cont")
ok("screen: an unchanged picture is not sent again (only a 'same' flag)", b.get("same") is True and "img" not in b, {k: b.get(k) for k in ("same", "hash")})
# type on the VM's own screen (tty1): log in, then write to the serial port -> proves the keys arrived
def keys_for(text):
    ev = []
    for ch in text:
        shift = ch.isupper() or ch in '>|_:"'
        base = {" ": "spc", ">": "dot", "/": "slash", "-": "minus", "|": "backslash", "_": "minus", ".": "dot", "\n": "ret"}.get(ch, ch.lower())
        if shift: ev.append({"t": "key", "k": "shift", "down": True})
        ev += [{"t": "key", "k": base, "down": True}, {"t": "key", "k": base, "down": False}]
        if shift: ev.append({"t": "key", "k": "shift", "down": False})
    return ev
r = f.call("input", id=vid, events=keys_for("root\n"))
time.sleep(6)
ev = keys_for("echo KEYS FROM THE SCREEN > /dev/ttyS0\n")
r = f.call("input", id=vid, events=ev)
ok("a typing burst of %d key events accepted in one go (none dropped)" % len(ev), r.get("ok") and r.get("sent") == len(ev) and r.get("dropped") == 0, r)
out = wait_console(f, vid, r"KEYS FROM THE SCREEN", 40)
ok("typing on the screen view really reaches the VM (its command printed on the serial port)", "KEYS FROM THE SCREEN" in out, out[-200:])
time.sleep(1)
j3 = f.call("screen", id=vid, have=j["hash"])
ok("the screen changed after typing (new picture sent)", j3.get("img") and j3.get("hash") != j["hash"])
if j3.get("img"): open(os.path.join(DIR, "..", "screen2.png"), "wb").write(base64.b64decode(j3["img"].split(",", 1)[1]))
r = f.call("input", id=vid, events=[{"t": "move", "x": 0.5, "y": 0.5}, {"t": "btn", "b": "left", "down": True}, {"t": "btn", "b": "left", "down": False}, {"t": "btn", "b": "wheel-up", "down": True}])
ok("mouse moves / clicks / wheel accepted", r.get("ok") and r.get("sent") == 5, r)
r = f.call("input", id=vid, events=[{"t": "key", "k": "rm -rf", "down": True}])
ok("bad key names are dropped, not passed to QEMU", r.get("ok") and r.get("sent") == 0, r)

# ---- CPU graph data
f.call("vms"); time.sleep(1.2); cpu = [v for v in f.call("vms")["vms"] if v["id"] == vid][0]["cpu"]
ok("real CPU use of the VM is reported (%s %%)" % cpu, isinstance(cpu, (int, float)) and cpu >= 0)

# ---- vault: read-only requests do not rewrite the encrypted store
vault = os.path.join(DIR, "farmdata", "vault.enc")
m0 = os.stat(vault).st_mtime_ns
for _ in range(10): f.call("vms"); f.call("console", id=vid); f.call("stats")
ok("30 read-only requests: the encrypted store was not rewritten", os.stat(vault).st_mtime_ns == m0)

# ---- other requests are not blocked while one VM shuts down
lat = []
def stopper(): lat.append(("stop", f2.call("vm_power", id=vid, op="stop")))
f2 = Farm(URL); f2.call("login", username="admin1", password="secret123")
th = threading.Thread(target=stopper); t0 = time.time(); th.start(); time.sleep(0.6)
g = Farm(URL); g.call("login", username="admin1", password="secret123")
t = time.time(); g.call("vms"); quick = time.time() - t
th.join(); stop_took = time.time() - t0
ok("while a VM shuts down (%.1f s), another request answers in %.2f s" % (stop_took, quick), quick < 1.5 and stop_took > 1.0, (stop_took, quick))
ok("the VM is recorded as stopped afterwards", [v for v in f.call("vms")["vms"] if v["id"] == vid][0]["state"] == "stopped")
ok("qemu process is gone", not cmdline(pid))
j = f.call("screen", id=vid)
ok("screen of a stopped VM says so (no error)", j.get("state") == "stopped", j)

# ---- start from ISO once
r = f.call("vm_power", id=vid, op="start_iso"); pid2 = [v for v in f.call("vms")["vms"] if v["id"] == vid][0]["pid"]; VM_PIDS.append(pid2)
ok("'start from ISO' boots the CD once (-boot order=cd,once=d)", r.get("state") == "running" and "order=cd,once=d" in cmdline(pid2), re.findall(r"-boot \S+", cmdline(pid2)))
r = f.call("vm_power", id=vid, op="kill")
ok("kill works", r.get("state") == "stopped" and not cmdline(pid2))

# ---- login limit survives a fresh cookie
h = Farm(URL)
for i in range(5): h.call("login", username="admin1", password="wrong%d" % i)
fresh = Farm(URL)
r = fresh.call("login", username="admin1", password="secret123")
ok("after 5 wrong passwords, a new session (no cookie) is still locked out", "too many" in r.get("error", ""), r)
other = Farm(URL)
ok("other users can still log in", other.call("register", username="bob22", password="secret456").get("ok"))
ok("bob cannot see or screen admin's VM", other.call("screen", id=vid).get("error") == "vm not found")

# ---- delete cleans up
r = f.call("vm_delete", id=vid)
left = [n for n in os.listdir(os.path.join(DIR, "farmdata")) if re.match(r"(disk_|c_|scr_|cpu_)%d\b" % vid, n)]
ok("delete removes disk, log, screenshot, cpu files", r.get("ok") and not left, left)
for p in VM_PIDS:
    if cmdline(p) and DIR in cmdline(p): os.kill(p, 9)
print("\n%d passed, %d failed" % (P, F)); sys.exit(1 if F else 0)
