#!/usr/bin/env python3
"""compare.py URL VAULT_FILE TESTS_DIR : the same 4 measurements for old and new panel"""
import sys, time, re, os, threading
sys.path.insert(0, sys.argv[3])
from farm_client import Farm
URL, VAULT = sys.argv[1], sys.argv[2]
f = Farm(URL); f.call("register", username="admin1", password="secret123")
vid = f.call("vm_create", name="alp1", os="alpine-3.20", vcpu=1, ram=256, disk=1)["id"]
f.call("vm_power", id=vid, op="start")
end = time.time() + 180
while time.time() < end and "login:" not in f.call("console", id=vid).get("output", ""): time.sleep(2)
f.call("console", id=vid, input="root\r"); time.sleep(4)
f.call("console", id=vid, input="for i in $(seq 1 20); do echo LINE$i; sleep 1; done\r")
seen = set(); end = time.time() + 30
while time.time() < end:
    time.sleep(0.7)                                   # the panel's own poll interval
    seen |= set(re.findall(r"LINE(\d+)", f.call("console", id=vid)["output"]))
print("1. console lines seen of a 20-line burst:", len(seen))
m0 = os.stat(VAULT).st_mtime_ns; n = 0
for _ in range(10):
    for a in ("vms", "stats"):
        f.call(a); n += 1 if os.stat(VAULT).st_mtime_ns != m0 else 0; m0 = os.stat(VAULT).st_mtime_ns
print("2. encrypted store rewritten by %d of 20 read-only requests" % n)
f2 = Farm(URL); f2.call("login", username="admin1", password="secret123")
g = Farm(URL); g.call("login", username="admin1", password="secret123")
th = threading.Thread(target=lambda: f2.call("vm_power", id=vid, op="stop")); t0 = time.time(); th.start(); time.sleep(0.6)
t = time.time(); g.call("vms"); quick = time.time() - t; th.join()
print("3. stop took %.1f s; a request by someone else meanwhile took %.2f s" % (time.time() - t0, quick))
h = Farm(URL)
for i in range(6): h.call("login", username="admin1", password="wrong%d" % i)
r = Farm(URL).call("login", username="admin1", password="wrong-again")
print("4. after 6 wrong passwords, a fresh session gets:", r.get("error"))
