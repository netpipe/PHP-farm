"""farm_client.py - tiny API client for the PHP-farm panel (session cookie + csrf)"""
import json, http.cookiejar, urllib.request
class Farm:
    def __init__(self, base):
        self.base = base.rstrip("/") + "/"
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""
    def call(self, action, **data):
        data.update(action=action, csrf=self.csrf)
        r = self.op.open(urllib.request.Request(self.base, json.dumps(data).encode(), {"Content-Type": "application/json"}), timeout=60)
        j = json.loads(r.read())
        if "csrf" in j and j["csrf"]: self.csrf = j["csrf"]
        return j
    def raw(self, action, **data):
        data.update(action=action, csrf=self.csrf)
        r = self.op.open(urllib.request.Request(self.base, json.dumps(data).encode(), {"Content-Type": "application/json"}), timeout=60)
        return r.status, r.headers.get("Content-Type", ""), r.read()
