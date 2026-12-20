import http.client
import json
import shutil
import sys
import tempfile
import threading
import types
import unittest

from app import main as app_main
from app.service import Service


def fake_make_plan(day, slots, deployments, releases, advisories, exposures):
    """Close the first `slots` exposures that a newer release would close (test stand-in)."""
    out, seen = [], set()
    from app import versions as V

    for e in exposures:
        dep = deployments[e["deployment_id"]]
        if day % 7 not in dep["windows"]:
            continue
        key = (e["deployment_id"], e["package"])
        if key in seen:
            continue
        cur = V.parse_version(e["version"])
        for v in releases.get(e["package"], []):
            vt = V.parse_version(v)
            if vt > cur and not V.in_any_range(vt, advisories[e["advisory_id"]]["ranges"]):
                out.append({"deployment_id": e["deployment_id"], "package": e["package"], "version": v})
                seen.add(key)
                break
        if len(out) >= slots:
            break
    return out


_saved = {}


def setUpModule():
    mod = types.ModuleType("app.planner")
    mod.make_plan = fake_make_plan
    _saved["old"] = sys.modules.get("app.planner")
    sys.modules["app.planner"] = mod


def tearDownModule():
    if _saved.get("old") is None:
        sys.modules.pop("app.planner", None)
    else:
        sys.modules["app.planner"] = _saved["old"]


RESET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [3, 0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.start()
        self.n = 0
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)

    def start(self):
        app_main.SERVICE = Service(self.dir)
        self.server = app_main.Server(("127.0.0.1", 0), app_main.Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.server is None:
            return
        self.server.shutdown()
        self.server.server_close()
        self.server = None
        app_main.SERVICE.journal.close()

    def tearDown(self):
        self.stop()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, body=None, token=None, key=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {}
        if token:
            h["Authorization"] = "Bearer " + token
        if key:
            h["Idempotency-Key"] = key
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        payload = r.read()
        conn.close()
        return r.status, (json.loads(payload) if payload else None)

    def post(self, path, body, token, key=None):
        if key is None:
            self.n += 1
            key = "k%d" % self.n
        return self.call("POST", path, body, token, key)

    def code(self, res):
        return res[1]["error"]["code"]


class ContractTest(Base):
    def test_auth_order(self):
        self.assertEqual(self.call("GET", "/summary")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="nope")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="feed")[0], 403)
        self.assertEqual(self.call("GET", "/summary", token="ops")[0], 200)
        # 403 comes before the path 404 and the body
        self.assertEqual(self.call("GET", "/deployments/zzz", token="feed")[0], 403)
        self.assertEqual(self.call("GET", "/deployments/zzz", token="ops")[0], 404)
        self.assertEqual(self.call("POST", "/releases", {"x": 1}, token="ops", key="a")[0], 403)
        self.assertEqual(self.call("POST", "/nothing", {}, token="ops")[0], 404)

    def test_release_and_validation(self):
        r = self.post("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, "feed")
        self.assertEqual(r, (201, {"release": {"package": "libz", "version": "1.2.0", "day": 0}}))
        r = self.post("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, "feed")
        self.assertEqual((r[0], self.code(r)), (409, "already_released"))
        for bad in [
            {"package": "libz", "version": "1.2", "day": 0},
            {"package": "Libz", "version": "1.2.0", "day": 0},
            {"package": "libz", "version": "1.2.0", "day": -1},
            {"package": "libz", "version": "1.2.0", "day": True},
            {"package": "libz", "version": "1.2.0", "day": 1.0},
            {"package": "libz", "version": "1.2.0", "day": 0, "extra": 1},
            {"package": "libz", "version": "1.2.0"},
        ]:
            r = self.post("/releases", bad, "feed")
            self.assertEqual((r[0], self.code(r)), (422, "validation_failed"), bad)
        r = self.call("POST", "/releases", {"package": "libz", "version": "1.3.0", "day": 0}, "feed")
        self.assertEqual(r[0], 422)  # missing Idempotency-Key
        self.assertEqual(self.call("POST", "/releases", token="feed", key="q", raw=b"{nope")[0], 422)
        self.assertEqual(self.call("POST", "/releases", token="feed", key="q", raw=b"[]")[0], 422)

    def seed(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.10.0"):
            self.assertEqual(self.post("/releases", {"package": "libz", "version": v, "day": 0}, "feed")[0], 201)
        r = self.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan")
        self.assertEqual(r[0], 200)
        r = self.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                      "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                      "severity": 75, "likelihood": 120, "day": 3}, "feed")
        self.assertEqual(r[0], 201)
        return r

    def test_exposure_lifecycle(self):
        r = self.seed()
        self.assertEqual(r[1]["advisory"]["published_day"], 3)
        self.assertIsNone(r[1]["advisory"]["exploited_day"])
        st, body = self.call("GET", "/exposures", token="ops")
        self.assertEqual(body, {"exposures": [{
            "deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
            "opened_day": 3, "fix_by": 33, "exploited": False, "overdue": False}], "has_more": False})
        # summary: crit 3 * sev 75
        self.assertEqual(self.call("GET", "/summary", token="ops")[1],
                         {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        # team visibility
        self.assertEqual(len(self.call("GET", "/exposures", token="tt1")[1]["exposures"]), 1)
        self.assertEqual(self.call("GET", "/exposures", token="tt2")[1]["exposures"], [])
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d1", token="tt2")[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt2")[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt1")[0], 200)
        # exploited
        r = self.post("/advisories/A1/exploited", {"day": 10}, "feed")
        self.assertEqual(r[1]["advisory"]["exploited_day"], 10)
        r = self.post("/advisories/A1/exploited", {"day": 11}, "feed")
        self.assertEqual((r[0], self.code(r)), (409, "already_exploited"))
        s = self.call("GET", "/summary", token="ops")[1]
        self.assertEqual((s["day"], s["exploited_open"], s["risk"]), (10, 1, 2250))
        # scan: still inside range, exposure continues (D3)
        r = self.post("/deployments/d1/scans", {"day": 12, "packages": [{"package": "libz", "version": "1.1.0"}]}, "scan")
        e = self.call("GET", "/exposures", token="ops")[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["version"], e["exploited"]), (3, "1.1.0", True))
        # scan to fixed version closes it
        self.post("/deployments/d1/scans", {"day": 13, "packages": [{"package": "libz", "version": "1.10.0"}]}, "scan")
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1]["exposures"], [])
        # run again at old version: a new exposure
        self.post("/deployments/d1/scans", {"day": 40, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan")
        e = self.call("GET", "/exposures", token="ops")[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["overdue"]), (40, 70, False))
        s = self.call("GET", "/summary", token="ops")[1]
        self.assertEqual(s["risk"], 3 * 75 * 10)

    def test_overdue_weight(self):
        self.seed()
        self.post("/releases", {"package": "libz", "version": "2.0.0", "day": 50}, "feed")
        s = self.call("GET", "/summary", token="ops")[1]
        self.assertEqual((s["day"], s["overdue"], s["risk"]), (50, 1, 3 * 75 * 5))
        self.assertTrue(self.call("GET", "/exposures", token="ops")[1]["exposures"][0]["overdue"])

    def test_scan_errors(self):
        self.seed()
        r = self.post("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "9.9.9"}]}, "scan")
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        dup = {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.1.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", dup, "scan")[0], 422)
        self.assertEqual(self.post("/deployments/nope/scans", {"day": 5, "packages": []}, "scan")[0], 404)
        r = self.post("/deployments/d1/scans", {"day": 5, "packages": []}, "scan")
        self.assertEqual(r[1]["deployment"]["packages"], [])
        self.assertEqual(r[1]["deployment"]["last_scan_day"], 5)
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1]["exposures"], [])

    def test_stale_time_and_idempotency(self):
        r = self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, "feed", key="K1")
        self.assertEqual(r[0], 201)
        r2 = self.post("/releases", {"day": 5, "version": "1.0.0", "package": "libz"}, "feed", key="K1")
        self.assertEqual(r2, r)  # same body, other key order
        r3 = self.post("/releases", {"package": "libz", "version": "1.1.0", "day": 5}, "feed", key="K1")
        self.assertEqual((r3[0], self.code(r3)), (409, "idempotency_key_reuse"))
        r4 = self.post("/advisories/x/exploited", {"day": 5}, "feed", key="K1")
        self.assertEqual(r4[0], 404)
        r5 = self.post("/releases", {"package": "libz", "version": "1.1.0", "day": 4}, "feed", key="K2")
        self.assertEqual((r5[0], self.code(r5)), (409, "stale_time"))
        # the refusal is stored too
        r6 = self.post("/releases", {"package": "libz", "version": "1.1.0", "day": 4}, "feed", key="K2")
        self.assertEqual(r6, r5)
        # a repeat is recognised even when it would now be stale
        self.post("/releases", {"package": "libz", "version": "1.2.0", "day": 9}, "feed", key="K3")
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 5}, "feed", key="K1"), r)
        # 422 is not stored
        self.assertEqual(self.post("/releases", {"package": "libz"}, "feed", key="K4")[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "3.0.0", "day": 9}, "feed", key="K4")[0], 201)
        # key length
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "3.1.0", "day": 9}, "feed", key="k" * 201)[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "3.1.0", "day": 9}, "feed", key="k" * 200)[0], 201)

    def test_tokens(self):
        r = self.post("/tokens", {"token": "newfeed", "role": "feed", "day": 12}, "ops")
        self.assertEqual(r, (200, {"token": {"role": "feed", "day": 12}}))
        self.assertEqual(self.call("GET", "/summary", token="feed")[0], 401)
        r = self.post("/tokens", {"token": "t9", "team_id": "t1", "day": 12}, "ops")
        self.assertEqual(r, (200, {"token": {"team_id": "t1", "day": 12}}))
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt1")[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", token="t9")[0], 200)
        r = self.post("/tokens", {"token": "feed", "role": "scanner", "day": 12}, "ops")
        self.assertEqual((r[0], self.code(r)), (409, "token_taken"))
        r = self.post("/tokens", {"token": "z", "team_id": "nope", "day": 12}, "ops")
        self.assertEqual(r[0], 404)
        for bad in [{"token": "z", "day": 1}, {"token": "z", "day": 1, "role": "feed", "team_id": "t1"},
                    {"token": "z", "day": 1, "role": "ops"}, {"token": "z", "day": 1, "role": "feed", "x": 1},
                    {"token": "", "day": 1, "role": "feed"}]:
            self.assertEqual(self.post("/tokens", bad, "ops")[0], 422, bad)

    def test_changes(self):
        r = self.post("/deployments/d1/changes", {"day": 2, "criticality": 5, "windows": [4, 1]}, "ops")
        self.assertEqual(r[1]["deployment"]["windows"], [1, 4])
        self.assertEqual(r[1]["deployment"]["criticality"], 5)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3}, "ops")[0], 422)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3, "windows": []}, "ops")[0], 422)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3, "windows": [1, 1]}, "ops")[0], 422)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3, "criticality": 6}, "ops")[0], 422)

    def test_pagination(self):
        self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed")
        for dep in ("d1", "d2"):
            self.post("/deployments/%s/scans" % dep, {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan")
        for a in ("B", "A", "C"):
            self.post("/advisories", {"advisory_id": a, "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                      "severity": 10, "likelihood": 1, "day": 2}, "feed")
        got, after = [], None
        while True:
            q = "/exposures?limit=4" + ("&after=" + after if after else "")
            st, b = self.call("GET", q, token="ops")
            got += [(e["deployment_id"], e["advisory_id"]) for e in b["exposures"]]
            if not b["has_more"]:
                break
            after = "%s/%s" % got[-1]
        self.assertEqual(got, [("d1", "A"), ("d1", "B"), ("d1", "C"), ("d2", "A"), ("d2", "B"), ("d2", "C")])
        self.assertEqual(self.call("GET", "/exposures?limit=0", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?limit=501", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope", token="ops")[0], 404)
        self.assertEqual(self.call("GET", "/exposures?foo=bar", token="ops")[0], 200)
        b = self.call("GET", "/exposures?deployment_id=d2&limit=2", token="ops")[1]
        self.assertEqual((len(b["exposures"]), b["has_more"]), (2, True))

    def test_plans(self):
        self.seed()
        r = self.post("/plans", {"day": 3, "slots": 5}, "ops")
        self.assertEqual(r[0], 201)
        self.assertEqual(r[1]["plan"]["upgrades"], [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
        r = self.post("/plans", {"day": 3, "slots": 5}, "ops")
        self.assertEqual((r[0], self.code(r)), (409, "already_planned"))
        r = self.post("/plans", {"day": 4, "slots": 0}, "ops")
        self.assertEqual((r[0], r[1]["plan"]["upgrades"]), (201, []))
        self.assertEqual(self.post("/plans", {"day": 5, "slots": 1001}, "ops")[0], 422)
        # a plan changes nothing a deployment runs
        self.assertEqual(self.call("GET", "/deployments/d1", token="ops")[1]["deployment"]["packages"],
                         [{"package": "libz", "version": "1.0.0"}])

    def test_reset_validation(self):
        bad = dict(RESET, feed_token="tt1")
        self.assertEqual(self.call("POST", "/_test/reset", bad)[0], 422)
        bad = dict(RESET, extra=1)
        self.assertEqual(self.call("POST", "/_test/reset", bad)[0], 422)
        bad = dict(RESET, deployments=[{"deployment_id": "d1", "team_id": "zz", "criticality": 3, "windows": [1]}])
        self.assertEqual(self.call("POST", "/_test/reset", bad)[0], 422)
        bad = dict(RESET, deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [1]}])
        self.assertEqual(self.call("POST", "/_test/reset", bad)[0], 422)
        # nothing changed
        self.assertEqual(self.call("GET", "/summary", token="ops")[0], 200)


class DurabilityTest(Base):
    def test_restart_and_export(self):
        for v in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": v, "day": 0}, "feed")
        self.post("/deployments/d1/scans", {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan")
        self.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                  "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                  "severity": 95, "likelihood": 5, "day": 3}, "feed", key="adv")
        self.post("/tokens", {"token": "nt", "team_id": "t1", "day": 4}, "ops")
        plan = self.post("/plans", {"day": 4, "slots": 3}, "ops", key="plan4")
        self.post("/releases", {"package": "libz", "version": "9.0.0", "day": 2}, "feed", key="stale")
        before = [self.call("GET", p, token="ops")[1] for p in ("/summary", "/exposures", "/deployments/d1", "/advisories/A1")]
        export = self.call("GET", "/_test/export")
        self.assertEqual(export[0], 200)
        self.stop()
        self.start()
        after = [self.call("GET", p, token="ops")[1] for p in ("/summary", "/exposures", "/deployments/d1", "/advisories/A1")]
        self.assertEqual(before, after)
        self.assertEqual(self.call("GET", "/deployments/d1", token="nt")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", token="tt1")[0], 401)
        self.assertEqual(self.post("/plans", {"day": 4, "slots": 3}, "ops", key="plan4"), plan)
        r = self.post("/releases", {"package": "libz", "version": "9.0.0", "day": 2}, "feed", key="stale")
        self.assertEqual(self.code(r), "stale_time")
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        # import into a fresh container
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("GET", "/summary", token="ops")[0], 401)
        self.assertEqual(self.call("POST", "/_test/import", export[1])[0], 204)
        self.assertEqual(self.call("GET", "/summary", token="ops")[1], before[0])
        self.assertEqual(self.post("/plans", {"day": 4, "slots": 3}, "ops", key="plan4"), plan)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        # and the import itself is durable
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/summary", token="ops")[1], before[0])

    def test_import_rejects_foreign_documents(self):
        doc = self.call("GET", "/_test/export")[1]
        for bad in [{}, [], {"format": "x"}, dict(doc, hmac="0" * 64),
                    dict(doc, state=dict(doc["state"], highest_day=99))]:
            self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", raw=b"zzz")[0], 422)
        self.assertEqual(self.call("GET", "/summary", token="ops")[0], 200)

    def test_torn_tail_is_ignored(self):
        self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", key="a")
        self.stop()
        with open(self.dir + "/journal.log", "ab") as f:
            f.write(b'{"k":"op","op":"rel')
        self.start()
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", key="a")[0], 201)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.1.0", "day": 0}, "feed")[0], 201)


class ConcurrencyTest(Base):
    def test_parallel_requests(self):
        results = []

        def work(i):
            r = self.post("/releases", {"package": "libz", "version": "1.0.%d" % i, "day": 0}, "feed")
            results.append(r[0])

        ts = [threading.Thread(target=work, args=(i,)) for i in range(50)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(results.count(201), 50)


if __name__ == "__main__":
    unittest.main()
