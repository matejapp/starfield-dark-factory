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
    """Close the first `slots` exposures that a newer release would close (test stand-in).

    Records the arguments it was given in CALLS, so tests can check the planner interface."""
    CALLS.append((day, slots, deployments, releases, advisories, exposures))
    out, seen = [], set()
    from app import versions as V

    for e in exposures:
        dep = deployments[e["deployment_id"]]
        if day % 7 not in dep["windows"] or dep["frozen"]:
            continue
        pk = (e["ecosystem"], e["package"])
        key = (e["deployment_id"],) + pk
        if key in seen:
            continue
        cur = V.parse(e["ecosystem"], e["version"])
        for v in releases.get(pk, []):
            vt = V.parse(e["ecosystem"], v)
            if vt > cur and not V.ranges_contain(e["ecosystem"], vt, advisories[e["advisory_id"]]["ranges"]):
                out.append({"deployment_id": e["deployment_id"], "ecosystem": e["ecosystem"],
                            "package": e["package"], "version": v})
                seen.add(key)
                break
        if len(out) >= slots:
            break
    return out


CALLS = []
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
        self.assertEqual(r, (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0, "requires": []}}))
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
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "opened_day": 3, "fix_by": 33, "exploited": False, "overdue": False, "via": ["libz"], "accepted_until": None}], "has_more": False})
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
        self.assertEqual(r[1]["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        r = self.post("/plans", {"day": 3, "slots": 5}, "ops")
        self.assertEqual((r[0], self.code(r)), (409, "already_planned"))
        r = self.post("/plans", {"day": 4, "slots": 0}, "ops")
        self.assertEqual((r[0], r[1]["plan"]["upgrades"]), (201, []))
        self.assertEqual(self.post("/plans", {"day": 5, "slots": 1001}, "ops")[0], 422)
        # a plan changes nothing a deployment runs
        self.assertEqual(self.call("GET", "/deployments/d1", token="ops")[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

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

    def test_stored_responses_are_compact_and_replay_exactly(self):
        self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed")
        scan = {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}
        first = self.post("/deployments/d1/scans", scan, "scan", key="S1")
        doc = self.call("GET", "/_test/export")[1]
        rec = doc["state"]["idem"]["role:scanner"]["S1"]
        self.assertEqual(set(rec), {"path", "body", "status", "z"})
        self.assertEqual(len(rec["body"]), 64)  # a digest, not the request body
        self.stop()
        self.start()
        self.assertEqual(self.post("/deployments/d1/scans", scan, "scan", key="S1"), first)
        other = dict(scan, day=2)
        r = self.post("/deployments/d1/scans", other, "scan", key="S1")
        self.assertEqual((r[0], self.code(r)), (409, "idempotency_key_reuse"))
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)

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


class Stage2Test(Base):
    def rel(self, pkg, ver, eco=None, day=0, key=None):
        body = {"package": pkg, "version": ver, "day": day}
        if eco:
            body["ecosystem"] = eco
        return self.post("/releases", body, "feed", key)

    def test_ecosystems_in_records(self):
        r = self.rel("libz", "2.0", "heron")
        self.assertEqual(r, (201, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0, "requires": []}}))
        self.assertEqual(self.rel("libz", "2.0")[0], 422)  # plain needs three numbers
        self.assertEqual(self.rel("libz", "1.0.0")[0], 201)  # plain libz is another package
        self.assertEqual(self.rel("libz", "1.0.0", "wren")[0], 201)
        self.assertEqual(self.rel("libz", "1.0.0", "other")[0], 422)
        self.assertEqual(self.rel("libz", "1.0.0", "Plain")[0], 422)
        self.assertEqual(self.rel("libz", "1.0.0", 5)[0], 422)
        self.assertEqual(self.rel("libz", "1." + "0" * 70, "heron")[0], 422)
        # the same version written differently
        r = self.rel("libz", "2.0.0", "heron")
        self.assertEqual((r[0], self.code(r)), (409, "already_released"))
        self.assertEqual(self.rel("libz", "2.0.0", "crane")[0], 201)
        self.assertEqual(self.rel("libz", "2.0.0", "crane")[0], 409)

    def test_scan_and_exposure_with_ecosystems(self):
        for eco, v in [("heron", "1.9"), ("heron", "2.0"), ("crane", "1.9"), ("plain", "1.0.0")]:
            self.assertEqual(self.rel("libz", v, None if eco == "plain" else eco)[0], 201)
        scan = {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.9"},
                                       {"ecosystem": "crane", "package": "libz", "version": "1.9"},
                                       {"package": "libz", "version": "1.0.0"}]}
        r = self.post("/deployments/d1/scans", scan, "scan")
        self.assertEqual([(p["ecosystem"], p["package"]) for p in r[1]["deployment"]["packages"]],
                         [("crane", "libz"), ("heron", "libz"), ("plain", "libz")])
        dup = {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.9"},
                                      {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", dup, "scan")[0], 422)
        bad = {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "3.0"}]}
        r = self.post("/deployments/d1/scans", bad, "scan")
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        # a scan may write a released version differently
        r = self.post("/deployments/d1/scans", {"day": 2, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.9.0"},
            {"package": "libz", "version": "1.0.0"}]}, "scan")
        self.assertEqual(r[1]["deployment"]["packages"][0]["version"], "1.9.0")
        r = self.post("/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                      "ranges": [{"introduced": None, "fixed": "2.0"}],
                                      "severity": 50, "likelihood": 1, "day": 3}, "feed")
        self.assertEqual((r[0], r[1]["advisory"]["ecosystem"]), (201, "heron"))
        self.post("/advisories", {"advisory_id": "A2", "package": "libz",
                                  "ranges": [{"introduced": None, "fixed": None}],
                                  "severity": 10, "likelihood": 1, "day": 3}, "feed")
        st, b = self.call("GET", "/exposures", token="ops")
        self.assertEqual([(e["advisory_id"], e["ecosystem"], e["version"]) for e in b["exposures"]],
                         [("A1", "heron", "1.9.0"), ("A2", "plain", "1.0.0")])
        b = self.call("GET", "/exposures?ecosystem=heron", token="ops")[1]
        self.assertEqual([e["advisory_id"] for e in b["exposures"]], ["A1"])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=crane", token="ops")[1]["exposures"], [])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=nope", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?ecosystem=", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?ecosystem=nope&deployment_id=zz", token="ops")[0], 422)
        # a range bound is validated in the advisory's ecosystem; introduced must be older than fixed
        bad = {"advisory_id": "A3", "ecosystem": "wren", "package": "x",
               "ranges": [{"introduced": "1.0", "fixed": None}], "severity": 1, "likelihood": 1, "day": 3}
        self.assertEqual(self.post("/advisories", bad, "feed")[0], 422)
        bad["ranges"] = [{"introduced": "1.2.0", "fixed": "1.2.0+build"}]
        self.assertEqual(self.post("/advisories", bad, "feed")[0], 422)

    def test_yanks(self):
        self.rel("libz", "2.0", "heron")
        self.rel("libz", "2.1", "heron")
        r = self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}, "feed")
        self.assertEqual(r, (200, {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}))
        r = self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}, "feed")
        self.assertEqual((r[0], self.code(r)), (409, "already_yanked"))
        r = self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 9}, "feed")
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        r = self.post("/yanks", {"package": "nothing", "version": "1.0.0", "day": 9}, "feed")
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        self.assertEqual(self.post("/yanks", {"package": "libz", "version": "x", "day": 9}, "feed")[0], 422)
        self.assertEqual(self.post("/yanks", {"package": "libz", "version": "1.0.0"}, "feed")[0], 422)
        self.assertEqual(self.post("/yanks", {"package": "libz", "version": "1.0.0", "day": 9}, "ops")[0], 403)
        # the planner sees no yanked release, and a yanked release can still be scanned
        self.post("/deployments/d1/scans", {"day": 10, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}, "scan")
        self.post("/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                  "ranges": [{"introduced": None, "fixed": "2.1"}],
                                  "severity": 50, "likelihood": 1, "day": 10}, "feed")
        del CALLS[:]
        r = self.post("/plans", {"day": 10, "slots": 3}, "ops")
        self.assertEqual(CALLS[0][3], {("heron", "libz"): ["2.1"]})
        self.assertEqual(r[1]["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}])
        # a retry returns the same answer
        self.assertEqual(self.post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9},
                                   "feed", key="Y"), (409, self.call_none()) if False else self.post(
            "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9}, "feed", key="Y"))

    def call_none(self):
        return None

    def test_freezes(self):
        body = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
        r = self.post("/freezes", body, "tt1")
        self.assertEqual(r, (201, {"freeze": body}))
        self.assertEqual(self.post("/freezes", body, "ops")[0], 201)
        self.assertEqual(self.post("/freezes", body, "feed")[0], 403)
        self.assertEqual(self.post("/freezes", body, "scan")[0], 403)
        self.assertEqual(self.call("POST", "/freezes", body, "tt1")[0], 422)  # no key
        r = self.post("/freezes", dict(body, deployment_id="d2"), "tt1")
        self.assertEqual((r[0], self.code(r)), (404, "not_found"))
        r = self.post("/freezes", dict(body, deployment_id="nope"), "ops")
        self.assertEqual(r[0], 404)
        for bad in [dict(body, **{"from": 9}), dict(body, until=11), dict(body, day=-1), dict(body, extra=1),
                    dict(body, deployment_id=3)]:
            self.assertEqual(self.post("/freezes", bad, "ops")[0], 422, bad)
        r = self.post("/freezes", dict(body, day=4), "ops", key="stale")
        self.assertEqual((r[0], self.code(r)), (409, "stale_time"))
        self.assertEqual(self.post("/freezes", dict(body, day=4), "ops", key="stale"), r)
        # planner sees frozen days
        self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 10}, "feed")
        del CALLS[:]
        self.post("/plans", {"day": 13, "slots": 1}, "ops")
        self.post("/plans", {"day": 16, "slots": 1}, "ops")
        self.assertEqual([c[2]["d1"]["frozen"] for c in CALLS], [True, False])
        self.assertEqual(CALLS[0][2]["d2"]["frozen"], False)

    def test_dashboard(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/dashboard")
        r = conn.getresponse()
        data = r.read()
        self.assertEqual(r.status, 200)
        self.assertTrue(r.getheader("Content-Type").startswith("text/html"))
        self.assertIn(b"<html", data.lower())

    def test_import_stage1_document(self):
        import hashlib
        import hmac as hm
        from app.service import canonical, EXPORT_KEY_V1
        state = {
            "teams": {"t1": "tt1"}, "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
            "used_tokens": ["feed", "ops", "scan", "tt1"],
            "deployments": {"d1": {"team_id": "t1", "criticality": 3, "windows": [0, 3],
                                   "packages": {"libz": "1.0.0"}, "last_scan_day": 4}},
            "releases": {"libz": ["1.0.0", "1.2.0"]},
            "advisories": {"A1": {"advisory_id": "A1", "package": "libz",
                                  "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                                  "likelihood": 1, "published_day": 4, "exploited_day": None}},
            "exposures": {"d1": {"A1": {"opened_day": 4, "fix_by": 34}}},
            "plans": {"5": {"day": 5, "slots": 2, "upgrades": [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]}},
            "highest_day": 7,
            "idem": {"role:feed": {"K": {"path": "POST /releases", "body": canonical(
                {"package": "libz", "version": "1.2.0", "day": 2}), "status": 201,
                "resp": {"release": {"package": "libz", "version": "1.2.0", "day": 2}}}}},
        }
        sig = hm.new(EXPORT_KEY_V1, canonical(state).encode(), hashlib.sha256).hexdigest()
        doc = {"format": "exposure-state-v1", "state": state, "hmac": sig}
        self.assertEqual(self.call("POST", "/_test/import", dict(doc, hmac="0" * 64))[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        d = self.call("GET", "/deployments/d1", token="tt1")[1]["deployment"]
        self.assertEqual(d["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        e = self.call("GET", "/exposures", token="ops")[1]["exposures"][0]
        self.assertEqual((e["ecosystem"], e["opened_day"], e["fix_by"]), ("plain", 4, 34))
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["day"], 7)
        # the stored response is repeated exactly as it was (no ecosystem added)
        r = self.post("/releases", {"day": 2, "version": "1.2.0", "package": "libz"}, "feed", key="K")
        self.assertEqual(r, (201, {"release": {"package": "libz", "version": "1.2.0", "day": 2}}))
        self.assertEqual(self.post("/plans", {"day": 5, "slots": 1}, "ops")[0], 409)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 7}, "feed")[0], 409)
        # survives a restart, and a new export imports into a fresh data dir
        export = self.call("GET", "/_test/export")[1]
        self.assertEqual(export["format"], "exposure-state-v4")
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["day"], 7)
        self.assertEqual(self.call("GET", "/_test/export")[1], export)
        bad = dict(doc, format="exposure-state-v9")
        self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422)


class Stage3RequiresTest(Base):
    ABSENT = object()

    def rel(self, pkg, ver, requires=ABSENT, eco=None, day=0, key=None):
        body = {"package": pkg, "version": ver, "day": day}
        if eco:
            body["ecosystem"] = eco
        if requires is not self.ABSENT:
            body["requires"] = requires
        return self.post("/releases", body, "feed", key)

    @staticmethod
    def req(pkg, lo=None, hi=None):
        return {"package": pkg, "range": {"introduced": lo, "fixed": hi}}

    def scan(self, dep, pkgs, day=5):
        body = {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}
        r = self.post("/deployments/%s/scans" % dep, body, "scan")
        self.assertEqual(r[0], 200)

    def advisory(self, pkg, adv="A1"):
        r = self.post("/advisories", {"advisory_id": adv, "package": pkg,
                                      "ranges": [{"introduced": None, "fixed": None}],
                                      "severity": 50, "likelihood": 10, "day": 5}, "feed")
        self.assertEqual(r[0], 201)

    def via(self, dep="d1"):
        st, body = self.call("GET", "/exposures?deployment_id=" + dep, token="ops")
        self.assertEqual(st, 200)
        return {e["package"]: e["via"] for e in body["exposures"]}

    def test_requires_validation(self):
        good = self.req("libz", "1.2.0", "2.0.0")
        bad = [
            [self.req("p%d" % i) for i in range(11)],         # 11 entries
            [self.req("app")],                                 # own package
            [self.req("libz"), self.req("libz", "1.0.0")],     # duplicate package
            [self.req("libz", "nope")],                        # bad version
            [self.req("libz", "2.0.0", "1.0.0")],              # introduced > fixed
            [self.req("libz", "1.0.0", "1.0.0")],              # introduced == fixed
            [dict(self.req("libz"), extra=1)],                 # unknown key
            [{"package": "libz"}],                             # missing range
            [{"range": {"introduced": None, "fixed": None}}],  # missing package
            [{"package": "libz", "range": {"introduced": None}}],
            [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
            [{"package": "libz", "range": []}],
            [{"package": "Bad Name", "range": {"introduced": None, "fixed": None}}],
            ["libz"], [None],
            None, "libz", {}, 5, True,
        ]
        for i, reqs in enumerate(bad):
            r = self.rel("app", "1.0.%d" % i, reqs)
            self.assertEqual(r[0], 422, reqs)
            self.assertEqual(self.code(r), "validation_failed", reqs)
        # the version syntax is the release's ecosystem's
        r = self.rel("app", "2.0", [self.req("libz", "zzz")], eco="heron")
        self.assertEqual(r[0], 422)
        # 10 entries, empty list and a good one are accepted
        ten = [self.req("p%d" % i) for i in range(10)]
        self.assertEqual(self.rel("big", "1.0.0", ten)[0], 201)
        self.assertEqual(self.rel("none", "1.0.0", [])[0], 201)
        self.assertEqual(self.rel("app", "5.0.0", [good])[0], 201)
        # nothing was released by the rejected requests
        self.assertEqual(self.rel("app", "1.0.0", [good])[0], 201)

    def test_requires_422_before_409(self):
        self.assertEqual(self.rel("app", "1.0.0")[0], 201)
        r = self.rel("app", "1.0.0", [self.req("app")])
        self.assertEqual(r[0], 422)
        r = self.rel("app", "1.0.0", [self.req("libz")])
        self.assertEqual((r[0], self.code(r)), (409, "already_released"))

    def test_yanks_reject_requires(self):
        self.rel("app", "1.0.0")
        r = self.post("/yanks", {"package": "app", "version": "1.0.0", "day": 1, "requires": []}, "feed")
        self.assertEqual(r[0], 422)

    def test_record_shows_requires(self):
        r = self.rel("app", "2.1.0", [self.req("libz", "1.2.0", "2.0.0"), self.req("zlib")], day=3)
        self.assertEqual(r, (201, {"release": {
            "ecosystem": "plain", "package": "app", "version": "2.1.0", "day": 3,
            "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}},
                         {"package": "zlib", "range": {"introduced": None, "fixed": None}}]}}))
        r = self.rel("app", "2.2.0", day=3)
        self.assertEqual(r[1]["release"]["requires"], [])
        r = self.rel("app", "2.3.0", [], day=3)
        self.assertEqual(r[1]["release"]["requires"], [])

    def test_via_example(self):
        for v in ("1.0.0",):
            self.rel("api", v, [self.req("libz")])
            self.rel("worker", v, [self.req("libz")])
            self.rel("libz", v)
            self.rel("solo", v)
        self.scan("d1", [("api", "1.0.0"), ("worker", "1.0.0"), ("libz", "1.0.0"), ("solo", "1.0.0")])
        for i, p in enumerate(("libz", "api", "solo", "worker")):
            self.advisory(p, "A%d" % i)
        self.assertEqual(self.via(), {"libz": ["api", "worker"], "api": ["api"], "solo": ["solo"], "worker": ["worker"]})
        # another deployment is independent
        self.scan("d2", [("libz", "1.0.0")])
        self.assertEqual(self.via("d2"), {"libz": ["libz"]})

    def test_via_transitive_cycle_and_edges(self):
        self.rel("a", "1.0.0", [self.req("b")])
        self.rel("b", "1.0.0", [self.req("c")])
        self.rel("c", "1.0.0")
        self.rel("x", "1.0.0", [self.req("y")])
        self.rel("y", "1.0.0", [self.req("x")])
        self.rel("m", "1.0.0", [self.req("notrun", "5.0.0", "6.0.0")])  # requires a package not run
        self.scan("d1", [("a", "1.0.0"), ("b", "1.0.0"), ("c", "1.0.0"), ("x", "1.0.0"), ("y", "1.0.0"), ("m", "1.0.0")])
        for i, p in enumerate("abcxym"):
            self.advisory(p, "A%d" % i)
        v = self.via()
        self.assertEqual(v["c"], ["a"])
        self.assertEqual(v["b"], ["a"])
        self.assertEqual(v["a"], ["a"])
        self.assertEqual((v["x"], v["y"]), ([], []))   # a cycle has no top-level package
        self.assertEqual(v["m"], ["m"])

    def test_via_uses_running_version_and_yanked_release(self):
        self.rel("app", "1.0.0")
        self.rel("app", "2.0.0", [self.req("libz")])
        self.rel("libz", "1.0.0")
        self.scan("d1", [("app", "2.0.0"), ("libz", "1.0.0")])
        self.advisory("libz")
        self.assertEqual(self.via(), {"libz": ["app"]})
        # yanking the release the deployment runs does not change via
        r = self.post("/yanks", {"package": "app", "version": "2.0.0", "day": 5}, "feed")
        self.assertEqual(r[0], 200)
        self.assertEqual(self.via(), {"libz": ["app"]})
        # a deployment running the old release has no requirement
        self.scan("d2", [("app", "1.0.0"), ("libz", "1.0.0")])
        self.assertEqual(self.via("d2"), {"libz": ["libz"]})

    def test_via_is_per_ecosystem(self):
        self.rel("app", "1.0", [self.req("libz")], eco="heron")
        self.rel("libz", "1.0.0", eco="plain")
        body = {"day": 5, "packages": [{"package": "app", "version": "1.0", "ecosystem": "heron"},
                                       {"package": "libz", "version": "1.0.0"}]}
        self.assertEqual(self.post("/deployments/d1/scans", body, "scan")[0], 200)
        self.advisory("libz")
        self.assertEqual(self.via(), {"libz": ["libz"]})  # the heron app does not require plain libz

    def test_requires_persist_across_restart_and_import(self):
        self.rel("app", "1.0.0", [self.req("libz", "1.0.0", "2.0.0")])
        self.rel("libz", "1.0.0")
        self.scan("d1", [("app", "1.0.0"), ("libz", "1.0.0")])
        self.advisory("libz")
        before = self.call("GET", "/exposures", token="ops")[1]
        self.assertEqual(before["exposures"][0]["via"], ["app"])
        export = self.call("GET", "/_test/export")
        self.assertEqual(export[1]["format"], "exposure-state-v4")
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1], before)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        self.assertEqual(self.rel("app", "1.0.0", day=5)[1]["error"]["code"], "already_released")
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import", export[1])[0], 204)
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1], before)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/exposures", token="ops")[1], before)

    def test_import_stage2_document(self):
        import hashlib
        import hmac as hm
        from app.service import canonical
        self.rel("libz", "1.0.0")
        doc = self.call("GET", "/_test/export")[1]
        state = json.loads(json.dumps(doc["state"]))
        text = canonical(self._strip_requires(state))
        sig = hm.new(b"exposure-stage2-export-key-v2", text.encode(), hashlib.sha256).hexdigest()
        r = self.call("POST", "/_test/import", {"format": "exposure-state-v2", "state": json.loads(text), "hmac": sig})
        self.assertEqual(r[0], 204)
        self.assertEqual(self.call("GET", "/_test/export")[1]["format"], "exposure-state-v4")
        self.assertEqual(self.rel("libz", "1.0.0")[1]["error"]["code"], "already_released")
        self.assertEqual(self.rel("app", "1.0.0", [self.req("libz")])[0], 201)

    @staticmethod
    def _strip_requires(state):
        def walk(x):
            if isinstance(x, dict):
                return {k: walk(v) for k, v in x.items() if k != "requires"}
            if isinstance(x, list):
                return [walk(v) for v in x]
            return x
        return walk(state)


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
