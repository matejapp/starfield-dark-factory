"""Reading the past (as_of) and the stage-2 upgrade (stage 3)."""

import hashlib
import hmac as hm
import json
import random
import shutil
import tempfile

from app.service import canonical
from app.state import pack_resp
from tests.test_http import Base, RESET, setUpModule, tearDownModule  # noqa: F401  (the fake planner)


class PastBase(Base):
    def rel(self, pkg, ver, day=0, requires=None, key=None):
        body = {"package": pkg, "version": ver, "day": day}
        if requires is not None:
            body["requires"] = requires
        return self.post("/releases", body, "feed", key)

    @staticmethod
    def req(pkg, lo=None, hi=None):
        return {"package": pkg, "range": {"introduced": lo, "fixed": hi}}

    def scan(self, dep, pkgs, day, key=None):
        body = {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]}
        r = self.post("/deployments/%s/scans" % dep, body, "scan", key)
        self.assertEqual(r[0], 200, r)

    def advisory(self, adv, pkg, lo, hi, sev, day):
        r = self.post("/advisories", {"advisory_id": adv, "package": pkg,
                                      "ranges": [{"introduced": lo, "fixed": hi}],
                                      "severity": sev, "likelihood": 10, "day": day}, "feed")
        self.assertEqual(r[0], 201, r)

    def get(self, path, token="ops"):
        return self.call("GET", path, token=token)

    def exposures(self, qs=""):
        st, body = self.get("/exposures" + qs)
        self.assertEqual(st, 200, body)
        return body

    def invalid(self, path, token="ops"):
        st, body = self.get(path, token)
        self.assertEqual((st, body["error"]["code"]), (422, "validation_failed"), path)


class AsOfTest(PastBase):
    def build(self):
        for v in ("1.0.0", "1.2.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("app", "1.0.0")
        self.rel("app", "2.0.0", requires=[self.req("libz")])
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 1)
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 4}, "feed")[0], 200)
        r = self.post("/deployments/d1/changes", {"day": 5, "criticality": 5, "windows": [1]}, "ops")
        self.assertEqual(r[0], 200, r)
        self.scan("d1", [("libz", "1.2.0"), ("app", "2.0.0")], 6)
        self.scan("d1", [("libz", "1.0.0"), ("app", "2.0.0")], 8)
        self.assertEqual(self.rel("libz", "3.0.0", day=16)[0], 201)

    def test_states_across_days(self):
        self.build()
        ex = lambda d: self.exposures("?as_of=%d" % d)["exposures"]
        sm = lambda d: self.get("/summary?as_of=%d" % d)[1]
        zero = lambda d: {"day": d, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for d in (0, 1):
            self.assertEqual(ex(d), [])
            self.assertEqual(sm(d), zero(d))
        e2 = {"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
              "version": "1.0.0", "opened_day": 2, "fix_by": 9, "exploited": False, "overdue": False,
              "via": ["libz"], "accepted_until": None}
        self.assertEqual(ex(2), [e2])
        self.assertEqual(ex(3), [e2])
        self.assertEqual(sm(2), {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95})
        # exploited on day 4
        self.assertEqual(ex(4), [dict(e2, exploited=True)])
        self.assertEqual(sm(4), {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 3 * 95 * 10})
        # criticality 5 from day 5
        self.assertEqual(sm(5)["risk"], 5 * 95 * 10)
        # closed by the scan of day 6, reopened on day 8 with the new running app
        self.assertEqual(ex(6), [])
        self.assertEqual(ex(7), [])
        self.assertEqual(sm(7), zero(7))
        e8 = dict(e2, opened_day=8, fix_by=15, exploited=True, via=["app"])
        self.assertEqual(ex(8), [e8])
        self.assertEqual(ex(15), [e8])
        # overdue once as_of passes fix_by
        self.assertEqual(ex(16), [dict(e8, overdue=True)])
        self.assertEqual(sm(16), {"day": 16, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
                                  "risk": 5 * 95 * 10 * 5})
        self.assertEqual(sm(15)["overdue"], 0)
        # as_of at the highest day is what the plain read shows
        self.assertEqual(self.exposures(), self.exposures("?as_of=16"))
        self.assertEqual(self.get("/summary")[1], sm(16))
        self.assertEqual(self.get("/deployments/d1")[1], self.get("/deployments/d1?as_of=16")[1])

    def test_deployment_as_of(self):
        self.build()
        dep = lambda d: self.get("/deployments/d1?as_of=%d" % d)[1]["deployment"]
        self.assertEqual(dep(0), {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
                                  "packages": [], "last_scan_day": None})
        self.assertEqual(dep(1)["packages"], [{"ecosystem": "plain", "package": "app", "version": "1.0.0"},
                                              {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual((dep(1)["last_scan_day"], dep(4)["last_scan_day"]), (1, 1))
        self.assertEqual((dep(4)["criticality"], dep(4)["windows"]), (3, [0, 3]))
        self.assertEqual((dep(5)["criticality"], dep(5)["windows"], dep(5)["last_scan_day"]), (5, [1], 1))
        self.assertEqual((dep(6)["last_scan_day"], dep(7)["last_scan_day"]), (6, 6))
        self.assertEqual({p["package"]: p["version"] for p in dep(7)["packages"]}, {"libz": "1.2.0", "app": "2.0.0"})
        self.assertEqual({p["package"]: p["version"] for p in dep(8)["packages"]}, {"libz": "1.0.0", "app": "2.0.0"})
        # a deployment that was never scanned
        self.assertEqual(self.get("/deployments/d2?as_of=16")[1]["deployment"]["last_scan_day"], None)
        # visibility is judged on the caller as now
        self.assertEqual(self.get("/deployments/d1?as_of=3", "tt1")[0], 200)
        self.assertEqual(self.get("/deployments/d1?as_of=3", "tt2")[0], 404)
        self.assertEqual(self.get("/deployments/zzz?as_of=3")[0], 404)

    def test_validation_and_order(self):
        self.build()  # highest day 16
        for bad in ("-1", "x", "", "1.5", "%203", "+3", "17", "99999999999999999999999", "%D9%A3", "1e1", "0x3", "3%0A"):
            self.invalid("/summary?as_of=" + bad)
            self.invalid("/exposures?as_of=" + bad)
            self.invalid("/deployments/d1?as_of=" + bad)
        for good in ("0", "007", "16", "000016"):
            self.assertEqual(self.get("/summary?as_of=" + good)[0], 200, good)
        self.assertEqual(self.get("/summary?as_of=007")[1]["day"], 7)
        # the first as_of counts
        self.assertEqual(self.get("/summary?as_of=2&as_of=zzz")[1]["day"], 2)
        self.invalid("/summary?as_of=zzz&as_of=2")
        # 401 and 403 come first
        self.assertEqual(self.call("GET", "/summary?as_of=x")[0], 401)
        self.assertEqual(self.get("/summary?as_of=x", "feed")[0], 403)
        # exposures: ecosystem, limit, after, as_of are 422 before the deployment 404
        self.assertEqual(self.get("/exposures?deployment_id=zzz&as_of=3")[0], 404)
        self.invalid("/exposures?deployment_id=zzz&as_of=x")
        self.invalid("/exposures?deployment_id=zzz&as_of=3&limit=0")
        self.invalid("/exposures?deployment_id=zzz&as_of=3&after=bad")
        self.invalid("/exposures?deployment_id=zzz&as_of=3&ecosystem=nope")
        self.invalid("/exposures?as_of=3&limit=0")
        # deployments: the 422 comes before the 404, also for a deployment of another team
        self.invalid("/deployments/zzz?as_of=x")
        self.invalid("/deployments/d2?as_of=x", "tt1")
        self.assertEqual(self.get("/deployments/d2?as_of=3", "tt1")[0], 404)
        # without as_of nothing changed
        self.assertEqual(self.get("/summary")[1]["day"], 16)

    def test_other_parameters_apply(self):
        self.build()
        self.rel("wrenpkg", "1.0", day=16)
        for i in range(4):
            self.advisory("B%d" % i, "libz", "1.0.0", "1.2.0", 50, 16)
        self.scan("d2", [("libz", "1.0.0")], 16)
        everything = self.exposures("?as_of=16&limit=500")["exposures"]
        self.assertEqual(len(everything), 1 + 4 + 1 * 5)  # d1: A1 + B0-B3 ; d2: A1 + B0-B3
        paged, after = [], ""
        while True:
            page = self.exposures("?as_of=16&limit=3" + after)
            paged += page["exposures"]
            if not page["has_more"]:
                break
            last = page["exposures"][-1]
            after = "&after=%s/%s" % (last["deployment_id"], last["advisory_id"])
        self.assertEqual(paged, everything)
        only = self.exposures("?as_of=16&deployment_id=d2")["exposures"]
        self.assertEqual([e["deployment_id"] for e in only], ["d2"] * len(only))
        self.assertEqual(self.exposures("?as_of=16&ecosystem=heron")["exposures"], [])
        # a team sees only its own
        st, body = self.get("/exposures?as_of=16&limit=500", "tt2")
        self.assertEqual({e["deployment_id"] for e in body["exposures"]}, {"d2"})
        # a deployment's list as of a day it had none is empty
        self.assertEqual(self.exposures("?as_of=3&deployment_id=d2")["exposures"], [])

    def test_via_in_the_past(self):
        self.rel("libz", "1.0.0")
        self.rel("app", "1.0.0")
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 1)
        self.advisory("A1", "libz", None, None, 50, 2)
        self.rel("app", "2.0.0", day=3, requires=[self.req("libz", "1.0.0", "2.0.0")])
        self.scan("d1", [("libz", "1.0.0"), ("app", "2.0.0")], 4)
        via = lambda d: self.exposures("?as_of=%d" % d)["exposures"][0]["via"]
        self.assertEqual((via(2), via(3)), (["libz"], ["libz"]))
        self.assertEqual(via(4), ["app"])
        self.assertEqual(self.exposures()["exposures"][0]["via"], ["app"])


class Driver:
    """Random traffic over a few days, with the fleet recorded at the end of every day."""

    def __init__(self, test, seed, days=40):
        self.t = test
        self.rnd = random.Random(seed)
        self.days = days
        self.snap = {}
        self.advs = []
        self.nrel = {}
        self.count = 0
        self.pool = ["libz", "app", "web", "db", "lib2"]

    def capture(self):
        t = self.t
        return {
            "summary": t.get("/summary")[1],
            "exposures": t.exposures("?limit=500"),
            "deps": {d: t.get("/deployments/" + d)[1] for d in ("d1", "d2")},
        }

    def run(self):
        t, r = self.t, self.rnd
        for p in self.pool:
            self.nrel[p] = 0
        for p in self.pool:
            for _ in range(3):
                self.release(p, 0)
        day = 0
        for step in range(self.days * 4):
            if step % 4 == 0 and step:
                self.snap[day] = self.capture()
                day += 1
            self.step(day)
        self.snap[day] = self.capture()
        return self.snap

    def key(self):
        self.count += 1
        return "k%d" % self.count

    def release(self, pkg, day):
        r = self.rnd
        self.nrel[pkg] += 1
        others = [p for p in self.pool if p != pkg]
        reqs = [{"package": p, "range": {"introduced": None, "fixed": None}}
                for p in r.sample(others, r.randint(0, 2))]
        body = {"package": pkg, "version": "1.%d.0" % self.nrel[pkg], "day": day}
        if reqs:
            body["requires"] = reqs
        self.t.post("/releases", body, "feed", self.key())

    def step(self, day):
        t, r = self.t, self.rnd
        what = r.choice(["scan", "scan", "scan", "adv", "adv", "exploit", "change", "release", "yank"])
        if what == "scan":
            dep = r.choice(["d1", "d2"])
            pkgs = [{"package": p, "version": "1.%d.0" % r.randint(1, self.nrel[p])}
                    for p in r.sample(self.pool, r.randint(0, len(self.pool)))]
            t.post("/deployments/%s/scans" % dep, {"day": day, "packages": pkgs}, "scan", self.key())
        elif what == "adv":
            p = r.choice(self.pool)
            lo, hi = sorted(r.sample(range(1, self.nrel[p] + 2), 2))
            adv = "A%d" % len(self.advs)
            res = t.post("/advisories", {"advisory_id": adv, "package": p,
                                         "ranges": [{"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % hi}],
                                         "severity": r.choice([10, 50, 80, 95]), "likelihood": 5, "day": day},
                         "feed", self.key())
            if res[0] == 201:
                self.advs.append(adv)
        elif what == "exploit" and self.advs:
            t.post("/advisories/%s/exploited" % r.choice(self.advs), {"day": day}, "feed", self.key())
        elif what == "change":
            body = {"day": day}
            if r.random() < 0.6:
                body["criticality"] = r.randint(1, 5)
            if r.random() < 0.6 or len(body) == 1:
                body["windows"] = r.sample(range(7), r.randint(1, 3))
            t.post("/deployments/%s/changes" % r.choice(["d1", "d2"]), body, "ops", self.key())
        elif what == "release":
            self.release(r.choice(self.pool), day)
        elif what == "yank":
            p = r.choice(self.pool)
            t.post("/yanks", {"package": p, "version": "1.%d.0" % r.randint(1, self.nrel[p]), "day": day},
                   "feed", self.key())


class HistoryTest(PastBase):
    def check_all(self, snap, floor=0):
        for day, s in sorted(snap.items()):
            if day < floor:
                continue
            q = "?as_of=%d" % day
            self.assertEqual(self.get("/summary" + q)[1], s["summary"], day)
            self.assertEqual(self.exposures(q + "&limit=500"), s["exposures"], day)
            for d, rec in s["deps"].items():
                self.assertEqual(self.get("/deployments/%s%s" % (d, q))[1], rec, (day, d))

    def test_every_day_matches_what_was_current(self):
        for seed in (1, 2, 3):
            self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)
            snap = Driver(self, seed).run()
            self.assertTrue(any(s["exposures"]["exposures"] for s in snap.values()))
            self.check_all(snap)

    def test_restart_and_export_round_trip(self):
        snap = Driver(self, 7).run()
        self.check_all(snap)
        export = self.call("GET", "/_test/export")
        self.assertEqual(export[0], 200)
        self.stop()
        self.start()
        self.check_all(snap)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        # into a fresh container
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import", export[1])[0], 204)
        self.check_all(snap)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        self.stop()
        self.start()  # the import is durable, history included
        self.check_all(snap)
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])

    def test_reset_clears_history(self):
        Driver(self, 4, days=10).run()
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)
        self.assertEqual(self.get("/summary")[1]["day"], 0)
        self.invalid("/summary?as_of=1")
        self.assertEqual(self.exposures("?as_of=0"), {"exposures": [], "has_more": False})
        self.assertEqual(self.get("/deployments/d1?as_of=0")[1]["deployment"]["last_scan_day"], None)


class UpgradeTest(PastBase):
    """Stage-2 documents: no requires, no history, a floor at the highest day they record."""

    def stage2_document(self, doc):
        def walk(x):
            if isinstance(x, dict):
                return {k: walk(v) for k, v in x.items() if k not in ("requires", "history")}
            if isinstance(x, list):
                return [walk(v) for v in x]
            return x

        state = walk(doc["state"])
        # responses stored by the stage-2 service had no requires in their release records
        for keys in state["idem"].values():
            for rec in keys.values():
                if rec["path"] == "POST /releases" and rec["status"] == 201:
                    rec["z"] = pack_resp({"release": {"ecosystem": "plain", "package": "libz",
                                                      "version": "1.0.0", "day": 0}})
        text = canonical(state)
        mac = hm.new(b"exposure-stage2-export-key-v2", text.encode(), hashlib.sha256).hexdigest()
        return {"format": "exposure-state-v2", "state": json.loads(text), "hmac": mac}

    def build_old(self):
        self.assertEqual(self.rel("libz", "1.0.0", key="R1")[0], 201)
        self.rel("libz", "1.2.0")
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 4)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 6, "criticality": 4}, "ops")[0], 200)

    def test_import_stage2_document(self):
        self.build_old()
        before = {d: self.get("/summary?as_of=%d" % d)[1] for d in range(0, 7)}
        old_exposures = self.exposures()
        doc = self.stage2_document(self.call("GET", "/_test/export")[1])
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        # the floor is the highest day the document records (6)
        for d in range(0, 6):
            self.invalid("/summary?as_of=%d" % d)
            self.invalid("/exposures?as_of=%d" % d)
            self.invalid("/deployments/d1?as_of=%d" % d)
        self.assertEqual(self.get("/summary?as_of=6")[1], before[6])
        self.assertEqual(self.exposures("?as_of=6"), old_exposures)
        self.assertEqual(self.get("/deployments/d1?as_of=6")[1], self.get("/deployments/d1")[1])
        # a stored response is repeated exactly as it was: no requires
        r = self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "feed", key="R1")
        self.assertEqual(r, (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}))
        # the quarter continues; later days are read from the imported state plus what came after
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 8, "criticality": 1}, "ops")[0], 200)
        self.scan("d1", [("libz", "1.2.0")], 9)
        self.assertEqual(self.get("/summary?as_of=7")[1]["risk"], 4 * 95)
        self.assertEqual(self.get("/summary?as_of=8")[1]["risk"], 1 * 95)
        self.assertEqual(self.get("/summary?as_of=9")[1]["open_exposures"], 0)
        self.assertEqual(self.get("/deployments/d1?as_of=7")[1]["deployment"]["criticality"], 4)
        self.assertEqual(self.get("/deployments/d1?as_of=8")[1]["deployment"]["criticality"], 1)
        self.assertEqual(self.get("/deployments/d1?as_of=8")[1]["deployment"]["last_scan_day"], 3)
        self.assertEqual(self.get("/deployments/d1?as_of=9")[1]["deployment"]["last_scan_day"], 9)
        self.invalid("/summary?as_of=5")
        # new releases do carry requires
        r = self.rel("app", "1.0.0", day=9, requires=[self.req("libz")])
        self.assertEqual(r[1]["release"]["requires"][0]["package"], "libz")
        # a stage-3 export of that state carries the floor, and survives a restart and another import
        snap = {d: (self.get("/summary?as_of=%d" % d)[1], self.exposures("?as_of=%d" % d)) for d in range(6, 10)}
        export = self.call("GET", "/_test/export")
        self.assertEqual(export[1]["format"], "exposure-state-v4")
        for round_ in range(2):
            self.stop()
            if round_ == 1:
                shutil.rmtree(self.dir)
                self.dir = tempfile.mkdtemp()
                self.start()
                self.assertEqual(self.call("POST", "/_test/import", export[1])[0], 204)
            else:
                self.start()
            self.invalid("/summary?as_of=5")
            for d, (s, e) in snap.items():
                self.assertEqual(self.get("/summary?as_of=%d" % d)[1], s)
                self.assertEqual(self.exposures("?as_of=%d" % d), e)
            self.assertEqual(self.call("GET", "/_test/export")[1], export[1])

    def test_floor_of_a_stage1_document(self):
        self.build_old()
        doc = self.call("GET", "/_test/export")[1]
        s1 = {
            "teams": doc["state"]["teams"], "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
            "used_tokens": doc["state"]["used_tokens"],
            "deployments": {
                k: {"team_id": d["team_id"], "criticality": d["criticality"], "windows": d["windows"],
                    "packages": {p: v for _, p, v in d["packages"]}, "last_scan_day": d["last_scan_day"]}
                for k, d in doc["state"]["deployments"].items()
            },
            "releases": {"libz": ["1.0.0", "1.2.0"]},
            "advisories": {k: {kk: vv for kk, vv in a.items() if kk != "ecosystem"}
                           for k, a in doc["state"]["advisories"].items()},
            "exposures": doc["state"]["exposures"], "plans": {}, "highest_day": 6, "idem": {},
        }
        text = canonical(s1)
        mac = hm.new(b"exposure-stage1-export-key-v1", text.encode(), hashlib.sha256).hexdigest()
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import",
                                   {"format": "exposure-state-v1", "state": json.loads(text), "hmac": mac})[0], 204)
        self.invalid("/summary?as_of=5")
        self.assertEqual(self.get("/summary?as_of=6")[1]["open_exposures"], 1)
        self.assertEqual(self.get("/summary?as_of=6")[1]["risk"], 4 * 95)
