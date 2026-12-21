"""Stage 4: amendments, withdrawals, late exploits, late scans, known, acceptances, and the stage-3 upgrade."""

import hashlib
import hmac as hm
import importlib
import importlib.util
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

from app.service import Service, canonical
from tests.test_http import CALLS, RESET, setUpModule, tearDownModule  # noqa: F401  (the fake planner)
from tests.test_past import PastBase


class S4Base(PastBase):
    def amend(self, adv, body, token="feed"):
        return self.post("/advisories/%s/amendments" % adv, body, token)

    def withdraw(self, adv, day, token="feed"):
        return self.post("/advisories/%s/withdrawal" % adv, {"day": day}, token)

    def flag(self, adv, day, since=None, token="feed"):
        body = {"day": day}
        if since is not None:
            body["since"] = since
        return self.post("/advisories/%s/exploited" % adv, body, token)

    def accept(self, dep, adv, until, day, token="ops"):
        return self.post("/acceptances", {"deployment_id": dep, "advisory_id": adv, "until": until, "day": day}, token)

    def late(self, dep, pkgs, day):
        return self.post("/deployments/%s/scans" % dep, {"day": day, "packages": [
            {"package": p, "version": v} for p, v in pkgs]}, "scan")

    def adv(self, adv_id):
        return self.get("/advisories/" + adv_id)[1]["advisory"]

    def libz(self):
        for v in ("1.0.0", "1.2.0", "1.4.0"):
            self.rel("libz", v)

    def one(self, qs):
        ex = self.exposures(qs)["exposures"]
        self.assertLessEqual(len(ex), 1, ex)
        return ex[0] if ex else None

    def summary(self, qs=""):
        return self.get("/summary" + qs)[1]


class AdvisoryChangeTest(S4Base):
    def test_amendments(self):
        self.libz()
        self.scan("d1", [("libz", "1.2.0")], 1)
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.assertIsNone(self.one("?"))
        a = self.adv("A1")
        self.assertEqual((a["amended_day"], a["withdrawn_day"]), (None, None))
        r = self.amend("A1", {"day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.4.0"}]})
        self.assertEqual(r[0], 200, r)
        rec = r[1]["advisory"]
        self.assertEqual(rec["ranges"], [{"introduced": "1.0.0", "fixed": "1.4.0"}])
        self.assertEqual((rec["severity"], rec["amended_day"], rec["withdrawn_day"], rec["published_day"]), (95, 4, None, 2))
        self.assertEqual(rec, self.adv("A1"))
        e = self.one("?")
        self.assertEqual((e["opened_day"], e["fix_by"], e["version"]), (4, 11, "1.2.0"))
        self.assertIsNone(self.one("?as_of=3"))
        self.assertEqual(self.one("?as_of=4")["fix_by"], 11)
        # a new severity moves fix_by, also back in time, but opened_day stays
        r = self.amend("A1", {"day": 6, "severity": 50})
        self.assertEqual((r[1]["advisory"]["severity"], r[1]["advisory"]["ranges"][0]["fixed"]), (50, "1.4.0"))
        self.assertEqual(self.one("?")["fix_by"], 4 + 90)
        self.assertEqual(self.one("?as_of=5")["fix_by"], 11)
        self.assertEqual(self.one("?as_of=6")["fix_by"], 94)
        self.assertEqual(self.summary()["risk"], 3 * 50)
        self.assertEqual(self.summary("?as_of=5")["risk"], 3 * 95)
        # ranges that no longer cover the version close the exposure
        r = self.amend("A1", {"day": 8, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 95})
        self.assertEqual(r[1]["advisory"]["amended_day"], 8)
        self.assertIsNone(self.one("?"))
        self.assertIsNotNone(self.one("?as_of=7"))
        self.assertEqual(self.summary()["open_exposures"], 0)

    def test_amendment_errors(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        good = {"day": 4, "severity": 10}
        self.assertEqual(self.amend("A1", {"day": 4})[0], 422)
        self.assertEqual(self.amend("A1", {"severity": 10})[0], 422)
        for bad in ({"day": 4, "severity": 10, "x": 1}, {"day": 4, "ranges": []}, {"day": 4, "ranges": None},
                    {"day": 4, "ranges": [{"introduced": "x", "fixed": None}]},
                    {"day": 4, "ranges": [{"introduced": "1.2.0", "fixed": "1.0.0"}]},
                    {"day": 4, "ranges": [{"introduced": None}]},
                    {"day": 4, "severity": 101}, {"day": 4, "severity": -1}, {"day": 4, "severity": True},
                    {"day": 4, "severity": "5"}, {"day": -1, "severity": 5}, {"day": "4", "severity": 5}):
            r = self.amend("A1", bad)
            self.assertEqual((r[0], r[1]["error"]["code"]), (422, "validation_failed"), bad)
        # a range is read in the advisory's ecosystem
        self.post("/releases", {"ecosystem": "heron", "package": "wp", "version": "1.0", "day": 0}, "feed")
        self.post("/advisories", {"advisory_id": "H1", "ecosystem": "heron", "package": "wp",
                                  "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 5, "likelihood": 1,
                                  "day": 2}, "feed")
        self.assertEqual(self.amend("H1", {"day": 4, "ranges": [{"introduced": "1.0", "fixed": "1.5"}]})[0], 200)
        self.assertEqual(self.amend("H1", {"day": 4, "ranges": [{"introduced": "1.0.0.0.0.0", "fixed": None}]})[0], 422)
        self.assertEqual(self.amend("nope", good)[0], 404)
        self.assertEqual(self.amend("nope", {})[0], 404)  # the path comes before the body
        self.assertEqual(self.amend("A1", good, "ops")[0], 403)
        self.assertEqual(self.amend("A1", good, "scan")[0], 403)
        self.assertEqual(self.call("POST", "/advisories/A1/amendments", good, "feed")[0], 422)  # no key
        # a repeat with the key returns the stored response; another body under the key is a reuse
        r1 = self.post("/advisories/A1/amendments", {"day": 5, "severity": 20}, "feed", key="kk")
        self.assertEqual(self.post("/advisories/A1/amendments", {"day": 5, "severity": 20}, "feed", key="kk"), r1)
        r = self.post("/advisories/A1/amendments", {"day": 5, "severity": 21}, "feed", key="kk")
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "idempotency_key_reuse"))
        # days do not go back
        r = self.amend("A1", {"day": 4, "severity": 30})
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))

    def test_withdrawal(self):
        self.libz()
        self.scan("d1", [("libz", "1.0.0")], 1)
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.assertIsNotNone(self.one("?"))
        for bad in ({}, {"day": 5, "x": 1}, {"day": "5"}, {"day": -1}):
            self.assertEqual(self.post("/advisories/A1/withdrawal", bad, "feed")[0], 422)
        self.assertEqual(self.withdraw("nope", 5)[0], 404)
        self.assertEqual(self.withdraw("A1", 5, "ops")[0], 403)
        r = self.withdraw("A1", 5)
        self.assertEqual(r[0], 200, r)
        rec = r[1]["advisory"]
        self.assertEqual((rec["withdrawn_day"], rec["amended_day"], rec["severity"]), (5, None, 95))
        self.assertEqual(self.adv("A1")["withdrawn_day"], 5)
        self.assertIsNone(self.one("?"))
        self.assertEqual(self.summary(), {"day": 5, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertIsNotNone(self.one("?as_of=4"))
        self.assertEqual(self.summary("?as_of=4")["risk"], 3 * 95)
        for r in (self.withdraw("A1", 6), self.amend("A1", {"day": 6, "severity": 5}), self.flag("A1", 6),
                  self.flag("A1", 6, since=3)):
            self.assertEqual((r[0], r[1]["error"]["code"]), (409, "withdrawn"), r)
        # it exposes nothing from now on: a scan does not open it
        self.scan("d2", [("libz", "1.0.0")], 7)
        self.assertEqual(self.exposures()["exposures"], [])
        self.scan("d1", [("libz", "1.0.0")], 8)
        self.assertEqual(self.exposures()["exposures"], [])
        self.assertEqual(self.get("/summary?as_of=7")[1]["open_exposures"], 0)

    def test_exploited_since(self):
        self.libz()
        self.scan("d1", [("libz", "1.0.0")], 1)
        for i in range(4):
            self.advisory("A%d" % i, "libz", "1.0.0", "1.2.0", 50, 2 + i)
        self.assertEqual(self.get("/advisories/A0")[1]["advisory"]["exploited_day"], None)
        r = self.flag("A0", 10, since=4)
        self.assertEqual((r[0], r[1]["advisory"]["exploited_day"]), (200, 4))
        self.assertEqual(self.adv("A0")["exploited_day"], 4)
        r = self.flag("A1", 10)
        self.assertEqual(r[1]["advisory"]["exploited_day"], 10)
        self.assertEqual(self.flag("A2", 10, since=10)[1]["advisory"]["exploited_day"], 10)
        self.assertEqual(self.flag("A3", 10, since=5)[1]["advisory"]["exploited_day"], 5)  # published on 5
        for i, bad in enumerate((11, -1, True, "3", None, 2.5, [3])):
            self.advisory("B%d" % i, "libz", "1.0.0", "1.2.0", 50, 10)
            r = self.post("/advisories/B%d/exploited" % i, {"day": 10, "since": bad}, "feed")
            self.assertEqual((r[0], r[1]["error"]["code"]), (422, "validation_failed"), bad)
        r = self.flag("B0", 10, since=9)  # published on day 10
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "before_publication"))
        self.assertEqual(self.adv("B0")["exploited_day"], None)
        self.assertEqual(self.flag("B0", 10, since=10)[0], 200)
        # order: withdrawn, already exploited, before publication
        r = self.flag("A0", 11, since=0)
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "already_exploited"))
        self.withdraw("A0", 11)
        r = self.flag("A0", 11, since=0)
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "withdrawn"))
        # the late flag shows in the past as it is known now
        self.assertFalse(self.exposures("?as_of=3&limit=500")["exposures"][0]["exploited"])
        by = {e["advisory_id"]: e for e in self.exposures("?as_of=4&limit=500")["exposures"]}
        self.assertTrue(by["A0"]["exploited"])
        self.assertFalse(by["A1"]["exploited"])
        self.assertEqual(self.summary("?as_of=4")["exploited_open"], 1)
        self.assertEqual(self.summary("?as_of=5")["exploited_open"], 2)  # A0 (since 4) and A3 (since 5)


class LateScanTest(S4Base):
    def test_window_and_highest(self):
        self.libz()
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 20, "criticality": 2}, "ops")[0], 200)
        r = self.late("d1", [("libz", "1.0.0")], 5)
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))
        r = self.late("d1", [("libz", "1.0.0")], 6)
        self.assertEqual(r[0], 200, r)
        self.assertEqual(r[1]["deployment"]["last_scan_day"], 6)
        self.assertEqual(self.summary()["day"], 20)  # a late scan never lowers the highest day
        # every other request keeps the rule of stage 3
        r = self.post("/deployments/d1/changes", {"day": 19, "criticality": 2}, "ops")
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.advisory("A1", "libz", None, None, 5, 20), None)
        r = self.post("/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                                      "severity": 5, "likelihood": 1, "day": 19}, "feed")
        self.assertEqual(r[0], 409)
        r = self.post("/freezes", {"deployment_id": "d1", "from": 20, "until": 21, "day": 19}, "ops")
        self.assertEqual(r[0], 409)

    def test_late_scan_changes_the_past(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.scan("d1", [("libz", "1.0.0")], 12)
        self.assertEqual(self.one("?")["opened_day"], 12)
        r = self.late("d1", [("libz", "1.0.0")], 5)
        self.assertEqual(r[0], 200)
        d = r[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"][0]["version"]), (12, "1.0.0"))
        e = self.one("?")
        self.assertEqual((e["opened_day"], e["fix_by"]), (5, 12))
        self.assertIsNone(self.one("?as_of=4"))
        self.assertEqual(self.one("?as_of=5")["opened_day"], 5)
        self.assertEqual(self.get("/deployments/d1?as_of=4")[1]["deployment"]["last_scan_day"], None)
        self.assertEqual(self.get("/deployments/d1?as_of=7")[1]["deployment"]["last_scan_day"], 5)
        self.assertEqual(self.summary("?as_of=5")["risk"], 3 * 95)
        # a late scan between them: it counts only until the later scan
        self.assertEqual(self.late("d1", [("libz", "1.2.0")], 8)[0], 200)
        e = self.one("?")
        self.assertEqual(e["opened_day"], 12)
        self.assertEqual(self.one("?as_of=6")["opened_day"], 5)
        self.assertIsNone(self.one("?as_of=8"))
        self.assertIsNone(self.one("?as_of=11"))
        self.assertEqual(self.one("?as_of=12")["opened_day"], 12)
        dep = lambda d: self.get("/deployments/d1?as_of=%d" % d)[1]["deployment"]
        self.assertEqual((dep(9)["packages"][0]["version"], dep(9)["last_scan_day"]), ("1.2.0", 8))
        self.assertEqual((dep(12)["packages"][0]["version"], dep(12)["last_scan_day"]), ("1.0.0", 12))
        cur = self.get("/deployments/d1")[1]["deployment"]
        self.assertEqual((cur["packages"][0]["version"], cur["last_scan_day"]), ("1.0.0", 12))
        # a late scan of a deployment with no later scan is what it runs now
        r = self.late("d2", [("libz", "1.0.0")], 6)
        self.assertEqual(r[1]["deployment"]["last_scan_day"], 6)
        self.assertEqual(self.get("/deployments/d2")[1]["deployment"]["packages"][0]["version"], "1.0.0")
        e2 = {e["deployment_id"]: e for e in self.exposures("?limit=500")["exposures"]}
        self.assertEqual(e2["d2"]["opened_day"], 6)
        self.assertEqual(self.summary()["day"], 12)
        # the same day: after what was accepted that day
        self.assertEqual(self.late("d2", [("libz", "1.2.0")], 12)[0], 200)
        self.assertNotIn("d2", {e["deployment_id"] for e in self.exposures("?limit=500")["exposures"]})

    def test_late_scan_with_amendment(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.amend("A1", {"day": 10, "ranges": [{"introduced": "1.2.0", "fixed": "1.4.0"}]})
        self.assertEqual(self.late("d1", [("libz", "1.0.0")], 6)[0], 200)
        self.assertIsNone(self.one("?"))
        e = self.one("?as_of=7")
        self.assertEqual((e["opened_day"], e["fix_by"], e["version"]), (6, 13, "1.0.0"))
        self.assertIsNone(self.one("?as_of=10"))
        self.assertEqual(self.late("d2", [("libz", "1.2.0")], 7)[0], 200)
        self.assertEqual(self.one("?as_of=10&deployment_id=d2")["opened_day"], 10)
        self.assertIsNone(self.one("?as_of=9&deployment_id=d2"))

    def test_late_scan_before_publication(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 8)
        self.assertEqual(self.late("d1", [("libz", "1.0.0")], 3)[0], 200)
        self.post("/deployments/d2/changes", {"day": 9, "criticality": 2}, "ops")
        e = self.one("?")
        self.assertEqual(e["opened_day"], 8)  # nothing before the publication
        self.assertIsNone(self.one("?as_of=7"))


class KnownTest(S4Base):
    def build(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 10, "criticality": 3}, "ops")[0], 200)
        self.assertEqual(self.late("d1", [("libz", "1.2.0")], 5)[0], 200)

    def test_known_leaves_out_what_arrived_late(self):
        self.build()
        self.assertIsNotNone(self.one("?as_of=4"))
        self.assertIsNone(self.one("?as_of=7"))  # as it is known now
        for known in (7, 9):
            e = self.one("?as_of=7&known=%d" % known)
            self.assertEqual((e["opened_day"], e["version"]), (3, "1.0.0"))
            s = self.summary("?as_of=7&known=%d" % known)
            self.assertEqual(s, {"day": 7, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95})
        self.assertIsNone(self.one("?as_of=7&known=10"))
        self.assertEqual(self.summary("?as_of=7&known=10")["open_exposures"], 0)
        self.assertIsNone(self.one("?as_of=7&known=7&deployment_id=d2"))
        self.assertIsNotNone(self.one("?as_of=4&known=4"))
        self.assertIsNotNone(self.one("?as_of=4&known=9"))
        self.assertEqual(self.exposures("?as_of=7&known=7&ecosystem=plain")["exposures"][0]["opened_day"], 3)
        self.assertEqual(self.exposures("?as_of=7&known=7&ecosystem=heron")["exposures"], [])

    def test_known_and_a_late_exploit(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.scan("d1", [("libz", "1.0.0")], 3)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 10, "criticality": 3}, "ops")[0], 200)
        self.assertEqual(self.flag("A1", 12, since=6)[0], 200)
        # the flag came with day 12, but it says the advisory was exploited from day 6
        self.assertEqual(self.one("?as_of=5")["exploited"], False)
        self.assertEqual(self.one("?as_of=8")["exploited"], True)
        self.assertEqual(self.summary("?as_of=8"), {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                                                    "risk": 3 * 95 * 10})
        for known in (8, 11):
            self.assertEqual(self.one("?as_of=8&known=%d" % known)["exploited"], False, known)
            self.assertEqual(self.summary("?as_of=8&known=%d" % known),
                             {"day": 8, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 95})
        self.assertEqual(self.one("?as_of=8&known=12")["exploited"], True)
        self.assertEqual(self.summary("?as_of=8&known=12")["risk"], 3 * 95 * 10)

    def test_validation(self):
        self.build()  # highest 10
        for bad in ("", "x", "-1", "1.5", "+8", "%208", "11", "6", "%D9%A8", "99999999999999999999999"):
            self.invalid("/exposures?as_of=7&known=" + bad)
            self.invalid("/summary?as_of=7&known=" + bad)
        for good in ("7", "07", "10", "0007"):
            self.assertEqual(self.get("/exposures?as_of=7&known=" + good)[0], 200, good)
            self.assertEqual(self.get("/summary?as_of=7&known=" + good)[0], 200, good)
        self.invalid("/exposures?known=7")
        self.invalid("/summary?known=7")
        self.invalid("/summary?known=x")
        # after limit, after, as_of; before the deployment 404
        self.invalid("/exposures?as_of=x&known=7")
        self.invalid("/exposures?as_of=3&known=2&limit=0")
        self.invalid("/exposures?as_of=3&known=2&deployment_id=zzz")
        self.invalid("/exposures?known=3&deployment_id=zzz")
        self.assertEqual(self.get("/exposures?as_of=3&known=4&deployment_id=zzz")[0], 404)
        # the first known counts
        self.assertEqual(self.get("/summary?as_of=7&known=8&known=zzz")[0], 200)
        self.invalid("/summary?as_of=7&known=zzz&known=8")
        # the deployment record takes no known
        self.assertEqual(self.get("/deployments/d1?as_of=7&known=zzz")[0], 200)
        self.assertEqual(self.get("/summary?as_of=7&known=7", "feed")[0], 403)
        self.assertEqual(self.call("GET", "/summary?as_of=7&known=7")[0], 401)


class AcceptanceTest(S4Base):
    def build(self):
        self.libz()
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.scan("d1", [("libz", "1.0.0")], 3)  # fix_by 10
        self.scan("d2", [("libz", "1.2.0")], 3)

    def test_acceptance(self):
        self.build()
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 12, "criticality": 3}, "ops")[0], 200)
        e = self.one("?")
        self.assertEqual((e["overdue"], e["accepted_until"]), (True, None))
        self.assertEqual(self.summary()["overdue"], 1)
        r = self.accept("d1", "A1", 40, 12)
        self.assertEqual(r, (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12, "until": 40}}))
        e = self.one("?")
        self.assertEqual((e["overdue"], e["accepted_until"]), (False, 40))
        self.assertEqual(self.summary(), {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})
        # the past: before `from` it was not accepted
        e = self.one("?as_of=11")
        self.assertEqual((e["overdue"], e["accepted_until"]), (True, None))
        self.assertEqual(self.summary("?as_of=11")["risk"], 3 * 95 * 5)
        self.assertEqual(self.summary("?as_of=12")["risk"], 0)
        self.assertEqual(self.one("?as_of=12")["accepted_until"], 40)
        # exploited and accepted still counts as exploited_open, weight 0
        self.flag("A1", 13)
        self.assertEqual(self.summary(), {"day": 13, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 0})
        # a second acceptance: the highest until covering the day
        self.assertEqual(self.accept("d1", "A1", 60, 14)[0], 201)
        self.assertEqual(self.accept("d1", "A1", 20, 14)[0], 201)
        self.assertEqual(self.one("?")["accepted_until"], 60)
        # once it ends the exposure is overdue again, and weighs again
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 61, "criticality": 3}, "ops")[0], 200)
        e = self.one("?")
        self.assertEqual((e["overdue"], e["accepted_until"]), (True, None))
        self.assertEqual(self.summary()["risk"], 3 * 95 * 10 * 5)
        self.assertEqual(self.one("?as_of=60")["accepted_until"], 60)
        self.assertEqual(self.summary("?as_of=60")["risk"], 0)

    def test_acceptance_errors(self):
        self.build()
        ok = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}
        for bad in (dict(ok, until=11), dict(ok, until="40"), dict(ok, until=True), dict(ok, day=-1),
                    dict(ok, extra=1), {k: v for k, v in ok.items() if k != "until"},
                    {k: v for k, v in ok.items() if k != "day"}, dict(ok, deployment_id=3), dict(ok, advisory_id="bad id"),
                    dict(ok, deployment_id="bad id")):
            r = self.post("/acceptances", bad, "ops")
            self.assertEqual((r[0], r[1]["error"]["code"]), (422, "validation_failed"), bad)
        self.assertEqual(self.post("/acceptances", dict(ok, until=12), "ops")[0], 201)  # until = day
        self.assertEqual(self.post("/acceptances", ok, "feed")[0], 403)
        self.assertEqual(self.post("/acceptances", ok, "scan")[0], 403)
        self.assertEqual(self.call("POST", "/acceptances", ok, "ops")[0], 422)  # no key
        r = self.post("/acceptances", dict(ok, deployment_id="zzz"), "ops")
        self.assertEqual((r[0], r[1]["error"]["code"]), (404, "not_found"))
        for dep, adv in (("d2", "A1"), ("d1", "NOPE"), ("d1", "A2")):
            r = self.accept(dep, adv, 40, 12)
            self.assertEqual((r[0], r[1]["error"]["code"]), (409, "not_exposed"), (dep, adv))
        # a team may accept for its own deployments only
        r = self.accept("d2", "A1", 40, 12, "tt1")
        self.assertEqual((r[0], r[1]["error"]["code"]), (404, "not_found"))
        r = self.accept("d1", "A1", 40, 12, "tt2")
        self.assertEqual((r[0], r[1]["error"]["code"]), (404, "not_found"))
        self.assertEqual(self.accept("d1", "A1", 44, 12, "tt1")[0], 201)
        self.assertEqual(self.one("?")["accepted_until"], 44)
        # §3: days do not go back
        r = self.accept("d1", "A1", 40, 11)
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))
        # idempotent
        r1 = self.post("/acceptances", dict(ok, until=50, day=13), "ops", key="acc")
        self.assertEqual(self.post("/acceptances", dict(ok, until=50, day=13), "ops", key="acc"), r1)
        self.assertEqual(self.post("/acceptances", dict(ok, until=51, day=13), "ops", key="acc")[0], 409)
        # the stored refusal repeats too
        r2 = self.post("/acceptances", dict(ok, deployment_id="d2"), "ops", key="ref")
        self.assertEqual(r2[0], 409)
        self.assertEqual(self.post("/acceptances", dict(ok, deployment_id="d2"), "ops", key="ref"), r2)
        # a withdrawn advisory has no open exposure
        self.withdraw("A1", 14)
        self.assertEqual(self.accept("d1", "A1", 40, 14)[1]["error"]["code"], "not_exposed")

    def test_plan_leaves_accepted_exposures_off(self):
        self.build()
        self.assertEqual(self.accept("d1", "A1", 30, 12)[0], 201)
        del CALLS[:]
        self.assertEqual(self.post("/plans", {"day": 12, "slots": 5}, "ops")[0], 201)
        self.assertEqual(CALLS[-1][5], [])
        self.assertEqual(self.post("/plans", {"day": 31, "slots": 5}, "ops")[0], 201)
        got = CALLS[-1][5]
        self.assertEqual([(e["deployment_id"], e["advisory_id"], e["fix_by"]) for e in got], [("d1", "A1", 10)])
        # fix_by follows the severity in force
        self.amend("A1", {"day": 32, "severity": 10})
        self.assertEqual(self.post("/plans", {"day": 33, "slots": 5}, "ops")[0], 201)
        self.assertEqual(CALLS[-1][5][0]["fix_by"], 3 + 180)
        self.assertEqual(CALLS[-1][4]["A1"]["severity"], 10)


class Direct:
    """A service without a socket, for the runs that compare two services."""

    TOKENS = {"feed": "feed", "scan": "scan", "ops": "ops"}

    def __init__(self):
        self.dir = tempfile.mkdtemp()
        self.s = Service(self.dir)
        self.n = 0
        assert self.call("POST", "/_test/reset", RESET)[0] == 204

    def call(self, method, path, body=None, token=None, key=None):
        raw = json.dumps(body).encode() if body is not None else b""
        st, payload = self.s.handle(method, path, ("Bearer " + token) if token else None, key, raw)
        return st, payload

    def close(self):
        self.s.journal.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def export(self):
        st, raw = self.call("GET", "/_test/export")
        return json.loads(raw.data.decode())


class Traffic:
    """Random requests; keeps those the service accepted, in order."""

    def __init__(self, svc, seed, days=30, late=True, accept=True, compat3=False):
        self.svc, self.rnd = svc, random.Random(seed)
        self.days, self.late, self.accept, self.compat3 = days, late, accept, compat3
        self.log = []  # (method, path, body, token) of every accepted request, in order
        self.advs, self.n, self.nrel = [], 0, {}
        self.pool = ["libz", "app", "web", "db"]
        self.highest = 0

    def send(self, path, body, token, key=None):
        self.n += 1
        st, payload = self.svc.call("POST", path, body, token, key or "k%d" % self.n)
        if st in (200, 201):
            self.log.append(("POST", path, body, token))
            self.highest = max(self.highest, body["day"])
        return st, payload

    def run(self):
        r = self.rnd
        for p in self.pool:
            self.nrel[p] = 6
            for j in range(1, 7):
                self.send("/releases", {"package": p, "version": "1.%d.0" % j, "day": 0}, "feed")
        day = 0
        for step in range(self.days * 6):
            if step % 6 == 0 and step:
                day += 1
            self.step(day)
        return self.log

    def pkgs(self):
        r = self.rnd
        return [{"package": p, "version": "1.%d.0" % r.randint(1, 6)} for p in r.sample(self.pool, r.randint(1, len(self.pool)))]

    def step(self, day):
        r = self.rnd
        if self.compat3:  # what a stage-3 service knows
            what = r.choice(["scan", "scan", "scan", "adv", "adv", "flag", "change"])
        else:
            what = r.choice(["scan", "scan", "scan", "late", "late", "adv", "adv", "amend", "amend", "withdraw",
                             "flag", "change", "accept"])
        if what == "scan":
            self.send("/deployments/%s/scans" % r.choice(["d1", "d2"]), {"day": day, "packages": self.pkgs()}, "scan")
        elif what == "late" and self.late:
            d = max(0, self.highest - r.randint(1, 14))
            self.send("/deployments/%s/scans" % r.choice(["d1", "d2"]), {"day": d, "packages": self.pkgs()}, "scan")
        elif what == "adv":
            lo, hi = sorted(r.sample(range(1, 8), 2))
            adv = "A%d" % len(self.advs)
            st, _ = self.send("/advisories", {"advisory_id": adv, "package": r.choice(self.pool), "severity": r.choice([10, 50, 80, 95]),
                                              "ranges": [{"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % hi}],
                                              "likelihood": 5, "day": day}, "feed")
            if st == 201:
                self.advs.append(adv)
        elif what == "amend" and self.advs:
            body = {"day": day}
            if r.random() < 0.6:
                lo, hi = sorted(r.sample(range(1, 8), 2))
                body["ranges"] = [{"introduced": "1.%d.0" % lo, "fixed": "1.%d.0" % hi}]
            if r.random() < 0.6 or len(body) == 1:
                body["severity"] = r.choice([10, 50, 80, 95])
            self.send("/advisories/%s/amendments" % r.choice(self.advs), body, "feed")
        elif what == "withdraw" and self.advs and r.random() < 0.3:
            self.send("/advisories/%s/withdrawal" % r.choice(self.advs), {"day": day}, "feed")
        elif what == "flag" and self.advs:
            body = {"day": day}
            if r.random() < 0.6 and not self.compat3:
                body["since"] = r.randint(0, day)
            self.send("/advisories/%s/exploited" % r.choice(self.advs), body, "feed")
        elif what == "change":
            body = {"day": day, "criticality": r.randint(1, 5)}
            self.send("/deployments/%s/changes" % r.choice(["d1", "d2"]), body, "ops")
        elif what == "accept" and self.accept and self.advs:
            self.send("/acceptances", {"deployment_id": r.choice(["d1", "d2"]), "advisory_id": r.choice(self.advs),
                                       "until": day + r.randint(0, 8), "day": day}, "ops")


def reads(svc, day):
    """Everything an as_of read of one day shows."""
    q = "?as_of=%d" % day
    out = {"summary": svc.call("GET", "/summary" + q, token="ops")}
    out["exposures"] = svc.call("GET", "/exposures%s&limit=500" % q, token="ops")
    for d in ("d1", "d2"):
        out[d] = svc.call("GET", "/deployments/%s%s" % (d, q), token="ops")
    return out


class OracleTest(PastBase):
    """A service that gets the late scans late must show what a service that gets everything in order shows."""

    def test_late_scans_equal_requests_in_order(self):
        for seed in range(1, 7):
            a = Direct()
            b = Direct()
            try:
                log = Traffic(a, seed, accept=False).run()
                self.assertTrue(a.s.state.late, "no late scan in the run %d" % seed)
                days = {}
                order = sorted(range(len(log)), key=lambda i: (log[i][2]["day"], i))
                for i in order:
                    m, path, body, tok = log[i]
                    st, payload = b.call(m, path, body, tok, "r%d" % i)
                    self.assertIn(st, (200, 201), (path, body, payload))
                self.assertEqual(a.s.state.highest_day, b.s.state.highest_day)
                for d in range(0, a.s.state.highest_day + 1):
                    self.assertEqual(reads(a, d), reads(b, d), (seed, d))
                ea, eb = a.export()["state"], b.export()["state"]
                self.assertEqual(ea["history"]["exp"], eb["history"]["exp"])
                self.assertEqual(ea["exposures"], eb["exposures"])
                self.assertEqual(ea["deployments"], eb["deployments"])
                self.assertEqual(a.call("GET", "/exposures?limit=500", token="ops"),
                                 b.call("GET", "/exposures?limit=500", token="ops"))
                self.assertEqual(a.call("GET", "/summary", token="ops"), b.call("GET", "/summary", token="ops"))
            finally:
                a.close()
                b.close()

    def test_known_equals_the_requests_before_the_cut(self):
        for seed in range(11, 17):
            a = Direct()
            try:
                log = Traffic(a, seed).run()
                hi = a.s.state.highest_day
                for known in sorted({hi, hi - 1, hi // 2, hi // 3, 3, 0}):
                    if known < 0:
                        continue
                    k = a.s.state.known_cut(known)
                    b = Direct()
                    try:
                        for i in range(k):
                            m, path, body, tok = log[i]
                            self.assertIn(b.call(m, path, body, tok, "r%d" % i)[0], (200, 201))
                        for d in range(0, min(known, b.s.state.highest_day) + 1):
                            q = "?as_of=%d&known=%d" % (d, known)
                            got = {
                                "summary": a.call("GET", "/summary" + q, token="ops"),
                                "exposures": a.call("GET", "/exposures%s&limit=500" % q, token="ops"),
                            }
                            want = reads(b, d)
                            self.assertEqual(got["summary"], want["summary"], (seed, known, d))
                            self.assertEqual(got["exposures"], want["exposures"], (seed, known, d))
                    finally:
                        b.close()
            finally:
                a.close()

    def test_restart_and_import_keep_every_answer(self):
        a = Direct()
        try:
            Traffic(a, 21).run()
            hi = a.s.state.highest_day
            want = {d: reads(a, d) for d in range(hi + 1)}
            wantk = {(d, k): (a.call("GET", "/summary?as_of=%d&known=%d" % (d, k), token="ops"),
                              a.call("GET", "/exposures?as_of=%d&known=%d&limit=500" % (d, k), token="ops"))
                     for d in range(0, hi + 1, 3) for k in range(d, hi + 1, 4)}
            export = a.export()
            self.assertEqual(export["format"], "exposure-state-v4")
            a.s.journal.close()
            a.s = Service(a.dir)  # restart: the journal is replayed
            self.assertEqual(a.export(), export)
            for d in want:
                self.assertEqual(reads(a, d), want[d], d)
            b = Direct()
            try:
                st, _ = b.call("POST", "/_test/import", export)
                self.assertEqual(st, 204)
                self.assertEqual(b.export(), export)
                for d in want:
                    self.assertEqual(reads(b, d), want[d], d)
                for (d, k), v in wantk.items():
                    got = (b.call("GET", "/summary?as_of=%d&known=%d" % (d, k), token="ops"),
                           b.call("GET", "/exposures?as_of=%d&known=%d&limit=500" % (d, k), token="ops"))
                    self.assertEqual(got, v, (d, k))
                b.s.journal.close()
                b.s = Service(b.dir)
                self.assertEqual(b.export(), export)
                # and the quarter continues in the same way on both
                for svc in (a, b):
                    svc.call("POST", "/deployments/d1/scans", {"day": hi - 2, "packages": [{"package": "libz", "version": "1.1.0"}]}, "scan", "late1")
                    svc.call("POST", "/advisories/A0/amendments", {"day": hi + 1, "severity": 33}, "feed", "am1")
                self.assertEqual(a.export(), b.export())
                for d in range(hi + 2):
                    self.assertEqual(reads(a, d), reads(b, d), d)
            finally:
                b.close()
        finally:
            a.close()

    def test_incremental_and_recomputed_intervals_agree(self):
        for seed in (31, 32, 33):
            a = Direct()
            try:
                Traffic(a, seed, late=False).run()
                st = a.s.state
                for dep in ("d1", "d2"):
                    want = st.exp_hist.get(dep, {})
                    got = st.compute_intervals(dep, st.pkg_log(dep))
                    self.assertEqual(got, want, (seed, dep))
            finally:
                a.close()


class UpgradeFromStage3Test(S4Base):
    """A document of the stage-3 service: no amendments, no acceptances, and a floor at its highest day."""

    def stage3_document(self, doc):
        def strip(a):
            return {k: v for k, v in a.items() if k not in ("amended_day", "withdrawn_day")}

        state = json.loads(json.dumps(doc["state"]))
        state.pop("history")
        state["advisories"] = {k: strip(a) for k, a in state["advisories"].items()}
        for exps in state["exposures"].values():
            for adv, e in exps.items():
                a = state["advisories"][adv]
                off = 7 if a["severity"] >= 90 else 30 if a["severity"] >= 70 else 90 if a["severity"] >= 40 else 180
                e["fix_by"] = e["opened_day"] + off
        text = canonical(state)
        mac = hm.new(b"exposure-stage3-export-key-v3", text.encode(), hashlib.sha256).hexdigest()
        return {"format": "exposure-state-v3", "state": json.loads(text), "hmac": mac}

    def test_import_stage3_document(self):
        self.libz()
        self.rel("app", "1.0.0", requires=[self.req("libz")], key="R1")
        self.advisory("A1", "libz", "1.0.0", "1.2.0", 95, 2)
        self.scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 3)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 6, "criticality": 4}, "ops")[0], 200)
        before = (self.summary(), self.exposures())
        doc = self.stage3_document(self.call("GET", "/_test/export")[1])
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        # amended_day and withdrawn_day are null, nothing is accepted, the quarter continues
        a = self.adv("A1")
        self.assertEqual((a["amended_day"], a["withdrawn_day"], a["ranges"][0]["fixed"]), (None, None, "1.2.0"))
        self.assertEqual((self.summary(), self.exposures()), before)
        self.assertEqual(self.exposures()["exposures"][0]["accepted_until"], None)
        # a response completed before the export is repeated exactly as it was
        r = self.post("/releases", {"package": "app", "version": "1.0.0", "day": 0, "requires": [self.req("libz")]}, "feed", key="R1")
        self.assertEqual(r[0], 201)
        # floor: the highest day the document records (6)
        for d in range(0, 6):
            self.invalid("/summary?as_of=%d" % d)
            self.invalid("/exposures?as_of=%d" % d)
        self.assertEqual(self.summary("?as_of=6"), before[0])
        self.invalid("/summary?as_of=6&known=5")
        self.assertEqual(self.summary("?as_of=6&known=6"), before[0])
        # a scan before the highest day of the document is stale
        r = self.late("d1", [("libz", "1.0.0")], 5)
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 9, "criticality": 4}, "ops")[0], 200)
        self.assertEqual(self.late("d1", [("libz", "1.2.0")], 7)[0], 200)  # late: it closes d1's exposure on day 7
        self.assertEqual(self.late("d2", [("libz", "1.0.0")], 8)[0], 200)  # and opens one for d2 on day 8
        n = lambda q: self.summary(q)["open_exposures"]
        self.assertEqual((n("?as_of=6"), n("?as_of=7"), n("?as_of=8")), (1, 0, 1))
        # as known on day 7 or 8: the two late scans came after the day-9 request
        self.assertEqual((n("?as_of=7&known=7"), n("?as_of=7&known=9"), n("?as_of=8&known=8"), n("?as_of=9&known=9")),
                         (1, 0, 1, 1))
        # a new advisory, an amendment and an acceptance work on the imported state
        self.assertEqual(self.amend("A1", {"day": 9, "severity": 5})[0], 200)
        self.assertEqual(self.accept("d2", "A1", 20, 9)[0], 201)
        export = self.call("GET", "/_test/export")
        self.assertEqual(export[1]["format"], "exposure-state-v4")
        snap = {(d, k): self.summary("?as_of=%d&known=%d" % (d, k)) for d in (6, 7, 9) for k in (9,)}
        self.stop()
        self.start()
        self.assertEqual(self.call("GET", "/_test/export")[1], export[1])
        self.invalid("/summary?as_of=5")
        for (d, k), v in snap.items():
            self.assertEqual(self.summary("?as_of=%d&known=%d" % (d, k)), v)
        self.stop()
        shutil.rmtree(self.dir)
        self.dir = tempfile.mkdtemp()
        self.start()
        self.assertEqual(self.call("POST", "/_test/import", export[1])[0], 204)
        self.invalid("/summary?as_of=5")
        for (d, k), v in snap.items():
            self.assertEqual(self.summary("?as_of=%d&known=%d" % (d, k)), v)
        r = self.late("d1", [("libz", "1.0.0")], 5)  # the floor survives the export
        self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))


def load_stage3():
    """The stage-3 service of this repository, as the package app3."""
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stage-3", "app")
    if not os.path.isdir(root):
        return None
    spec = importlib.util.spec_from_file_location("app3", os.path.join(root, "__init__.py"),
                                                  submodule_search_locations=[root])
    mod = importlib.util.module_from_spec(spec)
    sys.modules["app3"] = mod
    spec.loader.exec_module(mod)
    return importlib.import_module("app3.service")


def plain(x):
    """A read as stage 3 shows it: without accepted_until."""
    st, payload = x
    if isinstance(payload, dict) and "exposures" in payload:
        payload = dict(payload, exposures=[{k: v for k, v in e.items() if k != "accepted_until"}
                                           for e in payload["exposures"]])
    return st, payload


class StageThreeHistoryTest(unittest.TestCase):
    maxDiff = None
    """A stage-3 document brings its own history: as_of answers from its floor, known and scans from its highest day."""

    @staticmethod
    def stage3_direct(s3):
        a = Direct()
        a.s.journal.close()
        shutil.rmtree(a.dir, ignore_errors=True)
        a.dir = tempfile.mkdtemp()
        a.s = s3.Service(a.dir)
        assert a.call("POST", "/_test/reset", RESET)[0] == 204
        return a

    def test_as_of_from_the_documents_history(self):
        self.check(False)

    def test_as_of_from_a_floor_the_document_brings(self):
        self.check(True)

    def check(self, via_v2):
        s3 = load_stage3()
        if s3 is None:
            self.skipTest("no stage-3 directory")
        for seed in range(41, 47):
            a = self.stage3_direct(s3)
            b = Direct()
            try:
                Traffic(a, seed, late=False, compat3=True).run()
                if via_v2:
                    # a stage-3 service that started from a stage-2 document: its floor is the highest day of it
                    state = a.export()["state"]
                    state.pop("history")
                    text = canonical(state)
                    mac = hm.new(b"exposure-stage2-export-key-v2", text.encode(), hashlib.sha256).hexdigest()
                    a.close()
                    a = self.stage3_direct(s3)
                    self.assertEqual(a.call("POST", "/_test/import", {"format": "exposure-state-v2", "state": state,
                                                                       "hmac": mac})[0], 204)
                    self.assertGreater(a.s.state.floor, 0)
                    t = Traffic(a, seed + 7, days=8, late=False, compat3=True)
                    t.highest = a.s.state.highest_day
                    t.advs = ["A%d" % i for i in range(3)]
                    t.nrel = {p: 6 for p in t.pool}
                    day = t.highest
                    for step in range(48):
                        if step % 6 == 0 and step:
                            day += 1
                        t.step(day)
                hi = a.s.state.highest_day
                want = {d: reads(a, d) for d in range(hi + 1)}
                doc = a.export()
                self.assertEqual(doc["format"], "exposure-state-v3")
                self.assertEqual(b.call("POST", "/_test/import", doc)[0], 204)
                self.assertEqual((b.s.state.floor, b.s.state.horizon), (a.s.state.floor, hi))
                self.assertEqual(a.s.state.floor > 0, via_v2)
                if via_v2:
                    self.assertLess(b.s.state.floor, hi)
                for d in range(hi + 1):
                    got = reads(b, d)
                    for k in want[d]:
                        self.assertEqual(plain(got[k]), plain(want[d][k]), (seed, d, k))
                self.assertEqual(b.call("GET", "/summary?as_of=%d" % (hi + 1), token="ops")[0], 422)
                # known: from the highest day of the document
                for d in range(hi + 1):
                    self.assertEqual(b.call("GET", "/summary?as_of=%d&known=%d" % (d, hi), token="ops"),
                                     b.call("GET", "/summary?as_of=%d" % d, token="ops"), (seed, d))
                    if hi:
                        self.assertEqual(b.call("GET", "/summary?as_of=%d&known=%d" % (d, hi - 1), token="ops")[0], 422)
                        self.assertEqual(b.call("GET", "/exposures?as_of=%d&known=%d" % (d, hi - 1), token="ops")[0], 422)
                # a scan before the highest day is stale, one on it is not
                if hi:
                    r = b.call("POST", "/deployments/d1/scans", {"day": hi - 1, "packages": []}, "scan", "x1")
                    self.assertEqual((r[0], r[1]["error"]["code"]), (409, "stale_time"))
                for svc in (a, b):
                    self.assertEqual(svc.call("POST", "/deployments/d1/scans", {"day": hi, "packages": [
                        {"package": "libz", "version": "1.2.0"}]}, "scan", "x2")[0], 200)
                # the quarter continues in the same way on both services; every old day still reads the same
                for svc in (a, b):
                    t = Traffic(svc, seed + 100, days=6, late=False, compat3=True)
                    t.highest = hi
                    t.advs = ["A%d" % i for i in range(3)]
                    t.nrel = {p: 6 for p in t.pool}
                    day = hi
                    for step in range(30):
                        if step % 6 == 0 and step:
                            day += 1
                        t.step(day)
                self.assertEqual(a.s.state.highest_day, b.s.state.highest_day)
                for d in range(a.s.state.highest_day + 1):
                    ra, rb = reads(a, d), reads(b, d)
                    for k in ra:
                        self.assertEqual(plain(rb[k]), plain(ra[k]), (seed, d, k))
                # export and import of the stage-4 document keep the floor and the answers
                ex = b.export()
                self.assertEqual(ex["format"], "exposure-state-v4")
                c = Direct()
                try:
                    self.assertEqual(c.call("POST", "/_test/import", ex)[0], 204)
                    self.assertEqual(c.export(), ex)
                    for d in range(a.s.state.highest_day + 1):
                        self.assertEqual(reads(c, d), reads(b, d), (seed, d))
                    b.s.journal.close()
                    b.s = Service(b.dir)
                    self.assertEqual(b.export(), ex)
                finally:
                    c.close()
            finally:
                a.close()
                b.close()
