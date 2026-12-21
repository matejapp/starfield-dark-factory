import unittest

from app.s4ops import (
    AcceptanceLog,
    validate_acceptance,
    validate_amendment,
    validate_exploited,
    validate_withdrawal,
)
from app.state import ApiError


class Base(unittest.TestCase):
    def assert422(self, fn, *args):
        with self.assertRaises(ApiError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "validation_failed")


class AmendmentTest(Base):
    def test_valid_forms(self):
        r = [{"introduced": "1.0.0", "fixed": "1.3.0"}]
        self.assertEqual(
            validate_amendment({"day": 12, "ranges": r, "severity": 85}, "plain"),
            {"day": 12, "ranges": r, "severity": 85},
        )
        self.assertEqual(
            validate_amendment({"day": 0, "ranges": r}, "plain"),
            {"day": 0, "ranges": r, "severity": None},
        )
        self.assertEqual(
            validate_amendment({"day": 5, "severity": 0}, "plain"),
            {"day": 5, "ranges": None, "severity": 0},
        )
        self.assertEqual(
            validate_amendment({"day": 5, "severity": 100}, "plain"),
            {"day": 5, "ranges": None, "severity": 100},
        )
        nulls = [{"introduced": None, "fixed": None}]
        self.assertEqual(
            validate_amendment({"day": 1, "ranges": nulls}, "plain")["ranges"], nulls
        )
        self.assertEqual(
            validate_amendment({"day": 1, "ranges": [{"introduced": "1.0", "fixed": "1.1"}]}, "heron")["ranges"],
            [{"introduced": "1.0", "fixed": "1.1"}],
        )

    def test_body_not_object(self):
        for bad in [None, [], "x", 1, True]:
            self.assert422(validate_amendment, bad, "plain")

    def test_missing_and_extra_keys(self):
        self.assert422(validate_amendment, {"ranges": [{"introduced": None, "fixed": None}]}, "plain")
        self.assert422(validate_amendment, {"day": 1}, "plain")
        self.assert422(validate_amendment, {"day": 1, "severity": 5, "extra": 1}, "plain")
        self.assert422(validate_amendment, {"day": 1, "ranges": [], "x": 0}, "plain")

    def test_bad_day(self):
        for bad in [-1, True, False, 1.0, "1", None, [], {}]:
            self.assert422(validate_amendment, {"day": bad, "severity": 5}, "plain")

    def test_bad_ranges_container(self):
        for bad in [None, {}, "x", 5, [], [{"introduced": None, "fixed": None}] * 11]:
            self.assert422(validate_amendment, {"day": 1, "ranges": bad}, "plain")

    def test_bad_range_items(self):
        bad_ranges = [
            None, [], "x", 5,
            {"introduced": "1.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1},
            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            {"introduced": 1, "fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": 2},
            {"introduced": True, "fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": False},
            {"introduced": "bad", "fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": "bad"},
            {"introduced": "01.0.0", "fixed": "2.0.0"},
            {"introduced": "1.0.0\n", "fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": "1.0.0"},
            {"introduced": "2.0.0", "fixed": "1.0.0"},
            {"introduced": "1.0.0", "fixed": "1" + "0" * 64},
        ]
        for bad in bad_ranges:
            self.assert422(validate_amendment, {"day": 1, "ranges": [bad]}, "plain")

    def test_eco_version_rules(self):
        self.assert422(validate_amendment, {"day": 1, "ranges": [{"introduced": "2.0", "fixed": "2.0.0"}]}, "heron")
        self.assert422(validate_amendment, {"day": 1, "ranges": [{"introduced": "1.0", "fixed": "1.0-0"}]}, "crane")
        self.assertEqual(
            validate_amendment({"day": 1, "ranges": [{"introduced": "1.0", "fixed": "1.1"}]}, "heron")["ranges"],
            [{"introduced": "1.0", "fixed": "1.1"}],
        )

    def test_bad_severity(self):
        for bad in [-1, 101, 1.0, "50", None, True, False, [], {}]:
            self.assert422(validate_amendment, {"day": 1, "severity": bad}, "plain")


class WithdrawalTest(Base):
    def test_valid(self):
        self.assertEqual(validate_withdrawal({"day": 0}), {"day": 0})
        self.assertEqual(validate_withdrawal({"day": 14}), {"day": 14})

    def test_invalid(self):
        for bad in [None, [], "x", 1]:
            self.assert422(validate_withdrawal, bad)
        for bad in [{}, {"day": 1, "x": 2}, {"day": -1}, {"day": True},
                    {"day": False}, {"day": 1.0}, {"day": "1"}, {"day": None}]:
            self.assert422(validate_withdrawal, bad)


class ExploitedTest(Base):
    def test_valid(self):
        self.assertEqual(validate_exploited({"day": 30}), {"day": 30, "since": None})
        self.assertEqual(validate_exploited({"day": 30, "since": 24}), {"day": 30, "since": 24})
        self.assertEqual(validate_exploited({"day": 0, "since": 0}), {"day": 0, "since": 0})
        self.assertEqual(validate_exploited({"day": 10, "since": 10}), {"day": 10, "since": 10})

    def test_invalid(self):
        for bad in [None, [], "x", 1]:
            self.assert422(validate_exploited, bad)
        bads = [
            {}, {"since": 1}, {"day": 1, "extra": 2},
            {"day": -1}, {"day": True}, {"day": False}, {"day": 1.0}, {"day": "1"},
            {"day": 1, "since": -1}, {"day": 1, "since": 2}, {"day": 1, "since": True},
            {"day": 1, "since": False}, {"day": 1, "since": 1.0}, {"day": 1, "since": "1"},
            {"day": 1, "since": None},
        ]
        for bad in bads:
            self.assert422(validate_exploited, bad)


class AcceptanceValidationTest(Base):
    def good(self):
        return {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 12}

    def test_valid(self):
        self.assertEqual(validate_acceptance(self.good()), self.good())
        b = self.good()
        b["until"] = 12
        self.assertEqual(validate_acceptance(b)["until"], 12)

    def test_body(self):
        for bad in [None, [], "x", 1]:
            self.assert422(validate_acceptance, bad)

    def test_missing_and_extra(self):
        for key in ["deployment_id", "advisory_id", "until", "day"]:
            b = self.good()
            del b[key]
            self.assert422(validate_acceptance, b)
        b = self.good()
        b["x"] = 1
        self.assert422(validate_acceptance, b)

    def test_bad_ids(self):
        for key in ["deployment_id", "advisory_id"]:
            for bad in ["", "a b", "a/b", "x" * 65, None, 1, True, []]:
                b = self.good()
                b[key] = bad
                self.assert422(validate_acceptance, b)

    def test_bad_day_until(self):
        for bad in [-1, True, False, 1.0, "1", None]:
            b = self.good()
            b["day"] = bad
            self.assert422(validate_acceptance, b)
        for bad in [11, -1, True, False, 1.5, "40", None]:
            b = self.good()
            b["until"] = bad
            self.assert422(validate_acceptance, b)


class AcceptanceLogTest(unittest.TestCase):
    def test_empty(self):
        log = AcceptanceLog()
        self.assertIsNone(log.accepted_until("d1", "A1", 5))
        self.assertFalse(log.is_accepted("d1", "A1", 5))
        self.assertEqual(log.to_list(), [])
        self.assertEqual(AcceptanceLog.from_list([]).to_list(), [])

    def test_single_boundaries(self):
        log = AcceptanceLog()
        log.add("d1", "A1", 10, 20, 1)
        self.assertIsNone(log.accepted_until("d1", "A1", 9))
        self.assertEqual(log.accepted_until("d1", "A1", 10), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 15), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 20), 20)
        self.assertIsNone(log.accepted_until("d1", "A1", 21))
        self.assertFalse(log.is_accepted("d1", "A1", 9))
        self.assertTrue(log.is_accepted("d1", "A1", 10))
        self.assertTrue(log.is_accepted("d1", "A1", 20))
        self.assertFalse(log.is_accepted("d1", "A1", 21))
        self.assertIsNone(log.accepted_until("d2", "A1", 15))
        self.assertIsNone(log.accepted_until("d1", "A2", 15))

    def test_zero_until(self):
        log = AcceptanceLog()
        log.add("d1", "A1", 0, 0, 1)
        self.assertEqual(log.accepted_until("d1", "A1", 0), 0)
        self.assertTrue(log.is_accepted("d1", "A1", 0))
        self.assertFalse(log.is_accepted("d1", "A1", 1))

    def test_overlap_max_until(self):
        log = AcceptanceLog()
        log.add("d1", "A1", 0, 10, 1)
        log.add("d1", "A1", 5, 20, 2)
        self.assertEqual(log.accepted_until("d1", "A1", 4), 10)
        self.assertEqual(log.accepted_until("d1", "A1", 5), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 10), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 11), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 20), 20)
        self.assertIsNone(log.accepted_until("d1", "A1", 21))
        log.add("d1", "A1", 5, 15, 3)
        self.assertEqual(log.accepted_until("d1", "A1", 6), 20)
        log.add("d1", "A1", 6, 30, 4)
        self.assertEqual(log.accepted_until("d1", "A1", 7), 30)
        self.assertEqual(log.accepted_until("d1", "A1", 21), 30)
        self.assertIsNone(log.accepted_until("d1", "A1", 31))

    def test_max_seq(self):
        log = AcceptanceLog()
        log.add("d1", "A1", 0, 10, 1)
        log.add("d1", "A1", 5, 20, 2)
        log.add("d1", "A1", 6, 30, 3)
        self.assertIsNone(log.accepted_until("d1", "A1", 5, max_seq=1))
        self.assertEqual(log.accepted_until("d1", "A1", 5, max_seq=2), 10)
        self.assertEqual(log.accepted_until("d1", "A1", 6, max_seq=2), 10)
        self.assertEqual(log.accepted_until("d1", "A1", 6, max_seq=3), 20)
        self.assertEqual(log.accepted_until("d1", "A1", 6, max_seq=4), 30)
        self.assertFalse(log.is_accepted("d1", "A1", 5, max_seq=1))
        self.assertTrue(log.is_accepted("d1", "A1", 5, max_seq=2))

    def test_export_roundtrip_and_order(self):
        records = [
            ("d2", "A2", 3, 8, 5),
            ("d1", "A1", 0, 10, 1),
            ("d1", "A1", 5, 20, 4),
            ("d1", "A1", 6, 30, 3),
        ]
        log = AcceptanceLog()
        for rec in records:
            log.add(*rec)
        exported = log.to_list()
        self.assertEqual([r["seq"] for r in exported], [1, 3, 4, 5])
        self.assertEqual(
            exported[0],
            {"deployment_id": "d1", "advisory_id": "A1", "from": 0,
             "until": 10, "seq": 1},
        )
        loaded = AcceptanceLog.from_list(exported)
        self.assertEqual(loaded.to_list(), exported)
        self.assertEqual(loaded.accepted_until("d1", "A1", 7), 30)
        self.assertEqual(loaded.accepted_until("d1", "A1", 7, max_seq=4), 30)
        self.assertEqual(loaded.accepted_until("d1", "A1", 7, max_seq=3), 10)
        self.assertEqual(loaded.accepted_until("d2", "A2", 4), 8)
        # Order added does not affect exported deterministic order.
        log2 = AcceptanceLog()
        for rec in reversed(records):
            log2.add(*rec)
        self.assertEqual(log2.to_list(), exported)
        self.assertEqual(AcceptanceLog.from_list(log2.to_list()).to_list(), exported)


if __name__ == "__main__":
    unittest.main()
