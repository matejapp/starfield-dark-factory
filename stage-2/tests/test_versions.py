import unittest

from app import versions as v


class ParseVersionTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(v.parse_version("1.2.3"), (1, 2, 3))
        self.assertEqual(v.parse_version("0.0.0"), (0, 0, 0))
        self.assertEqual(v.parse_version("999999999.0.10"), (999999999, 0, 10))

    def test_invalid(self):
        for bad in ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03",
                    "1.2.x", "-1.2.3", "+1.2.3", "1.2.3\n", " 1.2.3", "1.2.3 ",
                    "1000000000.0.0", "1..3", "v1.2.3", "1.2.3-rc1", "١.٢.٣"]:
            self.assertIsNone(v.parse_version(bad), bad)

    def test_non_strings(self):
        for bad in [None, 1, 1.5, [1, 2, 3], {"a": 1}, True, b"1.2.3"]:
            self.assertIsNone(v.parse_version(bad), repr(bad))


class RangeTest(unittest.TestCase):
    def test_in_range(self):
        r = {"introduced": "1.0.0", "fixed": "2.0.0"}
        self.assertTrue(v.in_range((1, 0, 0), r))
        self.assertTrue(v.in_range((1, 9, 9), r))
        self.assertFalse(v.in_range((2, 0, 0), r))
        self.assertFalse(v.in_range((0, 9, 9), r))

    def test_open_ends(self):
        self.assertTrue(v.in_range((0, 0, 0), {"introduced": None, "fixed": "1.0.0"}))
        self.assertFalse(v.in_range((1, 0, 0), {"introduced": None, "fixed": "1.0.0"}))
        self.assertTrue(v.in_range((99, 0, 0), {"introduced": "1.0.0", "fixed": None}))
        self.assertTrue(v.in_range((5, 5, 5), {"introduced": None, "fixed": None}))

    def test_in_any_range(self):
        rs = [{"introduced": "1.0.0", "fixed": "1.5.0"}, {"introduced": "2.0.0", "fixed": None}]
        self.assertTrue(v.in_any_range((1, 2, 0), rs))
        self.assertFalse(v.in_any_range((1, 5, 0), rs))
        self.assertTrue(v.in_any_range((3, 0, 0), rs))
        self.assertFalse(v.in_any_range((1, 0, 0), []))


class NameTest(unittest.TestCase):
    def test_package_name(self):
        self.assertTrue(v.is_package_name("a"))
        self.assertTrue(v.is_package_name("0-x-y"))
        self.assertTrue(v.is_package_name("a" * 64))
        self.assertFalse(v.is_package_name("a" * 65))
        for bad in ["", "-a", "A", "a_b", "a.b", "a\n", "a b", None, 5]:
            self.assertFalse(v.is_package_name(bad), repr(bad))

    def test_id(self):
        self.assertTrue(v.is_id("CVE-2024:1_x.y"))
        self.assertTrue(v.is_id("x" * 64))
        self.assertFalse(v.is_id("x" * 65))
        for bad in ["", "a b", "a/b", "a\n", None, 5]:
            self.assertFalse(v.is_id(bad), repr(bad))


class EcoParseApiTest(unittest.TestCase):
    def test_ecosystems(self):
        self.assertEqual(v.ECOSYSTEMS, ("plain", "wren", "heron", "crane"))

    def test_unknown_ecosystem(self):
        for eco in ["", "Plain", "python", "semver", None, 1, ["plain"]]:
            self.assertIsNone(v.parse(eco, "1.0.0"), repr(eco))

    def test_non_strings(self):
        for eco in v.ECOSYSTEMS:
            for bad in [None, 1, 1.5, [1], {"a": 1}, True, b"1.0.0"]:
                self.assertIsNone(v.parse(eco, bad), (eco, repr(bad)))

    def test_max_length_64(self):
        wren64 = "1.0.0+" + "a" * 58
        self.assertEqual(len(wren64), 64)
        self.assertIsNotNone(v.parse("wren", wren64))
        self.assertIsNone(v.parse("wren", wren64 + "a"))

        crane64 = "1." + "a" * 62
        self.assertEqual(len(crane64), 64)
        self.assertIsNotNone(v.parse("crane", crane64))
        self.assertIsNone(v.parse("crane", crane64 + "a"))

        heron64 = "1!" + "111111111.111111111.111111111.111111111.111111111" + ".post12345678"
        self.assertEqual(len(heron64), 64)
        self.assertIsNotNone(v.parse("heron", heron64))
        self.assertIsNone(v.parse("heron", heron64 + "9"))

        plain64 = "1." + "0" * 62
        self.assertIsNone(v.parse("plain", plain64))
        self.assertIsNone(v.parse("plain", "1" * 65))


class PlainEcoTest(unittest.TestCase):
    def test_valid(self):
        for text in ["0.0.0", "1.2.3", "1.10.0", "999999999.999999999.999999999"]:
            self.assertIsNotNone(v.parse("plain", text), text)

    def test_invalid(self):
        for bad in ["", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03",
                    "1.2.x", "1.2.3-rc1", "1.2.3+b", "1.2.3\n", " 1.2.3", "1.2.3 ",
                    "1000000000.0.0", "1..3", "v1.2.3", "١.٢.٣"]:
            self.assertIsNone(v.parse("plain", bad), bad)

    def test_order(self):
        p = lambda s: v.parse("plain", s)
        self.assertLess(p("1.9.0"), p("1.10.0"))
        self.assertLess(p("0.0.0"), p("0.0.1"))
        self.assertLess(p("1.2.3"), p("1.2.4"))
        self.assertEqual(p("1.2.3"), p("1.2.3"))


class WrenEcoTest(unittest.TestCase):
    def test_valid(self):
        for text in ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7",
                     "0.0.0", "1.2.3-0", "1.2.3-a-b.c", "1.2.3--", "1.2.3-01a",
                     "1.2.3+001", "1.2.3-alpha.beta.gamma", "999999999.0.0"]:
            self.assertIsNotNone(v.parse("wren", text), text)

    def test_invalid(self):
        for bad in ["", "1.4", "1.4.0.1", "01.2.3", "1.02.3", "1.2.03",
                    "1000000000.0.0", "1.2.3.4", "1.4.0-", "1.4.0+",
                    "1.4.0-rc..2", "1.4.0-.rc", "1.4.0-rc.", "1.4.0+exp..7",
                    "1.4.0+.", "1.4.0-.", "1.4.0-01", "1.4.0-1234567890",
                    "1.4.0-rc_1", "1.4.0-rc.2+build!", "v1.4.0",
                    "1.4.0\n", " 1.4.0", "1.4.0 ", "١٤.٠.٠"]:
            self.assertIsNone(v.parse("wren", bad), bad)

    def test_build_numeric_identifiers_allowed(self):
        self.assertIsNotNone(v.parse("wren", "1.4.0+01"))
        self.assertIsNotNone(v.parse("wren", "1.4.0+1234567890"))

    def test_order_main(self):
        p = lambda s: v.parse("wren", s)
        self.assertLess(p("1.9.0"), p("1.10.0"))
        self.assertLess(p("1.4.0-rc.2"), p("1.4.0"))
        self.assertLess(p("1.4.0-99"), p("1.4.0"))
        self.assertLess(p("0.0.0-alpha"), p("0.0.0"))

    def test_order_prerelease_identifiers(self):
        p = lambda s: v.parse("wren", s)
        # numeric identifiers compare as numbers
        self.assertLess(p("1.0.0-2"), p("1.0.0-10"))
        # alphanumeric identifiers compare as strings
        self.assertLess(p("1.0.0-alpha"), p("1.0.0-beta"))
        self.assertLess(p("1.0.0-rc.2"), p("1.0.0-rc.10"))
        # numeric is newer than alphanumeric
        self.assertLess(p("1.0.0-alpha"), p("1.0.0-1"))
        self.assertLess(p("1.0.0-zzz"), p("1.0.0-0"))
        # a prefix is older than the longer pre-release
        self.assertLess(p("1.0.0-alpha"), p("1.0.0-alpha.1"))
        self.assertLess(p("1.0.0-1"), p("1.0.0-1.0"))

    def test_build_ignored(self):
        p = lambda s: v.parse("wren", s)
        a = p("1.0.0+a")
        b = p("1.0.0+b")
        c = p("1.0.0")
        self.assertEqual(a, b)
        self.assertEqual(a, c)
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(hash(a), hash(c))
        a = p("1.0.0-rc.2+a")
        b = p("1.0.0-rc.2+b")
        self.assertEqual(a, b)
        self.assertEqual(hash(a), hash(b))
        self.assertNotEqual(p("1.0.0-rc.2"), p("1.0.0-rc.3"))

    def test_sort_mixed(self):
        texts = ["1.10.0", "1.9.0", "1.4.0", "1.4.0-rc.2", "1.4.0-rc.10",
                 "1.4.0-alpha", "1.4.0-1", "1.4.0-beta.1", "0.0.0"]
        got = sorted(texts, key=lambda s: v.parse("wren", s))
        self.assertEqual(got, ["0.0.0", "1.4.0-alpha", "1.4.0-beta.1",
                               "1.4.0-rc.2", "1.4.0-rc.10", "1.4.0-1",
                               "1.4.0", "1.9.0", "1.10.0"])


class HeronEcoTest(unittest.TestCase):
    def test_valid(self):
        for text in ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0",
                     "0", "1.2.3.4.5", "0!2.0", "1.0a0", "2.0b12", "1.0.dev9",
                     "1.0.post0", "999999999!999999999.1"]:
            self.assertIsNotNone(v.parse("heron", text), text)

    def test_invalid(self):
        for bad in ["", "1.2.3.4.5.6", "01.2", "1.02", "1.2.03",
                    "1234567890!1.0", "01!1.0", "1.0a", "1.0rc", "1.0.post",
                    "1.0.dev", "1.0a01", "1.0.post01", "1.0c1", "1.0-rc1",
                    "1.0.a1", "1.0_1", "1.0.pre1", "1.0A1", "1.0.post1a2",
                    "1.0 ", " 1.0", "1.0\n", "1!", "!1.0", "١.٠"]:
            self.assertIsNone(v.parse("heron", bad), bad)

    def test_order_epoch(self):
        p = lambda s: v.parse("heron", s)
        self.assertLess(p("9.9"), p("1!0.3"))
        self.assertLess(p("0!9.9"), p("1!0.1"))
        self.assertLess(p("1!0.1"), p("2!0.1"))

    def test_order_release(self):
        p = lambda s: v.parse("heron", s)
        self.assertLess(p("1.9"), p("1.10"))
        self.assertLess(p("1.4.1"), p("1.4.2"))
        self.assertLess(p("2.0"), p("2.0.1"))
        self.assertLess(p("2.0"), p("2.1"))
        self.assertEqual(p("2.0"), p("2.0.0"))
        self.assertEqual(p("2.0"), p("2.0.0.0.0"))
        self.assertEqual(p("2.0"), p("0!2.0"))
        self.assertEqual(hash(p("2.0")), hash(p("2.0.0")))
        self.assertEqual(hash(p("2.0")), hash(p("0!2.0")))

    def test_order_suffix(self):
        p = lambda s: v.parse("heron", s)
        self.assertLess(p("2.0.dev0"), p("2.0a1"))
        self.assertLess(p("2.0a1"), p("2.0b1"))
        self.assertLess(p("2.0b1"), p("2.0rc1"))
        self.assertLess(p("2.0rc1"), p("2.0"))
        self.assertLess(p("2.0"), p("2.0.post1"))
        # same kind by number
        self.assertLess(p("2.0a1"), p("2.0a2"))
        self.assertLess(p("2.0b2"), p("2.0b10"))
        self.assertLess(p("2.0rc2"), p("2.0rc10"))
        self.assertLess(p("2.0.dev2"), p("2.0.dev10"))
        self.assertLess(p("2.0.post9"), p("2.0.post10"))
        # release decides before suffix
        self.assertLess(p("2.0.post99"), p("2.0.1.dev0"))
        self.assertLess(p("2.0"), p("1!2.0"))

    def test_sort_mixed(self):
        texts = ["2.0.post1", "2.0", "2.0rc1", "2.0b2", "2.0a1", "2.0.dev9",
                 "2.0.1", "1.9", "1.10", "1!0.0"]
        got = sorted(texts, key=lambda s: v.parse("heron", s))
        self.assertEqual(got, ["1.9", "1.10", "2.0.dev9", "2.0a1", "2.0b2",
                               "2.0rc1", "2.0", "2.0.post1", "2.0.1", "1!0.0"])


class CraneEcoTest(unittest.TestCase):
    def test_valid(self):
        for text in ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1.",
                     "1.0", "0:1.2", "1.2-0", "1.2~rc1", "1:1.2", "1.2-~",
                     "1.2-01.02", "0.000000000", "1.2.3.4", "1-1", "1a2b3",
                     "123456789", "1.2-123456789", "1+2"]:
            self.assertIsNotNone(v.parse("crane", text), text)

    def test_invalid(self):
        for bad in ["", "a1", "~1.2", "-1.2", "1.2-", "1.2-3-4",
                    "1:2:3", "01:1.2", "1234567890:1.2", "1.1234567890",
                    "1.2-1234567890", "1.2_3", "1.2 3", "1.2\n", " 1.2",
                    "1.2-3_4", "1.2-3-4-5", "1.2-3:4", ":1.2", "1..2-"]:
            self.assertIsNone(v.parse("crane", bad), bad)

    def test_order_epoch_and_numeric_runs(self):
        p = lambda s: v.parse("crane", s)
        self.assertLess(p("9.9"), p("1:0.1"))
        self.assertLess(p("1.9"), p("1.10"))
        self.assertLess(p("1.2"), p("1.10"))
        self.assertEqual(p("1.010"), p("1.10"))
        self.assertEqual(hash(p("1.010")), hash(p("1.10")))
        self.assertLess(p("1.2-1"), p("1.2-2"))
        self.assertLess(p("1.2-2"), p("1.2-10"))
        self.assertLess(p("1.2-01"), p("1.2-2"))

    def test_same_version_forms(self):
        p = lambda s: v.parse("crane", s)
        a, b, c = p("1.2"), p("1.2-0"), p("0:1.2")
        self.assertEqual(a, b)
        self.assertEqual(a, c)
        self.assertEqual(hash(a), hash(b))
        self.assertEqual(hash(a), hash(c))
        d, e = p("1.0"), p("1.")
        self.assertEqual(d, e)
        self.assertEqual(hash(d), hash(e))
        self.assertEqual(p("1.2-00"), p("1.2-0"))
        self.assertEqual(p("1.2-000"), p("1.2"))

    def test_order_tilde_and_letters(self):
        p = lambda s: v.parse("crane", s)
        self.assertLess(p("1.0~"), p("1.0"))
        self.assertLess(p("1.0~~"), p("1.0~"))
        self.assertLess(p("1.0~"), p("1.0~a"))
        self.assertLess(p("1.0~a"), p("1.0"))
        self.assertLess(p("1.0"), p("1.0a"))
        self.assertLess(p("1.0a"), p("1.0."))
        self.assertLess(p("1.0."), p("1.0+"))
        self.assertLess(p("1.0A"), p("1.0a"))
        self.assertLess(p("1.0a"), p("1.0b"))
        self.assertLess(p("1.0a"), p("1.0ab"))

    def test_order_revision(self):
        p = lambda s: v.parse("crane", s)
        self.assertLess(p("1.2"), p("1.2-1"))
        self.assertLess(p("1.2-1~"), p("1.2-1"))
        self.assertLess(p("1.2-999"), p("1.3"))
        self.assertLess(p("1.2-1"), p("1.2-1+"))

    def test_sort_mixed(self):
        texts = ["2:0.1", "1.10", "1.9", "1.0+", "1.0", "1.0~rc1",
                 "1.0.", "1.0.1", "1.0-1"]
        got = sorted(texts, key=lambda s: v.parse("crane", s))
        self.assertEqual(got, ["1.0~rc1", "1.0", "1.0-1", "1.0.", "1.0.1",
                               "1.0+", "1.9", "1.10", "2:0.1"])


class EcoRangeTest(unittest.TestCase):
    def test_plain_range(self):
        r = {"introduced": "1.0.0", "fixed": "2.0.0"}
        k = lambda s: v.parse("plain", s)
        self.assertTrue(v.range_contains("plain", k("1.0.0"), r))
        self.assertTrue(v.range_contains("plain", k("1.9.9"), r))
        self.assertFalse(v.range_contains("plain", k("2.0.0"), r))
        self.assertFalse(v.range_contains("plain", k("0.9.9"), r))

    def test_open_ends(self):
        k = lambda s: v.parse("wren", s)
        self.assertTrue(v.range_contains("wren", k("0.0.0"), {"introduced": None, "fixed": "1.0.0"}))
        self.assertFalse(v.range_contains("wren", k("1.0.0"), {"introduced": None, "fixed": "1.0.0"}))
        self.assertTrue(v.range_contains("wren", k("99.0.0"), {"introduced": "1.0.0", "fixed": None}))
        self.assertTrue(v.range_contains("wren", k("5.5.5"), {"introduced": None, "fixed": None}))

    def test_wren_range_uses_order(self):
        r = {"introduced": "1.0.0-rc.2", "fixed": "1.0.0"}
        k = lambda s: v.parse("wren", s)
        self.assertTrue(v.range_contains("wren", k("1.0.0-rc.2"), r))
        self.assertTrue(v.range_contains("wren", k("1.0.0-rc.10"), r))
        self.assertTrue(v.range_contains("wren", k("1.0.0-rc.2+build"), r))
        self.assertFalse(v.range_contains("wren", k("1.0.0-alpha"), r))
        self.assertFalse(v.range_contains("wren", k("1.0.0"), r))
        self.assertFalse(v.range_contains("wren", k("1.0.0+b"), r))

    def test_heron_range(self):
        r = {"introduced": "2.0rc1", "fixed": "2.0"}
        k = lambda s: v.parse("heron", s)
        self.assertTrue(v.range_contains("heron", k("2.0rc1"), r))
        self.assertTrue(v.range_contains("heron", k("2.0rc2"), r))
        self.assertFalse(v.range_contains("heron", k("2.0.dev0"), r))
        self.assertFalse(v.range_contains("heron", k("2.0"), r))
        self.assertFalse(v.range_contains("heron", k("2.0.0"), r))
        self.assertFalse(v.range_contains("heron", k("2.0.post1"), r))

    def test_crane_range(self):
        r = {"introduced": "1.0~rc1", "fixed": "1.0"}
        k = lambda s: v.parse("crane", s)
        self.assertTrue(v.range_contains("crane", k("1.0~rc1"), r))
        self.assertTrue(v.range_contains("crane", k("1.0~rc2"), r))
        self.assertFalse(v.range_contains("crane", k("1.0"), r))
        self.assertFalse(v.range_contains("crane", k("1.0a"), r))
        r2 = {"introduced": "1.2", "fixed": "1.2-1"}
        self.assertTrue(v.range_contains("crane", k("1.2"), r2))
        self.assertTrue(v.range_contains("crane", k("1.2-0"), r2))
        self.assertFalse(v.range_contains("crane", k("1.2-1"), r2))

    def test_invalid_bounds_not_contained(self):
        k = v.parse("plain", "1.5.0")
        self.assertFalse(v.range_contains("plain", k, {"introduced": "bad", "fixed": "2.0.0"}))
        self.assertFalse(v.range_contains("plain", k, {"introduced": "1.0.0", "fixed": "bad"}))
        self.assertFalse(v.range_contains("plain", k, {"introduced": "01.0.0", "fixed": None}))
        self.assertFalse(v.range_contains("plain", k, {"introduced": None, "fixed": "2.0.0+bad"}))
        self.assertFalse(v.range_contains("unknown", k, {"introduced": None, "fixed": None}))
        self.assertFalse(v.range_contains("plain", None, {"introduced": None, "fixed": None}))

    def test_ranges_contain(self):
        rs = [{"introduced": "1.0.0", "fixed": "1.5.0"},
              {"introduced": "2.0.0", "fixed": None}]
        k = lambda s: v.parse("plain", s)
        self.assertTrue(v.ranges_contain("plain", k("1.2.0"), rs))
        self.assertFalse(v.ranges_contain("plain", k("1.5.0"), rs))
        self.assertTrue(v.ranges_contain("plain", k("3.0.0"), rs))
        self.assertFalse(v.ranges_contain("plain", k("1.0.0"), []))
        self.assertFalse(v.ranges_contain("plain", k("0.1.0"), rs))

    def test_cross_ecosystem_comparison_is_safe(self):
        # Keys from different ecosystems must at least be comparable and hashable.
        keys = [v.parse(eco, text) for eco, text in [
            ("plain", "1.2.3"), ("wren", "1.2.3"), ("heron", "1.2.3"),
            ("crane", "1.2.3")]]
        self.assertEqual(len(set(keys)), 4)
        self.assertEqual(len(sorted(keys)), 4)


if __name__ == "__main__":
    unittest.main()
