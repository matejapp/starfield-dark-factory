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


if __name__ == "__main__":
    unittest.main()
