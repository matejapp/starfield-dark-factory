import time
import unittest

from app.planner import make_plan


ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


def dep(criticality=1, windows=None, packages=None):
    return {
        "criticality": criticality,
        "windows": list(ALL_DAYS if windows is None else windows),
        "packages": dict(packages or {}),
    }


def rng(introduced=None, fixed=None):
    return {"introduced": introduced, "fixed": fixed}


def adv(package, ranges, severity=50, exploited_day=None):
    return {
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "exploited_day": exploited_day,
    }


def exp(deployment_id, advisory_id, package, version="1.0.0", fix_by=1000):
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "package": package,
        "version": version,
        "fix_by": fix_by,
    }


def upgrade(deployment_id, package, version):
    return {"deployment_id": deployment_id, "package": package, "version": version}


class WindowsTest(unittest.TestCase):
    def test_day_mod_7_in_windows(self):
        deployments = {
            "d1": dep(windows=[1], packages={"lib": "1.0.0"}),
            "d2": dep(windows=[0, 2], packages={"lib": "1.0.0"}),
        }
        releases = {"lib": ["1.0.0", "2.0.0"]}
        advisories = {"A1": adv("lib", [rng("1.0.0", "2.0.0")])}
        exposures = [exp("d1", "A1", "lib"), exp("d2", "A1", "lib")]

        # day 8 -> 8 % 7 == 1, only d1
        self.assertEqual(
            make_plan(8, 10, deployments, releases, advisories, exposures),
            [upgrade("d1", "lib", "2.0.0")],
        )
        # day 7 -> 7 % 7 == 0, only d2
        self.assertEqual(
            make_plan(7, 10, deployments, releases, advisories, exposures),
            [upgrade("d2", "lib", "2.0.0")],
        )
        # day 3 -> 3 % 7 == 3, neither
        self.assertEqual(
            make_plan(3, 10, deployments, releases, advisories, exposures), []
        )


class SlotsTest(unittest.TestCase):
    def setUp(self):
        self.deployments = {
            "d1": dep(criticality=3, packages={"alpha": "1.0.0", "beta": "1.0.0", "gamma": "1.0.0"})
        }
        self.releases = {p: ["1.0.0", "2.0.0"] for p in ("alpha", "beta", "gamma")}
        self.advisories = {
            "A1": adv("alpha", [rng("1.0.0", "2.0.0")], severity=90),
            "A2": adv("beta", [rng("1.0.0", "2.0.0")], severity=50),
            "A3": adv("gamma", [rng("1.0.0", "2.0.0")], severity=10),
        }
        self.exposures = [
            exp("d1", "A1", "alpha"),
            exp("d1", "A2", "beta"),
            exp("d1", "A3", "gamma"),
        ]

    def test_slots_zero(self):
        self.assertEqual(
            make_plan(1, 0, self.deployments, self.releases, self.advisories, self.exposures),
            [],
        )

    def test_slots_smaller_than_eligible(self):
        plan = make_plan(1, 2, self.deployments, self.releases, self.advisories, self.exposures)
        self.assertEqual(plan, [upgrade("d1", "alpha", "2.0.0"), upgrade("d1", "beta", "2.0.0")])

    def test_slots_larger_than_eligible_sorted_by_key(self):
        plan = make_plan(1, 10, self.deployments, self.releases, self.advisories, self.exposures)
        self.assertEqual(
            plan,
            [
                upgrade("d1", "alpha", "2.0.0"),
                upgrade("d1", "beta", "2.0.0"),
                upgrade("d1", "gamma", "2.0.0"),
            ],
        )


class VersionCompareTest(unittest.TestCase):
    def test_1_10_0_is_newer_than_1_9_0(self):
        deployments = {"d1": dep(packages={"lib": "1.9.0"})}
        releases = {"lib": ["1.2.0", "1.9.0", "1.10.0"]}
        advisories = {"A1": adv("lib", [rng("1.9.0", "1.10.0")])}
        exposures = [exp("d1", "A1", "lib", version="1.9.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "lib", "1.10.0")])


class RangeBoundsTest(unittest.TestCase):
    def test_null_introduced(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "2.0.0"]}
        advisories = {"A1": adv("lib", [rng(None, "2.0.0")])}
        exposures = [exp("d1", "A1", "lib")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "lib", "2.0.0")])

    def test_null_fixed_never_closes(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "2.0.0", "99.0.0"]}
        advisories = {"A1": adv("lib", [rng("1.0.0", None)])}
        exposures = [exp("d1", "A1", "lib")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [])


class WeightTest(unittest.TestCase):
    def test_exploited_factor_uses_exploited_day_at_most_day(self):
        day = 10
        deployments = {
            "d_a": dep(packages={"lib": "1.0.0"}),
            "d_b": dep(packages={"lib": "1.0.0"}),
        }
        releases = {"lib": ["1.0.0", "2.0.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "2.0.0")], severity=20, exploited_day=10),
            "A2": adv("lib", [rng("1.0.0", "2.0.0")], severity=20, exploited_day=11),
        }
        exposures = [exp("d_a", "A1", "lib"), exp("d_b", "A2", "lib")]
        plan = make_plan(day, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d_a", "lib", "2.0.0")])

    def test_overdue_factor_applies_only_when_day_greater_than_fix_by(self):
        day = 10
        deployments = {
            "a": dep(packages={"lib": "1.0.0"}),
            "b": dep(packages={"lib": "1.0.0"}),
        }
        releases = {"lib": ["1.0.0", "2.0.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "2.0.0")], severity=50),
            "A2": adv("lib", [rng("1.0.0", "2.0.0")], severity=10, exploited_day=5),
        }
        exposures = [
            exp("a", "A1", "lib", fix_by=10),   # day == fix_by: weight 50
            exp("b", "A2", "lib", fix_by=100),  # exploited: weight 100
        ]
        plan = make_plan(day, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("b", "lib", "2.0.0")])

        # Overdue: day > fix_by gives x5.
        deployments2 = {
            "c": dep(packages={"lib": "1.0.0"}),
            "d": dep(packages={"lib": "1.0.0"}),
        }
        exposures2 = [
            exp("c", "A1", "lib", fix_by=9),    # weight 20 * 5 = 100
            exp("d", "A1", "lib", fix_by=100),  # weight 50
        ]
        advisories2 = {"A1": adv("lib", [rng("1.0.0", "2.0.0")], severity=20)}
        # Give d a higher severity advisory so its weight is 90.
        advisories2["A2"] = adv("lib", [rng("1.0.0", "2.0.0")], severity=90)
        exposures2[1] = exp("d", "A2", "lib", fix_by=100)
        plan = make_plan(day, 1, deployments2, releases, advisories2, exposures2)
        self.assertEqual(plan, [upgrade("c", "lib", "2.0.0")])

    def test_criticality_factor(self):
        deployments = {
            "a": dep(criticality=5, packages={"lib": "1.0.0"}),  # 5 * 10 = 50
            "b": dep(criticality=1, packages={"lib": "1.0.0"}),  # 1 * 40 = 40
        }
        releases = {"lib": ["1.0.0", "2.0.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "2.0.0")], severity=10),
            "A2": adv("lib", [rng("1.0.0", "2.0.0")], severity=40),
        }
        exposures = [exp("a", "A1", "lib"), exp("b", "A2", "lib")]
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("a", "lib", "2.0.0")])


class TieBreakTest(unittest.TestCase):
    def test_equal_net_versions_take_oldest(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "2.0.0", "3.0.0"]}
        advisories = {"A1": adv("lib", [rng("1.0.0", "2.0.0")])}
        exposures = [exp("d1", "A1", "lib")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "lib", "2.0.0")])

    def test_equal_net_pairs_order_by_deployment_then_package(self):
        deployments = {
            "d_b": dep(packages={"aaa": "1.0.0"}),
            "d_a": dep(packages={"zzz": "1.0.0", "alpha": "1.0.0"}),
        }
        releases = {p: ["1.0.0", "2.0.0"] for p in ("aaa", "zzz", "alpha")}
        advisories = {
            "A1": adv("aaa", [rng("1.0.0", "2.0.0")], severity=50),
            "A2": adv("zzz", [rng("1.0.0", "2.0.0")], severity=50),
            "A3": adv("alpha", [rng("1.0.0", "2.0.0")], severity=50),
        }
        exposures = [
            exp("d_b", "A1", "aaa"),
            exp("d_a", "A2", "zzz"),
            exp("d_a", "A3", "alpha"),
        ]
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d_a", "alpha", "2.0.0")])
        plan = make_plan(1, 2, deployments, releases, advisories, exposures)
        self.assertEqual(
            plan,
            [upgrade("d_a", "alpha", "2.0.0"), upgrade("d_a", "zzz", "2.0.0")],
        )


class NewExposureTest(unittest.TestCase):
    def test_version_opening_new_exposure_loses(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "1.20.0", "2.5.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "1.2.0")], severity=50),
            "B1": adv("lib", [rng("1.15.0", "2.0.0")], severity=90),
        }
        exposures = [exp("d1", "A1", "lib")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        # 1.20.0 closes A1 (50) but opens B1 (90): net -40. 2.5.0 closes A1: net 50.
        self.assertEqual(plan, [upgrade("d1", "lib", "2.5.0")])

    def test_negative_net_still_taken_while_slots_remain(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "1.20.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "1.2.0")], severity=10),
            "B1": adv("lib", [rng("1.15.0", "3.0.0")], severity=90),
        }
        exposures = [exp("d1", "A1", "lib")]
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "lib", "1.20.0")])

    def test_fresh_exposure_uses_exploited_factor(self):
        day = 5
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "1.20.0", "1.30.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "1.2.0")], severity=80),
            "B1": adv("lib", [rng("1.15.0", "1.25.0")], severity=10, exploited_day=3),
            "B2": adv("lib", [rng("1.26.0", "1.40.0")], severity=10),
        }
        # 1.20.0 closes A1 (80) but opens exploited B1 (10 * 10 = 100): net -20.
        # 1.30.0 closes A1 (80) but opens B2 (10): net 70. Without the
        # exploited factor the nets would tie and the older 1.20.0 would win.
        exposures = [exp("d1", "A1", "lib", fix_by=100)]
        plan = make_plan(day, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "lib", "1.30.0")])


class OneUpgradePerPairTest(unittest.TestCase):
    def test_two_advisories_on_one_pair(self):
        deployments = {"d1": dep(packages={"lib": "1.0.0"})}
        releases = {"lib": ["1.0.0", "2.0.0", "2.5.0"]}
        advisories = {
            "A1": adv("lib", [rng("1.0.0", "2.0.0")], severity=50),
            "B1": adv("lib", [rng("0.5.0", "2.5.0")], severity=40),
        }
        exposures = [exp("d1", "A1", "lib"), exp("d1", "B1", "lib")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        # 2.0.0 closes only A1; 2.5.0 closes both.
        self.assertEqual(plan, [upgrade("d1", "lib", "2.5.0")])


def full_volume():
    packages = [f"pkg-{i:03d}" for i in range(100)]
    releases = {p: [f"1.{m}.0" for m in range(30)] for p in packages}

    deployments = {}
    for d in range(300):
        start = (d * 7) % 100
        pkgs = {packages[(start + j) % 100]: "1.0.0" for j in range(30)}
        deployments[f"d{d:03d}"] = dep(
            criticality=(d % 5) + 1, packages=pkgs
        )

    advisories = {}
    adv_by_pkg = {p: [] for p in packages}
    for a in range(600):
        aid = f"A{a:03d}"
        p = packages[a % 100]
        advisories[aid] = adv(
            p,
            [rng("1.0.0", f"1.{(a % 20) + 2}.0")],
            severity=40 + (a % 6) * 10,
            exploited_day=5 if a % 17 == 0 else None,
        )
        adv_by_pkg[p].append(aid)

    day = 7
    exposures = []
    k = 0
    for d in range(300):
        start = (d * 7) % 100
        did = f"d{d:03d}"
        for j in range(30):
            p = packages[(start + j) % 100]
            aids = adv_by_pkg[p]
            count = 2 if k < 6000 else 1
            for t in range(count):
                aid = aids[(k + t) % len(aids)]
                sev = advisories[aid]["severity"]
                fix_by = day + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)
                exposures.append(exp(did, aid, p, fix_by=fix_by))
            k += 1

    return day, deployments, releases, advisories, exposures


class FullVolumeTimingTest(unittest.TestCase):
    def test_full_volume_under_300ms(self):
        day, deployments, releases, advisories, exposures = full_volume()
        self.assertEqual(len(exposures), 15000)

        best = None
        plan = None
        for _ in range(3):
            started = time.perf_counter()
            plan = make_plan(day, 1000, deployments, releases, advisories, exposures)
            elapsed = time.perf_counter() - started
            if best is None or elapsed < best:
                best = elapsed

        self.assertEqual(len(plan), 1000)
        keys = [(u["deployment_id"], u["package"]) for u in plan]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        self.assertLess(best, 0.300, f"make_plan took {best * 1000:.1f} ms")


if __name__ == "__main__":
    unittest.main()
