import random
import time
import unittest

from app.planner import make_plan


ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


def dep(criticality=1, windows=None, packages=None, frozen=False):
    return {
        "criticality": criticality,
        "windows": list(ALL_DAYS if windows is None else windows),
        "frozen": frozen,
        "packages": dict(packages or {}),
    }


def rng(introduced=None, fixed=None):
    return {"introduced": introduced, "fixed": fixed}


def adv(eco, package, ranges, severity=50, exploited_day=None):
    return {
        "ecosystem": eco,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "exploited_day": exploited_day,
    }


def exp(deployment_id, advisory_id, eco, package, version, fix_by=1000):
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "ecosystem": eco,
        "package": package,
        "version": version,
        "fix_by": fix_by,
    }


def upgrade(deployment_id, eco, package, version):
    return {
        "deployment_id": deployment_id,
        "ecosystem": eco,
        "package": package,
        "version": version,
    }


class GroupSlotTest(unittest.TestCase):
    def world(self):
        pk = ("heron", "libz")
        cpk = ("crane", "libz")
        deployments = {
            "d1": dep(packages={pk: "1.9"}),
            "d2": dep(packages={pk: "1.9"}),
            "d3": dep(packages={pk: "1.9"}),
            "d4": dep(packages={pk: "1.9"}),
            "d5": dep(packages={cpk: "1.0"}),
        }
        releases = {
            pk: ["1.9", "2.0", "2.1"],
            cpk: ["1.0", "2.0"],
        }
        advisories = {
            "A": adv("heron", "libz", [rng("1.0", "2.0")], severity=10),
            "C": adv("heron", "libz", [rng("1.0", "2.1")], severity=100),
            "D": adv("heron", "libz", [rng("2.1", None)], severity=50),
            "K": adv("crane", "libz", [rng("1.0", "2.0")], severity=20),
        }
        exposures = [
            exp("d1", "A", "heron", "libz", "1.9"),
            exp("d2", "A", "heron", "libz", "1.9"),
            exp("d3", "A", "heron", "libz", "1.9"),
            exp("d4", "A", "heron", "libz", "1.9"),
            exp("d4", "C", "heron", "libz", "1.9"),
            exp("d5", "K", "crane", "libz", "1.0"),
        ]
        return deployments, releases, advisories, exposures

    def test_spec_example_three_slots(self):
        deployments, releases, advisories, exposures = self.world()
        plan = make_plan(1, 3, deployments, releases, advisories, exposures)
        # d1..d3 heron 2.0 share one slot; d4 heron 2.1 a second; crane 2.0 a third.
        self.assertEqual(
            plan,
            [
                upgrade("d1", "heron", "libz", "2.0"),
                upgrade("d2", "heron", "libz", "2.0"),
                upgrade("d3", "heron", "libz", "2.0"),
                upgrade("d4", "heron", "libz", "2.1"),
                upgrade("d5", "crane", "libz", "2.0"),
            ],
        )

    def test_two_slots_drops_third_group(self):
        deployments, releases, advisories, exposures = self.world()
        plan = make_plan(1, 2, deployments, releases, advisories, exposures)
        self.assertEqual(
            plan,
            [
                upgrade("d1", "heron", "libz", "2.0"),
                upgrade("d2", "heron", "libz", "2.0"),
                upgrade("d3", "heron", "libz", "2.0"),
                upgrade("d4", "heron", "libz", "2.1"),
            ],
        )


class PlainSlotTest(unittest.TestCase):
    def test_plain_each_upgrade_costs_one_slot(self):
        pk = ("plain", "alpha")
        deployments = {
            "d1": dep(packages={pk: "1.0.0"}),
            "d2": dep(packages={pk: "1.0.0"}),
        }
        releases = {pk: ["1.0.0", "2.0.0"]}
        advisories = {"A": adv("plain", "alpha", [rng("1.0.0", "2.0.0")])}
        exposures = [
            exp("d1", "A", "plain", "alpha", "1.0.0"),
            exp("d2", "A", "plain", "alpha", "1.0.0"),
        ]
        self.assertEqual(
            make_plan(1, 1, deployments, releases, advisories, exposures),
            [upgrade("d1", "plain", "alpha", "2.0.0")],
        )
        self.assertEqual(
            make_plan(1, 2, deployments, releases, advisories, exposures),
            [
                upgrade("d1", "plain", "alpha", "2.0.0"),
                upgrade("d2", "plain", "alpha", "2.0.0"),
            ],
        )

    def test_non_plain_same_version_group_costs_one_slot(self):
        pk = ("heron", "beta")
        deployments = {
            "d1": dep(packages={pk: "1.0"}),
            "d2": dep(packages={pk: "1.0"}),
        }
        releases = {pk: ["1.0", "2.0"]}
        advisories = {"A": adv("heron", "beta", [rng("1.0", "2.0")])}
        exposures = [
            exp("d1", "A", "heron", "beta", "1.0"),
            exp("d2", "A", "heron", "beta", "1.0"),
        ]
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(
            plan,
            [upgrade("d1", "heron", "beta", "2.0"), upgrade("d2", "heron", "beta", "2.0")],
        )


class FrozenAndWindowTest(unittest.TestCase):
    def test_frozen_deployment_excluded(self):
        pk = ("heron", "libz")
        deployments = {
            "d1": dep(packages={pk: "1.0"}, frozen=True),
            "d2": dep(packages={pk: "1.0"}, frozen=False),
        }
        releases = {pk: ["1.0", "2.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "2.0")])}
        exposures = [
            exp("d1", "A", "heron", "libz", "1.0"),
            exp("d2", "A", "heron", "libz", "1.0"),
        ]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d2", "heron", "libz", "2.0")])

    def test_frozen_plain_deployment_excluded(self):
        pk = ("plain", "lib")
        deployments = {"d1": dep(packages={pk: "1.0.0"}, frozen=True)}
        releases = {pk: ["1.0.0", "2.0.0"]}
        advisories = {"A": adv("plain", "lib", [rng("1.0.0", "2.0.0")])}
        exposures = [exp("d1", "A", "plain", "lib", "1.0.0")]
        self.assertEqual(make_plan(1, 10, deployments, releases, advisories, exposures), [])

    def test_windows_check(self):
        pk = ("crane", "lib")
        deployments = {
            "d1": dep(windows=[1], packages={pk: "1.0"}),
            "d2": dep(windows=[0], packages={pk: "1.0"}),
        }
        releases = {pk: ["1.0", "2.0"]}
        advisories = {"A": adv("crane", "lib", [rng("1.0", "2.0")])}
        exposures = [
            exp("d1", "A", "crane", "lib", "1.0"),
            exp("d2", "A", "crane", "lib", "1.0"),
        ]
        plan = make_plan(8, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "crane", "lib", "2.0")])


class YankTest(unittest.TestCase):
    def test_yanked_version_absent_from_releases(self):
        pk = ("plain", "lib")
        deployments = {"d1": dep(packages={pk: "1.0.0"})}
        # 3.0.0 was yanked, so the service does not pass it in releases.
        releases = {pk: ["1.0.0", "2.0.0"]}
        advisories = {"A": adv("plain", "lib", [rng("1.0.0", "2.0.0")])}
        exposures = [exp("d1", "A", "plain", "lib", "1.0.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "plain", "lib", "2.0.0")])

    def test_current_version_may_be_yanked_and_absent(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "2.0"})}
        # Current 2.0 is yanked (absent); only non-yanked newer releases are passed.
        releases = {pk: ["1.0", "3.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "3.0")])}
        exposures = [exp("d1", "A", "heron", "libz", "2.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "3.0")])

    def test_plain_current_version_yanked_and_absent(self):
        pk = ("plain", "lib")
        deployments = {"d1": dep(packages={pk: "2.0.0"})}
        releases = {pk: ["1.0.0", "3.0.0"]}
        advisories = {"A": adv("plain", "lib", [rng("1.0.0", "3.0.0")])}
        exposures = [exp("d1", "A", "plain", "lib", "2.0.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "plain", "lib", "3.0.0")])


class SameVersionTextTest(unittest.TestCase):
    def test_heron_2_0_equals_2_0_0(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "2.0"})}
        releases = {pk: ["2.0.0", "2.1"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "2.1")])}
        exposures = [exp("d1", "A", "heron", "libz", "2.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "2.1")])

    def test_crane_1_0_equals_1_dot(self):
        pk = ("crane", "lib")
        deployments = {"d1": dep(packages={pk: "1.0"})}
        releases = {pk: ["1.", "1.1"]}
        advisories = {"A": adv("crane", "lib", [rng("0.9", "1.1")])}
        exposures = [exp("d1", "A", "crane", "lib", "1.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "crane", "lib", "1.1")])

    def test_wren_build_metadata_ignored(self):
        pk = ("wren", "lib")
        deployments = {"d1": dep(packages={pk: "1.0.0+a"})}
        releases = {pk: ["1.0.0+b", "1.1.0"]}
        advisories = {"A": adv("wren", "lib", [rng("1.0.0", "1.1.0")])}
        exposures = [exp("d1", "A", "wren", "lib", "1.0.0+a")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "wren", "lib", "1.1.0")])


class ReleaseTextTest(unittest.TestCase):
    def test_heron_release_text_kept_as_released(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "1.0"})}
        releases = {pk: ["1.0", "2.0.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "2.0.0")])}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "2.0.0")])

    def test_wren_build_text_kept_as_released(self):
        pk = ("wren", "lib")
        deployments = {"d1": dep(packages={pk: "1.0.0"})}
        releases = {pk: ["1.0.0", "2.0.0+exp.7"]}
        advisories = {"A": adv("wren", "lib", [rng("1.0.0", "2.0.0")])}
        exposures = [exp("d1", "A", "wren", "lib", "1.0.0")]
        plan = make_plan(1, 10, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "wren", "lib", "2.0.0+exp.7")])


class FreeRiderTest(unittest.TestCase):
    def world(self):
        pk = ("heron", "libz")
        deployments = {
            "d1": dep(packages={pk: "1.0"}),
            "d2": dep(packages={pk: "1.0"}),
        }
        releases = {pk: ["1.0", "2.0"]}
        advisories = {
            "A": adv("heron", "libz", [rng("1.0", "2.0")], severity=100),
            "F": adv("heron", "libz", [rng("1.0", "2.0")], severity=10),
            "D": adv("heron", "libz", [rng("2.0", "3.0")], severity=50),
        }
        exposures = [
            exp("d1", "A", "heron", "libz", "1.0"),
            exp("d2", "F", "heron", "libz", "1.0"),
        ]
        return deployments, releases, advisories, exposures

    def test_rule4_free_rider_added_when_slots_remain(self):
        deployments, releases, advisories, exposures = self.world()
        plan = make_plan(1, 5, deployments, releases, advisories, exposures)
        # d1 has net 100 - 50 = 50; d2 has net 10 - 50 = -40.
        # The 2.0 group takes one slot; d2 rides free even with a negative net
        # because slots remain.
        self.assertEqual(
            plan,
            [upgrade("d1", "heron", "libz", "2.0"), upgrade("d2", "heron", "libz", "2.0")],
        )

    def test_negative_free_rider_skipped_when_slots_full(self):
        deployments, releases, advisories, exposures = self.world()
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "2.0")])


class NegativeGroupTest(unittest.TestCase):
    def test_group_without_positive_members_takes_one_best_member(self):
        pk = ("heron", "libz")
        deployments = {
            "d_b": dep(packages={pk: "1.0"}),
            "d_a": dep(packages={pk: "1.0"}),
        }
        releases = {pk: ["1.0", "2.0"]}
        advisories = {
            "A": adv("heron", "libz", [rng("1.0", "2.0")], severity=50),
            "D": adv("heron", "libz", [rng("1.5", "3.0")], severity=90),
        }
        exposures = [
            exp("d_b", "A", "heron", "libz", "1.0"),
            exp("d_a", "A", "heron", "libz", "1.0"),
        ]
        # Both nets are 50 - 90 = -40; the single member tie goes to d_a.
        plan = make_plan(1, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d_a", "heron", "libz", "2.0")])

    def test_slots_zero(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "1.0"})}
        releases = {pk: ["1.0", "2.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "2.0")])}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        self.assertEqual(make_plan(1, 0, deployments, releases, advisories, exposures), [])


class WeightTest(unittest.TestCase):
    def test_overdue_and_exploited_weights_order_groups(self):
        pk_a = ("heron", "aa")
        pk_b = ("heron", "bb")
        deployments = {
            "d1": dep(packages={pk_a: "1.0"}),
            "d2": dep(packages={pk_b: "1.0"}),
        }
        releases = {pk_a: ["1.0", "2.0"], pk_b: ["1.0", "2.0"]}
        advisories = {
            "A": adv("heron", "aa", [rng("1.0", "2.0")], severity=20, exploited_day=10),
            "B": adv("heron", "bb", [rng("1.0", "2.0")], severity=50),
        }
        exposures = [
            exp("d1", "A", "heron", "aa", "1.0", fix_by=1000),
            exp("d2", "B", "heron", "bb", "1.0", fix_by=9),
        ]
        # day 10: aa exploited (20*10=200); bb overdue (50*5=250).
        plan = make_plan(10, 1, deployments, releases, advisories, exposures)
        self.assertEqual(plan, [upgrade("d2", "heron", "bb", "2.0")])


def full_volume_world(seed=12345):
    ecos = ["plain", "wren", "heron", "crane"]

    def vtext(eco, major, minor, patch=0):
        if eco in ("plain", "wren"):
            return f"{major}.{minor}.{patch}"
        if eco == "heron":
            return f"{major}.{minor}"
        return f"{major}.{minor}"

    rng_gen = random.Random(seed)
    pks = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(100)]
    releases = {}
    for pk in pks:
        eco = pk[0]
        releases[pk] = [vtext(eco, 1, m) for m in range(30)]

    deployments = {}
    for d in range(300):
        start = (d * 7) % 100
        packages = {}
        for j in range(30):
            pk = pks[(start + j) % 100]
            packages[pk] = vtext(pk[0], 1, 0)
        deployments[f"d{d:03d}"] = {
            "criticality": (d % 5) + 1,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": (d % 37 == 0),
            "packages": packages,
        }

    advisories = {}
    adv_by_pk = {pk: [] for pk in pks}
    for a in range(600):
        pk = pks[a % 100]
        eco, name = pk
        aid = f"A{a:03d}"
        fixed = vtext(eco, 1, (a % 20) + 2)
        advisories[aid] = {
            "ecosystem": eco,
            "package": name,
            "ranges": [{"introduced": vtext(eco, 1, 0), "fixed": fixed}],
            "severity": 40 + (a % 6) * 10,
            "exploited_day": 5 if a % 17 == 0 else None,
        }
        adv_by_pk[pk].append(aid)

    day = 7
    exposures = []
    k = 0
    for d in range(300):
        did = f"d{d:03d}"
        start = (d * 7) % 100
        for j in range(30):
            pk = pks[(start + j) % 100]
            eco, name = pk
            aids = adv_by_pk[pk]
            count = 2 if k < 6000 else 1
            for t in range(count):
                aid = aids[(k + t) % len(aids)]
                sev = advisories[aid]["severity"]
                fix_by = day + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)
                exposures.append({
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": name,
                    "version": vtext(eco, 1, 0),
                    "fix_by": fix_by,
                })
            k += 1
    return day, deployments, releases, advisories, exposures


class FullVolumeTest(unittest.TestCase):
    def test_full_volume_mixed_plan(self):
        day, deployments, releases, advisories, exposures = full_volume_world()
        self.assertEqual(len(exposures), 15000)
        plan = make_plan(day, 1000, deployments, releases, advisories, exposures)
        self.assertGreater(len(plan), 0)
        keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))
        # Count slots: plain per upgrade, non-plain per (ecosystem, package, version key).
        from app.versions import parse
        used_slots = 0
        groups = set()
        for u in plan:
            if u["ecosystem"] == "plain":
                used_slots += 1
            else:
                groups.add((u["ecosystem"], u["package"], parse(u["ecosystem"], u["version"])))
        used_slots += len(groups)
        self.assertLessEqual(used_slots, 1000)


# ---------------------------------------------------------------------------
# Stage 3: requirements, rule 3 and rule 4 set phase
# ---------------------------------------------------------------------------


def req_rec(package, introduced=None, fixed=None):
    return {
        "package": package,
        "range": {"introduced": introduced, "fixed": fixed},
    }


def spec_example_world():
    p_lib = ("wren", "libz")
    p_api = ("wren", "api")
    p_wrk = ("wren", "worker")
    deployments = {
        "d1": dep(packages={p_lib: "1.0.0", p_api: "1.0.0", p_wrk: "1.0.0"})
    }
    releases = {
        p_lib: ["1.1.0", "2.0.0"],
        p_api: ["2.0.0"],
        p_wrk: ["2.0.0"],
    }
    advisories = {
        "A1": adv("wren", "libz", [rng("1.0.0", "1.1.0")], severity=50)
    }
    exposures = [exp("d1", "A1", "wren", "libz", "1.0.0", fix_by=1000)]
    requires = {
        p_lib: [("1.0.0", []), ("1.1.0", []), ("2.0.0", [])],
        p_api: [
            ("1.0.0", [req_rec("libz", None, "1.1.0")]),
            ("2.0.0", [req_rec("libz", "1.1.0", None)]),
        ],
        p_wrk: [
            ("1.0.0", [req_rec("libz", None, "1.1.0")]),
            ("2.0.0", [req_rec("libz", "1.1.0", "2.0.0")]),
        ],
    }
    return deployments, releases, advisories, exposures, requires


class RequiresSpecExampleTest(unittest.TestCase):
    def test_three_slots_closes_with_three_upgrades(self):
        deployments, releases, advisories, exposures, requires = spec_example_world()
        plan = make_plan(1, 3, deployments, releases, advisories, exposures, requires)
        self.assertEqual(
            plan,
            [
                upgrade("d1", "wren", "api", "2.0.0"),
                upgrade("d1", "wren", "libz", "1.1.0"),
                upgrade("d1", "wren", "worker", "2.0.0"),
            ],
        )
        self.assertNotIn("2.0.0", [u["version"] for u in plan if u["package"] == "libz"])

    def test_two_slots_leaves_exposure_open(self):
        deployments, releases, advisories, exposures, requires = spec_example_world()
        plan = make_plan(1, 2, deployments, releases, advisories, exposures, requires)
        self.assertEqual(plan, [])


class RequiresGreedyFallbackTest(unittest.TestCase):
    def test_non_plain_fallback_uses_oldest_allowed_closing_version(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "1.0"})}
        releases = {pk: ["1.1", "2.0", "2.1"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        requires = {
            pk: [
                ("1.0", []),
                ("1.1", [req_rec("ghost")]),
                ("2.0", []),
                ("2.1", []),
            ]
        }
        plan = make_plan(1, 1, deployments, releases, advisories, exposures, requires)
        # E14 best is 1.1 (tie oldest) but it requires a package not run;
        # oldest allowed closing version is 2.0, not 2.1.
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "2.0")])

    def test_no_allowed_closing_version_passes_over(self):
        pk = ("heron", "libz")
        deployments = {"d1": dep(packages={pk: "1.0"})}
        releases = {pk: ["1.1", "2.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        requires = {
            pk: [
                ("1.0", []),
                ("1.1", [req_rec("ghost")]),
                ("2.0", [req_rec("ghost")]),
            ]
        }
        plan = make_plan(1, 2, deployments, releases, advisories, exposures, requires)
        self.assertEqual(plan, [])

    def test_plain_fallback_oldest_allowed(self):
        pk = ("plain", "lib")
        deployments = {"d1": dep(packages={pk: "1.0.0"})}
        releases = {pk: ["1.1.0", "2.0.0"]}
        advisories = {"A": adv("plain", "lib", [rng("1.0.0", "1.1.0")], severity=50)}
        exposures = [exp("d1", "A", "plain", "lib", "1.0.0")]
        requires = {
            pk: [
                ("1.0.0", []),
                ("1.1.0", [req_rec("ghost")]),
                ("2.0.0", []),
            ]
        }
        plan = make_plan(1, 1, deployments, releases, advisories, exposures, requires)
        self.assertEqual(plan, [upgrade("d1", "plain", "lib", "2.0.0")])

    def test_incoming_requirement_restricts_greedy_version(self):
        lib = ("heron", "libz")
        api = ("heron", "api")
        deployments = {
            "d1": dep(packages={lib: "1.0", api: "1.0"})
        }
        releases = {lib: ["1.1", "2.0"], api: []}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        requires = {
            lib: [("1.0", []), ("1.1", []), ("2.0", [])],
            api: [("1.0", [req_rec("libz", "2.0", None)])],
        }
        plan = make_plan(1, 1, deployments, releases, advisories, exposures, requires)
        # api 1.0 requires libz >= 2.0, so 1.1 is not allowed; 2.0 is.
        self.assertEqual(plan, [upgrade("d1", "heron", "libz", "2.0")])


class RequiresSetPhaseTest(unittest.TestCase):
    def test_supporting_upgrade_satisfies_upgraded_package_requirement(self):
        lib = ("heron", "libz")
        helper = ("heron", "helper")
        deployments = {
            "d1": dep(packages={lib: "1.0", helper: "1.0"})
        }
        releases = {lib: ["1.1", "2.0"], helper: ["2.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        requires = {
            lib: [
                ("1.0", []),
                ("1.1", [req_rec("helper", "2.0", None)]),
                ("2.0", [req_rec("helper", "2.0", None)]),
            ],
            helper: [("1.0", []), ("2.0", [])],
        }
        plan = make_plan(1, 2, deployments, releases, advisories, exposures, requires)
        self.assertEqual(
            plan,
            [upgrade("d1", "heron", "helper", "2.0"),
             upgrade("d1", "heron", "libz", "1.1")],
        )

    def test_set_minimal_size_and_older_version_tie(self):
        lib = ("heron", "libz")
        api = ("heron", "api")
        deployments = {"d1": dep(packages={lib: "1.0", api: "1.0"})}
        releases = {lib: ["1.1", "2.0"], api: ["2.0"]}
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        requires = {
            lib: [("1.0", []), ("1.1", []), ("2.0", [])],
            api: [
                ("1.0", [req_rec("libz", None, "1.1")]),
                ("2.0", []),
            ],
        }
        # One slot cannot fit; two slots fit api 2.0.0 + either libz 1.1 or 2.0,
        # and the tie prefers the older libz version 1.1.
        self.assertEqual(
            make_plan(1, 1, deployments, releases, advisories, exposures, requires), []
        )
        self.assertEqual(
            make_plan(1, 2, deployments, releases, advisories, exposures, requires),
            [upgrade("d1", "heron", "api", "2.0"),
             upgrade("d1", "heron", "libz", "1.1")],
        )

    def test_cycle_of_requirements(self):
        a = ("heron", "aa")
        b = ("heron", "bb")
        deployments = {"d1": dep(packages={a: "1.0", b: "1.0"})}
        releases = {a: ["1.1", "2.0"], b: ["2.0"]}
        advisories = {"A": adv("heron", "aa", [rng("1.0", "1.1")], severity=50)}
        exposures = [exp("d1", "A", "heron", "aa", "1.0")]
        requires = {
            a: [
                ("1.0", [req_rec("bb", None, "1.1")]),
                ("1.1", [req_rec("bb", "2.0", None)]),
                ("2.0", [req_rec("bb", "3.0", None)]),
            ],
            b: [
                ("1.0", [req_rec("aa", None, "1.1")]),
                ("2.0", [req_rec("aa", "1.1", None)]),
            ],
        }
        plan = make_plan(1, 2, deployments, releases, advisories, exposures, requires)
        # aa 1.1 needs bb 2.0; bb 2.0 needs aa >= 1.1; bb 1.0 would break at aa 1.1.
        self.assertEqual(
            plan,
            [upgrade("d1", "heron", "aa", "1.1"),
             upgrade("d1", "heron", "bb", "2.0")],
        )

    def test_requires_of_yanked_current_release_are_read(self):
        lib = ("heron", "libz")
        api = ("heron", "api")
        deployments = {"d1": dep(packages={lib: "1.0", api: "2.0"})}
        exposures = [exp("d1", "A", "heron", "libz", "1.0")]
        advisories = {"A": adv("heron", "libz", [rng("1.0", "1.1")], severity=50)}
        requires = {
            lib: [("1.0", []), ("1.1", [])],
            api: [
                ("2.0", [req_rec("libz", None, "1.1")]),
                ("2.1", []),
            ],
        }
        # No live api version: the current (yanked) api 2.0 still requires
        # libz < 1.1, so libz cannot move to 1.1 and no set fits.
        releases = {lib: ["1.1"], api: []}
        self.assertEqual(
            make_plan(1, 2, deployments, releases, advisories, exposures, requires), []
        )
        # With live api 2.1 (no requirements), upgrading both fits.
        releases = {lib: ["1.1"], api: ["2.1"]}
        self.assertEqual(
            make_plan(1, 2, deployments, releases, advisories, exposures, requires),
            [upgrade("d1", "heron", "api", "2.1"),
             upgrade("d1", "heron", "libz", "1.1")],
        )


def requires_full_volume_world(seed=12345):
    ecos = ["plain", "wren", "heron", "crane"]

    def vtext(eco, major, minor, patch=0):
        if eco in ("plain", "wren"):
            return f"{major}.{minor}.{patch}"
        return f"{major}.{minor}"

    pks = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(100)]
    releases = {pk: [vtext(pk[0], 1, m) for m in range(30)] for pk in pks}
    run_pks = pks[:30]
    hub_by_eco = {pks[i][0]: pks[i] for i in range(4)}

    deployments = {}
    for d in range(300):
        packages = {pk: vtext(pk[0], 1, 0) for pk in run_pks}
        deployments[f"d{d:03d}"] = {
            "criticality": (d % 5) + 1,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "frozen": (d % 37 == 0),
            "packages": packages,
        }

    advisories = {}
    adv_by_pk = {pk: [] for pk in pks}
    for a in range(600):
        pk = pks[a % 100]
        eco, name = pk
        aid = f"A{a:03d}"
        advisories[aid] = {
            "ecosystem": eco,
            "package": name,
            "ranges": [{"introduced": vtext(eco, 1, 0),
                        "fixed": vtext(eco, 1, (a % 20) + 2)}],
            "severity": 40 + (a % 6) * 10,
            "exploited_day": 5 if a % 17 == 0 else None,
        }
        adv_by_pk[pk].append(aid)

    day = 7
    exposures = []
    k = 0
    for d in range(300):
        did = f"d{d:03d}"
        for pk in deployments[did]["packages"]:
            eco, name = pk
            aids = adv_by_pk[pk]
            count = 2 if k < 6000 else 1
            for t in range(count):
                aid = aids[(k + t) % len(aids)]
                sev = advisories[aid]["severity"]
                fix_by = day + (7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180)
                exposures.append(exp(did, aid, eco, name, vtext(eco, 1, 0), fix_by=fix_by))
            k += 1

    requires = {}
    for pk in pks:
        eco = pk[0]
        hub = hub_by_eco[eco]
        recs = []
        for text in releases[pk]:
            if pk != hub:
                recs.append((text, [req_rec(hub[1], vtext(eco, 1, 0), None)]))
            else:
                recs.append((text, []))
        requires[pk] = recs
    return day, deployments, releases, advisories, exposures, requires


class RequiresFullVolumeTest(unittest.TestCase):
    def test_full_volume_with_requires_plan(self):
        day, deployments, releases, advisories, exposures, requires = requires_full_volume_world()
        self.assertEqual(len(exposures), 15000)
        plan = make_plan(day, 1000, deployments, releases, advisories, exposures, requires)
        self.assertGreater(len(plan), 0)
        keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))


# ---------------------------------------------------------------------------
# Dense requires world (reviewer's stress world): generator and simulation
# helper. Timing is measured by the reporting command, not asserted in tests.
# ---------------------------------------------------------------------------

from app.versions import parse as _parse_version, ranges_contain as _ranges_contain


def _dense_vtext(eco, j):
    if eco in ("plain", "wren"):
        return f"1.{j}.0"
    if eco == "heron":
        return f"1.{j}"
    return f"1.{j}-1"


def _dense_fix_by(sev, opened):
    off = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
    return opened + off


def dense_world(seed):
    r = random.Random(seed)
    ecos = ["plain", "wren", "heron", "crane"]
    pks = [(ecos[i % 4], f"p{i:02d}") for i in range(100)]
    by_eco = {e: [pk for pk in pks if pk[0] == e] for e in ecos}
    releases = {}
    requires = {}
    for pk in pks:
        eco = pk[0]
        releases[pk] = [_dense_vtext(eco, j) for j in range(30)]
        recs = []
        for j in range(30):
            k = r.randint(1, 3)
            targets = r.sample([q for q in by_eco[eco] if q != pk], k)
            req_list = []
            for tgt in targets:
                intro_idx = max(0, j - r.randint(3, 12))
                intro = None if intro_idx == 0 else _dense_vtext(eco, intro_idx)
                if r.random() < 0.5:
                    fixed = _dense_vtext(eco, min(29, j + r.randint(2, 8)))
                else:
                    fixed = None
                req_list.append({
                    "package": tgt[1],
                    "range": {"introduced": intro, "fixed": fixed},
                })
            recs.append((_dense_vtext(eco, j), req_list))
        requires[pk] = recs
    advisories = {}
    adv_by_pk = {pk: [] for pk in pks}
    sev_choices = [20, 40, 60, 80, 95]
    for a in range(500):
        pk = r.choice(pks)
        eco, name = pk
        aid = f"A{a:03d}"
        advisories[aid] = {
            "ecosystem": eco,
            "package": name,
            "ranges": [{"introduced": None, "fixed": _dense_vtext(eco, r.randint(3, 29))}],
            "severity": r.choice(sev_choices),
            "exploited_day": None,
        }
        adv_by_pk[pk].append(aid)
    state = {}
    for d in range(300):
        did = f"d{d:03d}"
        packages = {}
        for pk in r.sample(pks, 30):
            eco, _name = pk
            packages[pk] = _dense_vtext(eco, r.randint(0, 12))
        state[did] = {
            "criticality": r.randint(1, 5),
            "windows": sorted(r.sample(range(7), 4)),
            "packages": packages,
        }
    return releases, requires, advisories, adv_by_pk, state


class _DenseSim:
    def __init__(self, seed):
        (self.releases, self.requires, self.advisories,
         self.adv_by_pk, self.state) = dense_world(seed)
        self.open_exposures = {}
        self.rescan(0)

    def freeze(self, day):
        deployments = {}
        for did, st in self.state.items():
            deployments[did] = {
                "criticality": st["criticality"],
                "windows": list(st["windows"]),
                "frozen": False,
                "packages": dict(st["packages"]),
            }
        exposures = []
        for (did, aid), opened in self.open_exposures.items():
            adv = self.advisories[aid]
            pk = (adv["ecosystem"], adv["package"])
            exposures.append({
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": pk[0],
                "package": pk[1],
                "version": self.state[did]["packages"][pk],
                "fix_by": _dense_fix_by(adv["severity"], opened),
            })
        exposures.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        return deployments, self.releases, self.advisories, exposures, self.requires

    def rescan(self, day):
        new_open = {}
        for did, st in self.state.items():
            for pk, ver in st["packages"].items():
                eco = pk[0]
                key = _parse_version(eco, ver)
                for aid in self.adv_by_pk[pk]:
                    adv = self.advisories[aid]
                    if _ranges_contain(eco, key, adv["ranges"]):
                        opened = self.open_exposures.get((did, aid), day)
                        new_open[(did, aid)] = opened
        self.open_exposures = new_open

    def apply_plan(self, plan, day):
        for u in plan:
            st = self.state.get(u["deployment_id"])
            pk = (u["ecosystem"], u["package"])
            if st is not None and pk in st["packages"]:
                st["packages"][pk] = u["version"]
        self.rescan(day)


def dense_plan_times(seed, days=15, day16_slots=1000,
                     slots_cycle=(1000,500,200,50), verbose=False):
    """Run the dense world and return [(day, slots, ms, upgrades, exposures)]."""
    sim = _DenseSim(seed)
    rows = []
    for d in range(1, days + 1):
        slots = slots_cycle[(d - 1) % len(slots_cycle)]
        deployments, releases, advisories, exposures, requires = sim.freeze(d)
        started = time.perf_counter()
        plan = make_plan(d, slots, deployments, releases, advisories, exposures, requires)
        ms = (time.perf_counter() - started) * 1000.0
        rows.append((d, slots, round(ms, 1), len(plan), len(exposures)))
        if verbose:
            print(f"seed {seed} day {d} slots {slots} exposures {len(exposures)} "
                  f"plan {len(plan)} time {ms:.1f} ms")
        sim.apply_plan(plan, d)
    if day16_slots is not None:
        d = days + 1
        deployments, releases, advisories, exposures, requires = sim.freeze(d)
        started = time.perf_counter()
        plan = make_plan(d, day16_slots, deployments, releases, advisories, exposures, requires)
        ms = (time.perf_counter() - started) * 1000.0
        rows.append((d, day16_slots, round(ms, 1), len(plan), len(exposures)))
        if verbose:
            print(f"seed {seed} day {d} slots {day16_slots} exposures {len(exposures)} "
                  f"plan {len(plan)} time {ms:.1f} ms")
    return rows


class DenseRequiresTest(unittest.TestCase):
    def test_dense_world_day1_seeds_1_to_3(self):
        for seed in (1, 2, 3):
            sim = _DenseSim(seed)
            deployments, releases, advisories, exposures, requires = sim.freeze(1)
            self.assertGreater(len(exposures), 0)
            plan = make_plan(1, 1000, deployments, releases, advisories, exposures, requires)
            self.assertGreater(len(plan), 0, seed)
            keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan]
            self.assertEqual(keys, sorted(keys), seed)
            self.assertEqual(len(set(keys)), len(keys), seed)


if __name__ == "__main__":
    unittest.main()
