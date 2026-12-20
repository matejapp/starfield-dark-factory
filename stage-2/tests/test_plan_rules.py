"""Property tests for app.planner.make_plan (spec rules 3 and 4, plus the D9 contract).

Seeded random small worlds. For every world the plan is checked against:
  * rule 3 (windows, packages run, newer released versions, one per pair, <= slots),
  * rule 4 (no empty slot while a further closing upgrade is allowed),
  * the output order (deployment_id, then package),
  * the D9 contract (best version per pair, top `slots` pairs by net value),
  * the one-day net value: >= the section 14 reference, == the optimum over all legal plans.
The suite skips while app/planner.py does not exist.
"""

import copy
import itertools
import random
import unittest

from app import versions as V

try:
    from app.planner import make_plan
except ImportError:  # planner not merged yet
    make_plan = None

POOL = ["0.9.0", "1.0.0", "1.2.0", "1.9.0", "1.10.0", "1.10.1", "2.0.0", "10.0.0"]
PACKAGES = ["libz", "net", "ssl"]
SEVERITIES = [0, 20, 39, 40, 69, 70, 89, 90, 100, 55, 75]
SLOTS = [0, 1, 2, 3, 4, 7, 50]


def vt(text):
    return V.parse_version(text)


def inside(version_text, adv):
    return V.in_any_range(vt(version_text), adv["ranges"])


def fix_offset(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(day, criticality, adv, fix_by):
    w = criticality * adv["severity"]
    if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


# ------------------------------------------------------------------ worlds
def make_world(seed):
    rnd = random.Random(seed)
    day = rnd.randint(0, 40)
    slots = rnd.choice(SLOTS)
    packages = rnd.sample(PACKAGES, rnd.randint(1, len(PACKAGES)))
    releases = {}
    for p in packages:
        k = rnd.randint(1, len(POOL))
        releases[p] = rnd.sample(POOL, k)
        rnd.shuffle(releases[p])
    deployments = {}
    for i in range(rnd.randint(1, 5)):
        windows = rnd.sample(range(7), rnd.randint(1, 4))
        if rnd.random() < 0.75 and day % 7 not in windows:
            windows.append(day % 7)
        runs = {}
        for p in rnd.sample(packages, rnd.randint(0, len(packages))):
            runs[p] = rnd.choice(releases[p])
        deployments["d%d" % i] = {
            "criticality": rnd.randint(1, 5),
            "windows": sorted(windows),
            "packages": runs,
        }
    advisories = {}
    for i in range(rnd.randint(0, 6)):
        ranges = []
        for _ in range(rnd.randint(1, 3)):
            lo = rnd.choice(POOL + [None])
            hi = rnd.choice(POOL + [None])
            if lo is not None and hi is not None:
                if vt(lo) == vt(hi):
                    hi = None
                elif vt(lo) > vt(hi):
                    lo, hi = hi, lo
            ranges.append({"introduced": lo, "fixed": hi})
        advisories["A%d" % i] = {
            "package": rnd.choice(packages),
            "ranges": ranges,
            "severity": rnd.choice(SEVERITIES),
            "exploited_day": rnd.choice([None, None, rnd.randint(0, day + 5)]),
        }
    exposures = []
    for dep_id in sorted(deployments):
        d = deployments[dep_id]
        for adv_id in sorted(advisories):
            adv = advisories[adv_id]
            ver = d["packages"].get(adv["package"])
            if ver is not None and inside(ver, adv):
                opened = rnd.randint(max(0, day - 120), day)
                exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "package": adv["package"],
                    "version": ver,
                    "fix_by": opened + fix_offset(adv["severity"]),
                })
    return day, slots, deployments, releases, advisories, exposures


# ---------------------------------------------------------------- reference
def pairs_with_candidates(day, deployments, releases, advisories, exposures):
    """{(dep, pkg): {version: net value}} for pairs in a window with a closing newer version."""
    by_pair = {}
    for e in exposures:
        by_pair.setdefault((e["deployment_id"], e["package"]), []).append(e)
    out = {}
    for (dep_id, pkg), exps in by_pair.items():
        dep = deployments[dep_id]
        if day % 7 not in dep["windows"]:
            continue
        cur = dep["packages"][pkg]
        cands = {}
        for v in releases.get(pkg, []):
            if not vt(v) > vt(cur):
                continue
            closed = 0
            closes_any = False
            for e in exps:
                adv = advisories[e["advisory_id"]]
                if not inside(v, adv):
                    closes_any = True
                    closed += weight(day, dep["criticality"], adv, e["fix_by"])
            if not closes_any:
                continue
            opened = 0
            for adv in advisories.values():
                if adv["package"] == pkg and inside(v, adv) and not inside(cur, adv):
                    opened += weight(day, dep["criticality"], adv, day + fix_offset(adv["severity"]))
            cands[v] = closed - opened
        if cands:
            out[(dep_id, pkg)] = cands
    return out


def d9_plan(day, slots, deployments, releases, advisories, exposures):
    pairs = pairs_with_candidates(day, deployments, releases, advisories, exposures)
    best = {}
    for pair, cands in pairs.items():
        top = max(cands.values())
        v = min((v for v, n in cands.items() if n == top), key=vt)
        best[pair] = (top, v)
    order = sorted(best, key=lambda p: (-best[p][0], p[0], p[1]))[:slots]
    return sorted(
        ({"deployment_id": p[0], "package": p[1], "version": best[p][1]} for p in order),
        key=lambda u: (u["deployment_id"], u["package"]),
    )


def policy14_plan(day, slots, deployments, releases, advisories, exposures):
    """Section 14 starting policy."""
    items = []
    for e in exposures:
        dep = deployments[e["deployment_id"]]
        if day % 7 not in dep["windows"]:
            continue
        adv = advisories[e["advisory_id"]]
        cur = vt(e["version"])
        closers = sorted(
            (v for v in releases.get(e["package"], []) if vt(v) > cur and not inside(v, adv)), key=vt
        )
        if not closers:
            continue
        w = weight(day, dep["criticality"], adv, e["fix_by"])
        items.append((-w, e["deployment_id"], e["advisory_id"], e["package"], closers[0]))
    items.sort()
    plan, seen = [], set()
    for _, dep_id, _, pkg, v in items:
        if len(plan) >= slots:
            break
        if (dep_id, pkg) in seen:
            continue
        seen.add((dep_id, pkg))
        plan.append({"deployment_id": dep_id, "package": pkg, "version": v})
    return plan


def net_of(plan, day, deployments, releases, advisories, exposures):
    pairs = pairs_with_candidates(day, deployments, releases, advisories, exposures)
    return sum(pairs[(u["deployment_id"], u["package"])][u["version"]] for u in plan)


def optimum(day, slots, deployments, releases, advisories, exposures):
    """Best total net over every legal plan of the size rule 4 forces (exhaustive)."""
    pairs = pairs_with_candidates(day, deployments, releases, advisories, exposures)
    keys = sorted(pairs)
    size = min(slots, len(keys))
    best_per_pair = {k: max(pairs[k].values()) for k in keys}  # versions of different pairs are independent
    best = None
    for chosen in itertools.combinations(keys, size):
        total = sum(best_per_pair[k] for k in chosen)
        if best is None or total > best:
            best = total
    return best if best is not None else 0


# ------------------------------------------------------------------- checks
def check_rules(test, day, slots, deployments, releases, advisories, exposures, plan):
    test.assertIsInstance(plan, list)
    test.assertLessEqual(len(plan), slots, "more upgrades than slots")
    seen = set()
    for u in plan:
        test.assertIsInstance(u, dict)
        test.assertEqual(set(u), {"deployment_id", "package", "version"}, u)
        dep = deployments.get(u["deployment_id"])
        test.assertIsNotNone(dep, "unknown deployment %r" % (u,))
        test.assertIn(day % 7, dep["windows"], "deployment outside its window: %r" % (u,))
        test.assertIn(u["package"], dep["packages"], "package not run: %r" % (u,))
        test.assertIn(u["version"], releases.get(u["package"], []), "unreleased version: %r" % (u,))
        test.assertGreater(vt(u["version"]), vt(dep["packages"][u["package"]]), "not newer: %r" % (u,))
        key = (u["deployment_id"], u["package"])
        test.assertNotIn(key, seen, "two upgrades for %r" % (key,))
        seen.add(key)
    test.assertEqual(
        plan, sorted(plan, key=lambda u: (u["deployment_id"], u["package"])), "output is not sorted"
    )
    if len(plan) < slots:
        # rule 4: no further allowed upgrade may close an open exposure
        for e in exposures:
            key = (e["deployment_id"], e["package"])
            if key in seen:
                continue
            dep = deployments[e["deployment_id"]]
            if day % 7 not in dep["windows"]:
                continue
            adv = advisories[e["advisory_id"]]
            for v in releases.get(e["package"], []):
                if vt(v) > vt(e["version"]) and not inside(v, adv):
                    test.fail(
                        "slot left empty (%d of %d) while %r could go to %s and close %s"
                        % (len(plan), slots, key, v, e["advisory_id"])
                    )


@unittest.skipUnless(make_plan is not None, "app/planner.py is not available yet")
class PlanRulesTest(unittest.TestCase):
    def run_world(self, world):
        day, slots, deployments, releases, advisories, exposures = world
        before = copy.deepcopy(world)
        plan = make_plan(day, slots, deployments, releases, advisories, exposures)
        self.assertEqual(world, before, "make_plan changed its inputs")
        return plan

    def full_check(self, world):
        day, slots, deployments, releases, advisories, exposures = world
        plan = self.run_world(world)
        check_rules(self, *world, plan)
        # D9 contract, exactly
        self.assertEqual(plan, d9_plan(*world), "plan differs from the D9 contract")
        # one-day net value
        mine = net_of(plan, day, deployments, releases, advisories, exposures)
        ref = net_of(policy14_plan(*world), day, deployments, releases, advisories, exposures)
        self.assertGreaterEqual(mine, ref, "plan is worse than the section 14 policy")
        self.assertEqual(mine, optimum(*world), "plan is not the optimum")

    def test_random_worlds(self):
        for seed in range(400):
            world = make_world(seed)
            with self.subTest(seed=seed):
                self.full_check(world)

    def test_numeric_version_order(self):
        # 1.10.0 is newer than 1.9.0, and 1.9.0 lies inside the range ending at 1.10.0
        deployments = {"d1": {"criticality": 2, "windows": [0], "packages": {"libz": "1.2.0"}}}
        releases = {"libz": ["1.2.0", "1.9.0", "1.10.0"]}
        advisories = {"A1": {"package": "libz", "ranges": [{"introduced": None, "fixed": "1.10.0"}],
                             "severity": 50, "exploited_day": None}}
        exposures = [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                      "version": "1.2.0", "fix_by": 100}]
        plan = self.run_world((7, 3, deployments, releases, advisories, exposures))
        self.assertEqual(plan, [{"deployment_id": "d1", "package": "libz", "version": "1.10.0"}])

    def test_zero_slots_and_closed_window(self):
        deployments = {"d1": {"criticality": 2, "windows": [3], "packages": {"libz": "1.0.0"}}}
        releases = {"libz": ["1.0.0", "2.0.0"]}
        advisories = {"A1": {"package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                             "severity": 90, "exploited_day": 1}}
        exposures = [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                      "version": "1.0.0", "fix_by": 10}]
        self.assertEqual(self.run_world((3, 0, deployments, releases, advisories, exposures)), [])
        self.assertEqual(self.run_world((4, 5, deployments, releases, advisories, exposures)), [])
        self.assertEqual(
            self.run_world((3, 5, deployments, releases, advisories, exposures)),
            [{"deployment_id": "d1", "package": "libz", "version": "2.0.0"}],
        )

    def test_no_exposures(self):
        deployments = {"d1": {"criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6], "packages": {"libz": "1.0.0"}}}
        self.assertEqual(self.run_world((5, 10, deployments, {"libz": ["1.0.0", "2.0.0"]}, {}, [])), [])


class ReferenceSelfTest(unittest.TestCase):
    """The reference code of this file must itself satisfy the rules it checks."""

    def test_reference_obeys_rules(self):
        for seed in range(150):
            world = make_world(seed)
            with self.subTest(seed=seed):
                check_rules(self, *world, d9_plan(*world))
                self.assertEqual(net_of(d9_plan(*world), world[0], *world[2:]), optimum(*world))
                self.assertGreaterEqual(
                    net_of(d9_plan(*world), world[0], *world[2:]),
                    net_of(policy14_plan(*world), world[0], *world[2:]),
                )


if __name__ == "__main__":
    unittest.main()
