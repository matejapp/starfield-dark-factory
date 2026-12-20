import copy
import random
import unittest

from app.planner import make_plan
from app.versions import parse, ranges_contain

ECOSYSTEMS = ["plain", "wren", "heron", "crane"]

BASE_POOLS = {
    "plain": ["0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.10.0", "2.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1",
             "1.0.0", "1.0.10", "1.1.0", "2.0.0"],
    "heron": ["0.9", "1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0",
              "1.0.post1", "1.1", "2.0", "1!0.1"],
    "crane": ["0.9", "1.0~rc1", "1.0", "1.0-1", "1.0.1", "1.1", "1.2-3",
              "2.0", "1:0.1"],
}

VARIANTS = {
    ("plain", "1.0.0"): "1.0.0",
    ("wren", "1.0.0"): "1.0.0+alt.1",
    ("wren", "1.1.0"): "1.1.0+build.2",
    ("heron", "1.0"): "0!1.0",
    ("heron", "2.0"): "2.0.0",
    ("crane", "1.0"): "1.0-0",
    ("crane", "2.0"): "0:2.0",
}


def random_world(seed):
    r = random.Random(seed)

    num_packages = r.randint(4, 6)
    pks = []
    for i in range(num_packages):
        eco = ECOSYSTEMS[i % 4]
        pks.append((eco, f"p{num_packages}_{i}"))

    all_texts = {}
    for pk in pks:
        eco = pk[0]
        texts = []
        for base in BASE_POOLS[eco]:
            texts.append(base)
            var = VARIANTS.get((eco, base))
            if var is not None and var != base:
                texts.append(var)
        all_texts[pk] = texts

    # Releases: only non-yanked, unique version keys, any order.
    releases = {}
    for pk in pks:
        eco = pk[0]
        pool = BASE_POOLS[eco]
        count = r.randint(2, min(5, len(pool)))
        chosen = sorted(r.sample(range(len(pool)), count))
        texts = []
        for idx in chosen:
            base = pool[idx]
            var = VARIANTS.get((eco, base))
            texts.append(var if (var is not None and r.random() < 0.4) else base)
        r.shuffle(texts)
        releases[pk] = texts

    day = r.randint(0, 20)

    deployments = {}
    num_deps = r.randint(4, 7)
    for d in range(num_deps):
        did = f"d{d}"
        packages = {}
        chosen_pks = r.sample(pks, r.randint(1, min(3, len(pks))))
        for pk in chosen_pks:
            eco = pk[0]
            base = r.choice(BASE_POOLS[eco])
            var = VARIANTS.get((eco, base))
            packages[pk] = var if (var is not None and r.random() < 0.4) else base
        deployments[did] = {
            "criticality": r.randint(1, 5),
            "windows": sorted(r.sample(range(7), r.randint(1, 7))),
            "frozen": r.random() < 0.15,
            "packages": packages,
        }

    advisories = {}
    advisories_by_pk = {pk: [] for pk in pks}
    aid_num = 0
    for pk in pks:
        eco = pk[0]
        texts = all_texts[pk]
        for _ in range(r.randint(1, 2)):
            ranges = []
            for _ in range(r.randint(1, 3)):
                for _attempt in range(30):
                    intro = None if r.random() < 0.25 else r.choice(texts)
                    fixed = None if r.random() < 0.25 else r.choice(texts)
                    if intro is None or fixed is None:
                        ranges.append({"introduced": intro, "fixed": fixed})
                        break
                    if parse(eco, intro) < parse(eco, fixed):
                        ranges.append({"introduced": intro, "fixed": fixed})
                        break
                else:
                    ranges.append({"introduced": None, "fixed": None})
            aid = f"A{aid_num}"
            aid_num += 1
            exploited_day = None if r.random() < 0.55 else r.randint(0, day + 3)
            advisories[aid] = {
                "ecosystem": eco,
                "package": pk[1],
                "ranges": ranges,
                "severity": r.randint(0, 100),
                "exploited_day": exploited_day,
            }
            advisories_by_pk[pk].append(aid)

    exposures = []
    for did, dep in deployments.items():
        for pk, cur_text in dep["packages"].items():
            eco, pkg = pk
            cur_key = parse(eco, cur_text)
            for aid in advisories_by_pk[pk]:
                adv = advisories[aid]
                if ranges_contain(eco, cur_key, adv["ranges"]):
                    opened = r.randint(0, day)
                    sev = adv["severity"]
                    offset = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                    exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": cur_text,
                        "fix_by": opened + offset,
                    })

    return day, deployments, releases, advisories, exposures


def exposure_weight(dep, adv, exp, day):
    factor = 1
    if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
        factor *= 10
    if day > exp["fix_by"]:
        factor *= 5
    return dep["criticality"] * adv["severity"] * factor


def net_value(pk, dep, current_key, vkey, pair_exps, advisories, advisories_by_pk, day):
    eco = pk[0]
    closed = 0
    for exp in pair_exps:
        adv = advisories[exp["advisory_id"]]
        if not ranges_contain(eco, vkey, adv["ranges"]):
            closed += exposure_weight(dep, adv, exp, day)
    fresh = 0
    for aid in advisories_by_pk[pk]:
        adv = advisories[aid]
        if ranges_contain(eco, vkey, adv["ranges"]) and not ranges_contain(
            eco, current_key, adv["ranges"]
        ):
            factor = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
            fresh += dep["criticality"] * adv["severity"] * factor
    return closed - fresh


def count_slots(plan):
    used = 0
    groups = set()
    for u in plan:
        if u["ecosystem"] == "plain":
            used += 1
        else:
            groups.add((u["ecosystem"], u["package"], parse(u["ecosystem"], u["version"])))
    return used + len(groups)


class PlanRulesPropertyTest(unittest.TestCase):
    def check_world(self, seed, slots):
        day, deployments, releases, advisories, exposures = random_world(seed)
        dep_before = copy.deepcopy(deployments)
        rel_before = copy.deepcopy(releases)
        adv_before = copy.deepcopy(advisories)
        exp_before = copy.deepcopy(exposures)

        plan = make_plan(day, slots, deployments, releases, advisories, exposures)

        # Inputs unchanged.
        self.assertEqual(deployments, dep_before, seed)
        self.assertEqual(releases, rel_before, seed)
        self.assertEqual(advisories, adv_before, seed)
        self.assertEqual(exposures, exp_before, seed)

        # Shape, sorted order, one upgrade per (deployment, package).
        keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan]
        self.assertEqual(keys, sorted(keys), seed)
        self.assertEqual(len(keys), len(set(keys)), seed)
        for u in plan:
            self.assertEqual(
                set(u.keys()), {"deployment_id", "ecosystem", "package", "version"}, seed
            )

        used_slots = count_slots(plan)
        self.assertLessEqual(used_slots, slots, seed)

        upgraded_pairs = set()
        planned_versions_by_pk = {}
        for u in plan:
            did = u["deployment_id"]
            eco = u["ecosystem"]
            pkg = u["package"]
            pk = (eco, pkg)
            upgraded_pairs.add((did, eco, pkg))
            if eco != "plain":
                planned_versions_by_pk.setdefault(pk, set()).add(parse(eco, u["version"]))

            dep = deployments[did]
            # Frozen and windows.
            self.assertFalse(dep["frozen"], (seed, did))
            self.assertIn(day % 7, dep["windows"], (seed, did))
            self.assertIn(pk, dep["packages"], (seed, did, pk))

            cur_text = dep["packages"][pk]
            cur_key = parse(eco, cur_text)
            out_key = parse(eco, u["version"])
            self.assertIsNotNone(out_key, (seed, u))

            # Newer, non-yanked (present in releases), exact released text.
            self.assertGreater(out_key, cur_key, (seed, u))
            self.assertIn(u["version"], releases.get(pk, []), (seed, u))

            # The upgrade closes at least one open exposure on this pair.
            pair_exps = [
                e for e in exposures
                if e["deployment_id"] == did
                and (e["ecosystem"], e["package"]) == pk
            ]
            closes_some = any(
                not ranges_contain(eco, out_key, advisories[e["advisory_id"]]["ranges"])
                for e in pair_exps
            )
            self.assertTrue(closes_some, (seed, u))

        # Rule 4: with slots left, no further allowed upgrade could close an exposure.
        if used_slots < slots:
            for did, dep in deployments.items():
                if dep["frozen"] or day % 7 not in dep["windows"]:
                    continue
                for pk, cur_text in dep["packages"].items():
                    if (did, pk[0], pk[1]) in upgraded_pairs:
                        continue
                    eco = pk[0]
                    cur_key = parse(eco, cur_text)
                    pair_exps = [
                        e for e in exposures
                        if e["deployment_id"] == did
                        and (e["ecosystem"], e["package"]) == pk
                    ]
                    if not pair_exps:
                        continue
                    for vtext in releases.get(pk, []):
                        vkey = parse(eco, vtext)
                        if vkey is None or not (vkey > cur_key):
                            continue
                        closes_some = any(
                            not ranges_contain(eco, vkey, advisories[e["advisory_id"]]["ranges"])
                            for e in pair_exps
                        )
                        self.assertFalse(
                            closes_some,
                            f"seed {seed}, did {did}, pk {pk}, v {vtext}, slots {slots}",
                        )

        # E14 step 5: when slots are full, an unupgraded non-plain pair must not
        # have a positive-net candidate whose version group is already in the plan.
        if used_slots == slots and slots > 0:
            advisories_by_pk = {}
            for aid, adv in advisories.items():
                advisories_by_pk.setdefault((adv["ecosystem"], adv["package"]), []).append(aid)
            for did, dep in deployments.items():
                if dep["frozen"] or day % 7 not in dep["windows"]:
                    continue
                for pk, cur_text in dep["packages"].items():
                    eco, pkg = pk
                    if eco == "plain" or (did, eco, pkg) in upgraded_pairs:
                        continue
                    planned = planned_versions_by_pk.get(pk)
                    if not planned:
                        continue
                    cur_key = parse(eco, cur_text)
                    pair_exps = [
                        e for e in exposures
                        if e["deployment_id"] == did
                        and (e["ecosystem"], e["package"]) == pk
                    ]
                    if not pair_exps:
                        continue
                    for vtext in releases.get(pk, []):
                        vkey = parse(eco, vtext)
                        if vkey is None or not (vkey > cur_key) or vkey not in planned:
                            continue
                        closes_some = any(
                            not ranges_contain(eco, vkey, advisories[e["advisory_id"]]["ranges"])
                            for e in pair_exps
                        )
                        if not closes_some:
                            continue
                        net = net_value(
                            pk, dep, cur_key, vkey, pair_exps, advisories,
                            advisories_by_pk, day
                        )
                        self.assertLessEqual(
                            net, 0,
                            f"free rider left behind: seed {seed}, did {did}, pk {pk}, v {vtext}",
                        )

    def test_random_worlds(self):
        slots_cycle = [0, 1, 2, 3, 5, 10, 100]
        total_exposures = 0
        total_upgrades = 0
        for seed in range(40):
            day, deployments, releases, advisories, exposures = random_world(seed)
            total_exposures += len(exposures)
            slots = slots_cycle[seed % len(slots_cycle)]
            plan = make_plan(day, slots, deployments, releases, advisories, exposures)
            total_upgrades += len(plan)
            self.check_world(seed, slots)
        self.assertGreater(total_exposures, 0)
        self.assertGreater(total_upgrades, 0)

    def test_zero_slots_returns_empty(self):
        for seed in range(5):
            day, deployments, releases, advisories, exposures = random_world(seed)
            self.assertEqual(
                make_plan(day, 0, deployments, releases, advisories, exposures), []
            )


if __name__ == "__main__":
    unittest.main()
