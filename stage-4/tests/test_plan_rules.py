import copy
import heapq
import itertools
import random
import unittest
from bisect import bisect_left, bisect_right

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


# ---------------------------------------------------------------------------
# Stage 2 planner copy, kept in the test only, for the unchanged-output check
# ---------------------------------------------------------------------------

_S2_MISSING = object()


class _S2Pair:
    __slots__ = ("did", "candidates", "used")

    def __init__(self, did, candidates):
        self.did = did
        self.candidates = candidates
        self.used = False


class _S2Group:
    __slots__ = (
        "eco", "pkg", "vidx", "vkey", "vtext", "members",
        "pos_sum", "pos_count", "neg_heap", "taken",
    )

    def __init__(self, eco, pkg, vidx, vkey, vtext):
        self.eco = eco
        self.pkg = pkg
        self.vidx = vidx
        self.vkey = vkey
        self.vtext = vtext
        self.members = []
        self.pos_sum = 0
        self.pos_count = 0
        self.neg_heap = None
        self.taken = False


def _s2_group_top_nonpos(group):
    h = group.neg_heap
    if h is None:
        h = []
        for pair, net in group.members:
            if net <= 0 and not pair.used:
                h.append((-net, pair.did, pair))
        heapq.heapify(h)
        group.neg_heap = h
    while h and h[0][2].used:
        heapq.heappop(h)
    if not h:
        return None
    return h[0][2], -h[0][0]


def _stage2_make_plan(day, slots, deployments, releases, advisories, exposures):
    if slots <= 0 or not exposures:
        return []

    parse_cache = {}

    def parse_key(eco, text):
        cache_key = (eco, text)
        cached = parse_cache.get(cache_key, _S2_MISSING)
        if cached is _S2_MISSING:
            cached = parse(eco, text)
            parse_cache[cache_key] = cached
        return cached

    exposure_groups = {}
    for exp in exposures:
        pk = (exp["ecosystem"], exp["package"])
        key = (exp["deployment_id"], pk)
        bucket = exposure_groups.get(key)
        if bucket is None:
            exposure_groups[key] = [exp]
        else:
            bucket.append(exp)

    advisories_by_pk = {}
    for adv_id, adv in advisories.items():
        pk = (adv["ecosystem"], adv["package"])
        bucket = advisories_by_pk.get(pk)
        if bucket is None:
            advisories_by_pk[pk] = [(adv_id, adv)]
        else:
            bucket.append((adv_id, adv))

    needed_pks = {pk for (_, pk) in exposure_groups}
    package_data = {}

    def get_package_data(pk):
        data = package_data.get(pk)
        if data is not None:
            return data
        eco, pkg = pk
        specs = []
        for text in releases.get(pk, []):
            key = parse_key(eco, text)
            if key is not None:
                specs.append((key, text))
        specs.sort(key=lambda item: item[0])
        keys = [k for k, _ in specs]
        texts = [t for _, t in specs]
        n = len(keys)
        masks = [0] * n
        fresh = [0] * n
        adv_list = advisories_by_pk.get(pk, [])
        adv_index = {}
        adv_base = []
        adv_parsed = []
        for a, (adv_id, adv) in enumerate(adv_list):
            adv_index[adv_id] = a
            severity = adv["severity"]
            exploited_day = adv.get("exploited_day")
            base = severity * (10 if exploited_day is not None and exploited_day <= day else 1)
            adv_base.append(base)
            bit = 1 << a
            parsed_ranges = []
            for rng in adv["ranges"]:
                introduced = rng.get("introduced")
                fixed = rng.get("fixed")
                lo = None if introduced is None else parse_key(eco, introduced)
                hi = None if fixed is None else parse_key(eco, fixed)
                if (introduced is not None and lo is None) or (fixed is not None and hi is None):
                    continue
                parsed_ranges.append((lo, hi))
                start = 0 if lo is None else bisect_left(keys, lo)
                end = n if hi is None else bisect_left(keys, hi)
                for i in range(start, end):
                    if not (masks[i] & bit):
                        masks[i] |= bit
                        fresh[i] += base
            adv_parsed.append(parsed_ranges)
        data = {
            "keys": keys, "texts": texts, "masks": masks, "fresh": fresh,
            "adv_index": adv_index, "adv_base": adv_base,
            "adv_parsed": adv_parsed, "newly_cache": {},
            "group_map": {},
        }
        package_data[pk] = data
        return data

    containing_cache = {}

    def containing_mask(data, kc, cache_key):
        mask = containing_cache.get(cache_key)
        if mask is not None:
            return mask
        mask = 0
        for a, parsed_ranges in enumerate(data["adv_parsed"]):
            for lo, hi in parsed_ranges:
                if (lo is None or kc >= lo) and (hi is None or kc < hi):
                    mask |= 1 << a
                    break
        containing_cache[cache_key] = mask
        return mask

    def newly_base_array(data, containing_c):
        arr = data["newly_cache"].get(containing_c)
        if arr is not None:
            return arr
        masks = data["masks"]
        fresh = data["fresh"]
        adv_base = data["adv_base"]
        arr = []
        append = arr.append
        for mask, total in zip(masks, fresh):
            inter = mask & containing_c
            if not inter:
                append(total)
                continue
            sub = 0
            m = inter
            while m:
                lsb = m & -m
                sub += adv_base[lsb.bit_length() - 1]
                m ^= lsb
            append(total - sub)
        data["newly_cache"][containing_c] = arr
        return arr

    def mark_used(pair):
        pair.used = True
        for group, net in pair.candidates:
            if net > 0:
                group.pos_sum -= net
                group.pos_count -= 1

    heap = []
    uid = 0
    pairs = []
    group_list = []

    for (dep_id, pk), exp_list in exposure_groups.items():
        dep = deployments.get(dep_id)
        if dep is None or dep.get("frozen"):
            continue
        if day % 7 not in dep["windows"]:
            continue
        packages_run = dep.get("packages")
        if not packages_run:
            continue
        current_text = packages_run.get(pk)
        if current_text is None:
            continue
        eco, pkg = pk
        kc = parse_key(eco, current_text)
        if kc is None:
            continue
        data = get_package_data(pk)
        keys = data["keys"]
        nrel = len(keys)
        if nrel == 0:
            continue
        adv_index = data["adv_index"]
        adv_base = data["adv_base"]
        crit = dep["criticality"]
        pair_exps = []
        for exp in exp_list:
            a = adv_index.get(exp["advisory_id"])
            if a is None:
                continue
            overdue_factor = 5 if day > exp["fix_by"] else 1
            weight = crit * adv_base[a] * overdue_factor
            pair_exps.append((1 << a, weight))
        if not pair_exps:
            continue
        start = bisect_right(keys, kc)
        if start >= nrel:
            continue
        containing_c = containing_mask(data, kc, (pk, current_text))
        newly_arr = newly_base_array(data, containing_c)
        masks = data["masks"]
        texts = data["texts"]
        n_exps = len(pair_exps)

        if eco == "plain":
            best_net = None
            best_i = -1
            for i in range(start, nrel):
                mv = masks[i]
                closed_count = 0
                closed_weight = 0
                for bit, w in pair_exps:
                    if not (mv & bit):
                        closed_count += 1
                        closed_weight += w
                if closed_count == 0:
                    continue
                net = closed_weight - crit * newly_arr[i]
                if best_net is None or net > best_net:
                    best_net = net
                    best_i = i
            if best_i >= 0:
                uid += 1
                info = (dep_id, eco, pkg, texts[best_i])
                heap.append((-best_net, "plain", pkg, keys[best_i], dep_id, uid, None, info))
            continue

        group_map = data["group_map"]
        cand_list = []
        for i in range(start, nrel):
            mv = masks[i]
            closed_count = 0
            closed_weight = 0
            for bit, w in pair_exps:
                if not (mv & bit):
                    closed_count += 1
                    closed_weight += w
            if closed_count == 0:
                continue
            net = closed_weight - crit * newly_arr[i]
            g = group_map.get(i)
            if g is None:
                g = _S2Group(eco, pkg, i, keys[i], texts[i])
                group_map[i] = g
                group_list.append(g)
            cand_list.append((g, net))
        if cand_list:
            pair = _S2Pair(dep_id, cand_list)
            pairs.append(pair)
            for g, net in cand_list:
                g.members.append((pair, net))
                if net > 0:
                    g.pos_sum += net
                    g.pos_count += 1

    for g in group_list:
        if g.pos_count > 0:
            value = g.pos_sum
        else:
            top = _s2_group_top_nonpos(g)
            if top is None:
                continue
            value = top[1]
        uid += 1
        heap.append((-value, g.eco, g.pkg, g.vkey, "", uid, g, None))

    heapq.heapify(heap)
    upgrades = []
    used_slots = 0
    while used_slots < slots and heap:
        neg_value, eco, pkg, vkey, _tie, uid, g, info = heapq.heappop(heap)
        if info is not None:
            upgrades.append(info)
            used_slots += 1
            continue
        if g.taken:
            continue
        if g.pos_count > 0:
            current = g.pos_sum
            if current != -neg_value:
                heapq.heappush(heap, (-current, eco, pkg, vkey, "", uid, g, None))
                continue
            chosen = [(p, net) for p, net in g.members if not p.used and net > 0]
            if not chosen:
                continue
        else:
            top = _s2_group_top_nonpos(g)
            if top is None:
                continue
            pair, net = top
            if net != -neg_value:
                heapq.heappush(heap, (-net, eco, pkg, vkey, "", uid, g, None))
                continue
            chosen = [(pair, net)]
        g.taken = True
        used_slots += 1
        for p, _net in chosen:
            if p.used:
                continue
            mark_used(p)
            upgrades.append((p.did, g.eco, g.pkg, g.vtext))

    if used_slots < slots:
        for p in pairs:
            if p.used:
                continue
            best_net = None
            best_g = None
            for g, net in p.candidates:
                if not g.taken:
                    continue
                if best_net is None or net > best_net or (
                    net == best_net and g.vkey < best_g.vkey
                ):
                    best_net = net
                    best_g = g
            if best_g is not None:
                p.used = True
                upgrades.append((p.did, best_g.eco, best_g.pkg, best_g.vtext))
    else:
        for p in pairs:
            if p.used:
                continue
            best_net = None
            best_g = None
            for g, net in p.candidates:
                if not g.taken:
                    continue
                if best_net is None or net > best_net or (
                    net == best_net and g.vkey < best_g.vkey
                ):
                    best_net = net
                    best_g = g
            if best_g is not None and best_net > 0:
                p.used = True
                upgrades.append((p.did, best_g.eco, best_g.pkg, best_g.vtext))

    upgrades.sort(key=lambda item: (item[0], item[1], item[2]))
    return [
        {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": text}
        for did, eco, pkg, text in upgrades
    ]


# ---------------------------------------------------------------------------
# Stage 3: randomized worlds with requirements, brute-force rules 1-4 check
# and the unchanged-output differential against the stage-2 planner
# ---------------------------------------------------------------------------

DEP_POOLS = {
    "plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0"],
    "wren": ["1.0.0-alpha", "1.0.0", "1.1.0", "2.0.0"],
    "heron": ["1.0.dev0", "1.0", "1.1", "2.0"],
    "crane": ["1.0~rc1", "1.0", "1.1", "2.0"],
}

ECO_PAIRS = [
    ("plain", "wren"), ("plain", "heron"), ("plain", "crane"),
    ("wren", "heron"), ("wren", "crane"), ("heron", "crane"),
]


def dep_valid_range(r, eco, pool):
    for _ in range(20):
        intro = None if r.random() < 0.4 else r.choice(pool)
        fixed = None if r.random() < 0.3 else r.choice(pool)
        if intro is None or fixed is None or parse(eco, intro) < parse(eco, fixed):
            return {"introduced": intro, "fixed": fixed}
    return {"introduced": None, "fixed": None}


def dependency_world(seed):
    r = random.Random(seed * 7919 + 13)
    eco_a, eco_b = ECO_PAIRS[seed % len(ECO_PAIRS)]
    pks = [(eco_a, "a0"), (eco_a, "a1"), (eco_b, "b0"), (eco_b, "b1")]
    universe = {}
    releases = {}
    for pk in pks:
        eco = pk[0]
        pool = DEP_POOLS[eco]
        universe[pk] = list(pool)
        live_count = r.randint(1, 3)
        live_idx = sorted(r.sample(range(len(pool)), live_count))
        releases[pk] = [pool[i] for i in live_idx]
    day = r.randint(0, 10)

    advisories = {}
    aids_by_pk = {pk: [] for pk in pks}
    aidn = 0
    for pk in pks:
        eco = pk[0]
        pool = DEP_POOLS[eco]
        for _ in range(r.randint(1, 2)):
            ranges = [dep_valid_range(r, eco, pool) for _ in range(r.randint(1, 2))]
            aid = f"A{aidn}"
            aidn += 1
            exploited = None if r.random() < 0.6 else r.randint(0, day + 2)
            advisories[aid] = {
                "ecosystem": eco,
                "package": pk[1],
                "ranges": ranges,
                "severity": r.randint(0, 100),
                "exploited_day": exploited,
            }
            aids_by_pk[pk].append(aid)

    deployments = {}
    exposures = []
    for d in range(r.randint(2, 3)):
        did = f"d{d}"
        chosen = r.sample(pks, r.randint(1, 3))
        packages = {}
        for pk in chosen:
            eco = pk[0]
            pool = DEP_POOLS[eco]
            idx = r.choice([0, 0, 1, 1, 2])
            packages[pk] = pool[idx]
            cur_key = parse(eco, packages[pk])
            for aid in aids_by_pk[pk]:
                adv = advisories[aid]
                if ranges_contain(eco, cur_key, adv["ranges"]):
                    opened = r.randint(0, day)
                    sev = adv["severity"]
                    off = 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180
                    exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pk[1],
                        "version": packages[pk],
                        "fix_by": opened + off,
                    })
        deployments[did] = {
            "criticality": r.randint(1, 5),
            "windows": sorted(r.sample(range(7), r.randint(1, 7))),
            "frozen": r.random() < 0.15,
            "packages": packages,
        }

    requires = {}
    for pk in pks:
        eco = pk[0]
        others = [q for q in pks if q[0] == eco and q != pk]
        recs = []
        for vtext in universe[pk]:
            req_list = []
            for q in others:
                if r.random() < 0.5:
                    req_list.append({
                        "package": q[1],
                        "range": dep_valid_range(r, eco, DEP_POOLS[eco]),
                    })
            if r.random() < 0.12:
                req_list.append({
                    "package": "ghost",
                    "range": dep_valid_range(r, eco, DEP_POOLS[eco]),
                })
            recs.append((vtext, req_list))
        requires[pk] = recs
    return day, deployments, releases, advisories, exposures, requires


def dep_req_lookup(requires):
    out = {}
    for pk, recs in (requires or {}).items():
        eco = pk[0]
        mp = {}
        for vtext, reqs in recs or []:
            k = parse(eco, vtext)
            if k is None:
                continue
            lst = mp.setdefault(k, [])
            for rq in reqs:
                rng = rq["range"]
                intro = rng.get("introduced")
                fixed = rng.get("fixed")
                lo = None if intro is None else parse(eco, intro)
                hi = None if fixed is None else parse(eco, fixed)
                ok = not (
                    (intro is not None and lo is None)
                    or (fixed is not None and hi is None)
                )
                lst.append(((eco, rq["package"]), lo, hi, ok))
        out[pk] = mp
    return out


def dep_holds(lo, hi, key, ok):
    if not ok:
        return False
    if lo is not None and key < lo:
        return False
    if hi is not None and not (key < hi):
        return False
    return True


def dep_rule3_ok(dep, U, cur_keys, reqmap):
    post = {}
    for pk in cur_keys:
        post[pk] = U[pk][0] if pk in U else cur_keys[pk]
    upgraded = list(U)
    for up in upgraded:
        uk = post[up]
        for tgt, lo, hi, ok in reqmap.get(up, {}).get(uk, []):
            if not ok or tgt not in post:
                return False
            if not dep_holds(lo, hi, post[tgt], ok):
                return False
    for up in upgraded:
        uk = post[up]
        for P in cur_keys:
            for tgt, lo, hi, ok in reqmap.get(P, {}).get(post[P], []):
                if tgt != up:
                    continue
                if not dep_holds(lo, hi, uk, ok):
                    return False
    return True


def brute_check_dep(day, slots, deployments, releases, advisories, exposures,
                    requires, plan):
    reqmap = dep_req_lookup(requires)
    keys = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in plan]
    if keys != sorted(keys) or len(keys) != len(set(keys)):
        return "shape/order"
    U_by_dep = {}
    plan_groups = set()
    used = 0
    for u in plan:
        did = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        if did not in deployments:
            return ("unknown dep", u)
        dep = deployments[did]
        if dep["frozen"] or day % 7 not in dep["windows"]:
            return ("frozen/window", u)
        pk = (eco, pkg)
        if pk not in dep["packages"]:
            return ("not run", u)
        cur = parse(eco, dep["packages"][pk])
        vk = parse(eco, u["version"])
        if vk is None or not (vk > cur):
            return ("not newer", u)
        if u["version"] not in releases.get(pk, []):
            return ("not live release text", u)
        U_by_dep.setdefault(did, {})[pk] = (vk, u["version"])
        if eco == "plain":
            used += 1
        else:
            plan_groups.add((pk, vk))
    used += len(plan_groups)
    if used > slots:
        return ("slots exceeded", used, slots)
    for did, dep in deployments.items():
        cur_keys = {}
        for pk, vt in dep["packages"].items():
            k = parse(pk[0], vt)
            if k is not None:
                cur_keys[pk] = k
        U = U_by_dep.get(did, {})
        if not dep_rule3_ok(dep, U, cur_keys, reqmap):
            return ("rule3", did, U)

    if used < slots:
        for did, dep in deployments.items():
            if dep["frozen"] or day % 7 not in dep["windows"]:
                continue
            cur_keys = {}
            for pk, vt in dep["packages"].items():
                k = parse(pk[0], vt)
                if k is not None:
                    cur_keys[pk] = k
            U = U_by_dep.get(did, {})
            dep_exps = [e for e in exposures if e["deployment_id"] == did]
            free = [pk for pk in cur_keys if pk not in U]
            options = []
            for pk in free:
                eco = pk[0]
                opts = [None]
                cur = cur_keys[pk]
                for vt in releases.get(pk, []):
                    vk = parse(eco, vt)
                    if vk is not None and vk > cur:
                        opts.append((vk, vt))
                options.append((pk, opts))
            if not options:
                continue
            for combo in itertools.product(*[opts for _pk, opts in options]):
                S = {}
                for (pk, _opts), choice in zip(options, combo):
                    if choice is not None:
                        S[pk] = choice
                if not S:
                    continue
                total_slots = used
                for pk, (vk, _vt) in S.items():
                    if pk[0] == "plain":
                        total_slots += 1
                    elif (pk, vk) not in plan_groups:
                        total_slots += 1
                if total_slots > slots:
                    continue
                Utot = dict(U)
                Utot.update(S)
                if not dep_rule3_ok(dep, Utot, cur_keys, reqmap):
                    continue
                closes = False
                for e in dep_exps:
                    pk = (e["ecosystem"], e["package"])
                    if pk not in cur_keys:
                        continue
                    adv = advisories.get(e["advisory_id"])
                    if adv is None:
                        continue
                    eco = pk[0]
                    post1 = U[pk][0] if pk in U else cur_keys[pk]
                    post2 = Utot[pk][0] if pk in Utot else cur_keys[pk]
                    in1 = ranges_contain(eco, post1, adv["ranges"])
                    in2 = ranges_contain(eco, post2, adv["ranges"])
                    if in1 and not in2:
                        closes = True
                        break
                if closes:
                    return ("rule4", did, S, U)
    return None


class Stage3RulesTest(unittest.TestCase):
    def test_requires_bruteforce_2000_worlds(self):
        slots_cycle = [0, 1, 2, 3, 4, 5, 8, 12]
        nonempty = 0
        multi_upgrade_sets = 0
        for seed in range(2000):
            day, dep, rel, adv, exp, req = dependency_world(seed)
            slots = slots_cycle[seed % len(slots_cycle)]
            dep_before = copy.deepcopy(dep)
            rel_before = copy.deepcopy(rel)
            adv_before = copy.deepcopy(adv)
            exp_before = copy.deepcopy(exp)
            req_before = copy.deepcopy(req)
            plan = make_plan(day, slots, dep, rel, adv, exp, req)
            self.assertEqual(dep, dep_before, seed)
            self.assertEqual(rel, rel_before, seed)
            self.assertEqual(adv, adv_before, seed)
            self.assertEqual(exp, exp_before, seed)
            self.assertEqual(req, req_before, seed)
            res = brute_check_dep(day, slots, dep, rel, adv, exp, req, plan)
            self.assertIsNone(
                res, f"seed {seed}, slots {slots}: {res}; plan={plan}"
            )
            if plan:
                nonempty += 1
            by_dep = {}
            for u in plan:
                by_dep.setdefault(u["deployment_id"], 0)
                by_dep[u["deployment_id"]] += 1
            if any(v >= 2 for v in by_dep.values()):
                multi_upgrade_sets += 1
        self.assertGreater(nonempty, 100)
        self.assertGreater(multi_upgrade_sets, 10)

    def test_differential_no_requires_2000_worlds(self):
        slots_cycle = [0, 1, 2, 3, 5, 10, 100]
        nonempty = 0
        for seed in range(2000):
            day, dep, rel, adv, exp = random_world(seed)
            slots = slots_cycle[seed % len(slots_cycle)]
            expected = _stage2_make_plan(day, slots, dep, rel, adv, exp)
            got = make_plan(day, slots, dep, rel, adv, exp)
            self.assertEqual(got, expected, f"seed {seed}, slots {slots}")
            if seed % 5 == 0:
                empty_req = {pk: [(v, []) for v in vs] for pk, vs in rel.items()}
                got2 = make_plan(day, slots, dep, rel, adv, exp, empty_req)
                self.assertEqual(got2, expected, f"seed {seed} empty requires")
                got3 = make_plan(day, slots, dep, rel, adv, exp, {})
                self.assertEqual(got3, expected, f"seed {seed} empty dict")
            if expected:
                nonempty += 1
        self.assertGreater(nonempty, 500)


if __name__ == "__main__":
    unittest.main()
