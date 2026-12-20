"""Planner for stage 2 (decision E14).

make_plan(day, slots, deployments, releases, advisories, exposures) -> list
returns the upgrades for a plan on ``day``, sorted by deployment_id then
ecosystem then package.

The function is pure: it reads its arguments and changes nothing.
"""

import heapq
from bisect import bisect_left, bisect_right

from app.versions import parse

_MISSING = object()


class _Pair:
    __slots__ = ("did", "candidates", "used")

    def __init__(self, did, candidates):
        self.did = did
        # list of (group, net) for every candidate version of a non-plain pair
        self.candidates = candidates
        self.used = False


class _Group:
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
        self.members = []  # (pair, net)
        self.pos_sum = 0
        self.pos_count = 0
        self.neg_heap = None
        self.taken = False


def _group_top_nonpos(group):
    """Best unused member with net <= 0: highest net, tie lower deployment_id."""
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


def make_plan(day, slots, deployments, releases, advisories, exposures):
    if slots <= 0 or not exposures:
        return []

    parse_cache = {}

    def parse_key(eco, text):
        cache_key = (eco, text)
        cached = parse_cache.get(cache_key, _MISSING)
        if cached is _MISSING:
            cached = parse(eco, text)
            parse_cache[cache_key] = cached
        return cached

    # Group open exposures by (deployment_id, (ecosystem, package)).
    exposure_groups = {}
    for exp in exposures:
        pk = (exp["ecosystem"], exp["package"])
        key = (exp["deployment_id"], pk)
        bucket = exposure_groups.get(key)
        if bucket is None:
            exposure_groups[key] = [exp]
        else:
            bucket.append(exp)

    # Group advisories by (ecosystem, package).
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
            "keys": keys,
            "texts": texts,
            "masks": masks,
            "fresh": fresh,
            "adv_index": adv_index,
            "adv_base": adv_base,
            "adv_parsed": adv_parsed,
            "newly_cache": {},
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
        if dep is None:
            continue
        if dep.get("frozen"):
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
            if n_exps == 1:
                bit0, w0 = pair_exps[0]
                for i in range(start, nrel):
                    if masks[i] & bit0:
                        continue
                    net = w0 - crit * newly_arr[i]
                    if best_net is None or net > best_net:
                        best_net = net
                        best_i = i
            elif n_exps == 2:
                (bit0, w0), (bit1, w1) = pair_exps
                for i in range(start, nrel):
                    mv = masks[i]
                    closed_count = 0
                    closed_weight = 0
                    if not (mv & bit0):
                        closed_count += 1
                        closed_weight += w0
                    if not (mv & bit1):
                        closed_count += 1
                        closed_weight += w1
                    if closed_count == 0:
                        continue
                    net = closed_weight - crit * newly_arr[i]
                    if best_net is None or net > best_net:
                        best_net = net
                        best_i = i
            else:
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

        # Non-plain package: every candidate version belongs to a shared group.
        group_map = data["group_map"]
        cand_list = []
        if n_exps == 1:
            bit0, w0 = pair_exps[0]
            for i in range(start, nrel):
                if masks[i] & bit0:
                    continue
                net = w0 - crit * newly_arr[i]
                g = group_map.get(i)
                if g is None:
                    g = _Group(eco, pkg, i, keys[i], texts[i])
                    group_map[i] = g
                    group_list.append(g)
                cand_list.append((g, net))
        elif n_exps == 2:
            (bit0, w0), (bit1, w1) = pair_exps
            for i in range(start, nrel):
                mv = masks[i]
                closed_count = 0
                closed_weight = 0
                if not (mv & bit0):
                    closed_count += 1
                    closed_weight += w0
                if not (mv & bit1):
                    closed_count += 1
                    closed_weight += w1
                if closed_count == 0:
                    continue
                net = closed_weight - crit * newly_arr[i]
                g = group_map.get(i)
                if g is None:
                    g = _Group(eco, pkg, i, keys[i], texts[i])
                    group_map[i] = g
                    group_list.append(g)
                cand_list.append((g, net))
        else:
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
                    g = _Group(eco, pkg, i, keys[i], texts[i])
                    group_map[i] = g
                    group_list.append(g)
                cand_list.append((g, net))
        if cand_list:
            pair = _Pair(dep_id, cand_list)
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
            top = _group_top_nonpos(g)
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
            top = _group_top_nonpos(g)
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
