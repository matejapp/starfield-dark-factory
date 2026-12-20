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


def _make_plan_no_requires(day, slots, deployments, releases, advisories, exposures):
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


# ---------------------------------------------------------------------------
# Stage 3: requirements, rule 3 and rule 4 with exact set search
# ---------------------------------------------------------------------------


class _P3Pair:
    __slots__ = (
        "did", "pk", "eco", "pkg", "state", "cands", "net_by_key",
        "text_by_key", "used", "participating", "plain_active",
        "plain_vkey", "plain_vtext", "plain_value", "plain_gen", "oid",
    )

    def __init__(self, did, pk, state, cands, oid):
        self.did = did
        self.pk = pk
        self.eco = pk[0]
        self.pkg = pk[1]
        self.state = state
        self.cands = cands  # [(vkey, vtext, net)] sorted by vkey ascending
        self.net_by_key = {vk: net for vk, _vt, net in cands}
        self.text_by_key = {vk: vt for vk, vt, _net in cands}
        self.used = False
        self.participating = set()
        self.plain_active = False
        self.plain_vkey = None
        self.plain_vtext = None
        self.plain_value = None
        self.plain_gen = 0
        self.oid = oid


class _DState3:
    __slots__ = (
        "did", "dep", "pk_list", "pk_set", "current_keys", "current_texts",
        "upgrades", "posts", "state_id", "dep_ranges_cache", "pairs",
        "pair_by_pk",
    )

    def __init__(self, did, dep, pk_list, current_keys, current_texts):
        self.did = did
        self.dep = dep
        self.pk_list = pk_list
        self.pk_set = set(pk_list)
        self.current_keys = current_keys
        self.current_texts = current_texts
        self.upgrades = {}  # pk -> (vkey, vtext)
        self.posts = dict(current_keys)
        self.state_id = 0
        self.dep_ranges_cache = {}
        self.pairs = []
        self.pair_by_pk = {}


class _Group3:
    __slots__ = (
        "pk", "eco", "pkg", "vkey", "vtext", "members", "pos_sum",
        "pos_count", "neg_heap", "gen", "taken", "gid",
    )

    def __init__(self, pk, vkey, vtext, gid):
        self.pk = pk
        self.eco = pk[0]
        self.pkg = pk[1]
        self.vkey = vkey
        self.vtext = vtext
        self.members = {}  # pair -> net
        self.pos_sum = 0
        self.pos_count = 0
        self.neg_heap = []
        self.gen = 0
        self.taken = False
        self.gid = gid


def _has_any_requires(requires):
    if not requires:
        return False
    for recs in requires.values():
        if not recs:
            continue
        for item in recs:
            try:
                reqs = item[1]
            except Exception:
                continue
            if reqs:
                return True
    return False


def make_plan(day, slots, deployments, releases, advisories, exposures, requires=None):
    if not _has_any_requires(requires):
        return _make_plan_no_requires(
            day, slots, deployments, releases, advisories, exposures
        )
    return _make_plan_with_requires(
        day, slots, deployments, releases, advisories, exposures, requires
    )


def _make_plan_with_requires(day, slots, deployments, releases, advisories, exposures, requires):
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

    def range_holds(lo, hi, key, valid=True):
        if not valid:
            return False
        if lo is not None and key < lo:
            return False
        if hi is not None and not (key < hi):
            return False
        return True

    # Parse requirements: pk -> {version_key: [(target_pk, lo, hi, valid), ...]}
    req_map = {}
    for pk, recs in (requires or {}).items():
        eco = pk[0]
        mp = {}
        for item in recs or []:
            version_text, req_list = item[0], item[1]
            if not req_list:
                continue
            vk = parse_key(eco, version_text)
            if vk is None:
                continue
            lst = mp.get(vk)
            if lst is None:
                lst = []
                mp[vk] = lst
            for r in req_list:
                target_pk = (eco, r["package"])
                rng = r.get("range") or {}
                intro = rng.get("introduced")
                fixed = rng.get("fixed")
                lo = None if intro is None else parse_key(eco, intro)
                hi = None if fixed is None else parse_key(eco, fixed)
                valid = not (
                    (intro is not None and lo is None)
                    or (fixed is not None and hi is None)
                )
                lst.append((target_pk, lo, hi, valid))
        if mp:
            req_map[pk] = mp

    _EMPTY = ()

    def reqs_of(pk, key):
        mp = req_map.get(pk)
        if not mp:
            return _EMPTY
        return mp.get(key, _EMPTY)

    # Reverse index: required package -> packages whose releases may require it.
    reverse_targets = {}
    for pk, mp in req_map.items():
        targets = set()
        for entries in mp.values():
            for tgt, _lo, _hi, _valid in entries:
                targets.add(tgt)
        for tgt in targets:
            bucket = reverse_targets.get(tgt)
            if bucket is None:
                reverse_targets[tgt] = {pk}
            else:
                bucket.add(pk)

    # Release specs per package: sorted by key, live releases only.
    rel_specs_cache = {}

    def release_specs(pk):
        spec = rel_specs_cache.get(pk)
        if spec is None:
            eco = pk[0]
            specs = []
            for text in releases.get(pk, []):
                key = parse_key(eco, text)
                if key is not None:
                    specs.append((key, text))
            specs.sort(key=lambda item: item[0])
            keys = [k for k, _ in specs]
            texts = [t for _, t in specs]
            spec = (keys, texts)
            rel_specs_cache[pk] = spec
        return spec

    # Group exposures by (deployment_id, (ecosystem, package)).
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

    package_data = {}

    def get_package_data(pk):
        data = package_data.get(pk)
        if data is not None:
            return data
        eco = pk[0]
        keys, texts = release_specs(pk)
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

    # Deployment states.
    states = {}
    for did, dep in deployments.items():
        pk_list = []
        current_keys = {}
        current_texts = {}
        packages_run = dep.get("packages") or {}
        for pk, text in packages_run.items():
            eco = pk[0]
            k = parse_key(eco, text)
            if k is None:
                continue
            pk_list.append(pk)
            current_keys[pk] = k
            current_texts[pk] = text
        states[did] = _DState3(did, dep, pk_list, current_keys, current_texts)

    # Build eligible pairs with candidates and nets.
    pair_oid = 0
    for (did, pk), exp_list in exposure_groups.items():
        st = states.get(did)
        if st is None:
            continue
        dep = st.dep
        if dep.get("frozen"):
            continue
        if day % 7 not in dep["windows"]:
            continue
        if pk not in st.pk_set:
            continue
        eco, pkg = pk
        kc = st.current_keys[pk]
        current_text = st.current_texts[pk]
        data = get_package_data(pk)
        keys = data["keys"]
        texts = data["texts"]
        nrel = len(keys)
        if nrel == 0:
            continue
        start = bisect_right(keys, kc)
        if start >= nrel:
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
            pair_exps.append((1 << a, crit * adv_base[a] * overdue_factor))
        if not pair_exps:
            continue
        containing_c = containing_mask(data, kc, (pk, current_text))
        newly_arr = newly_base_array(data, containing_c)
        masks = data["masks"]
        n_exps = len(pair_exps)
        cands = []
        if n_exps == 1:
            bit0, w0 = pair_exps[0]
            for i in range(start, nrel):
                if masks[i] & bit0:
                    continue
                net = w0 - crit * newly_arr[i]
                cands.append((keys[i], texts[i], net))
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
                cands.append((keys[i], texts[i], net))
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
                cands.append((keys[i], texts[i], net))
        if not cands:
            continue
        pair = _P3Pair(did, pk, st, cands, pair_oid)
        pair_oid += 1
        st.pairs.append(pair)
        st.pair_by_pk[pk] = pair

    # Dynamic groups and option heap.
    groups_by_pk = {}
    dirty_groups = set()
    dirty_plain = set()
    heap = []
    gid_counter = 0
    upgrades = []
    plan_groups = set()
    used_slots = 0

    def get_group(pk, vkey, vtext):
        nonlocal gid_counter
        mp = groups_by_pk.get(pk)
        if mp is None:
            mp = {}
            groups_by_pk[pk] = mp
        g = mp.get(vkey)
        if g is None:
            g = _Group3(pk, vkey, vtext, gid_counter)
            if (pk, vkey) in plan_groups:
                g.taken = True
            gid_counter += 1
            mp[vkey] = g
        return g

    def group_add(g, pair, net):
        if pair in g.members:
            return
        g.members[pair] = net
        if net > 0:
            g.pos_sum += net
            g.pos_count += 1
        else:
            heapq.heappush(g.neg_heap, (-net, pair.did, pair))
        g.gen += 1
        dirty_groups.add(g)

    def group_remove(g, pair):
        net = g.members.pop(pair, None)
        if net is None:
            return
        if net > 0:
            g.pos_sum -= net
            g.pos_count -= 1
        g.gen += 1
        dirty_groups.add(g)

    def group_value(g):
        if g.taken or not g.members:
            return None
        if g.pos_count > 0:
            return g.pos_sum
        h = g.neg_heap
        while h:
            _newnet, _pdid, pair = h[0]
            if pair.used or pair not in g.members:
                heapq.heappop(h)
                continue
            break
        if not h:
            return None
        return -h[0][0]

    def flush_heap():
        for g in dirty_groups:
            if g.taken:
                continue
            val = group_value(g)
            if val is not None:
                heapq.heappush(
                    heap,
                    (-val, g.eco, g.pkg, g.vkey, "", g.gid, g.gen, 1, g),
                )
        for p in dirty_plain:
            if p.used or not p.plain_active:
                continue
            heapq.heappush(
                heap,
                (-p.plain_value, "plain", p.pkg, p.plain_vkey, p.did,
                 p.oid, p.plain_gen, 0, p),
            )
        dirty_groups.clear()
        dirty_plain.clear()

    def get_dep_ranges(st, target_pk):
        cached = st.dep_ranges_cache.get(target_pk, _MISSING)
        if cached is not _MISSING:
            return cached
        lo_max = None
        hi_min = None
        ok = True
        posts = st.posts
        for P in st.pk_list:
            for tgt, lo, hi, valid in reqs_of(P, posts[P]):
                if tgt != target_pk:
                    continue
                if not valid:
                    ok = False
                    break
                if lo is not None and (lo_max is None or lo > lo_max):
                    lo_max = lo
                if hi is not None and (hi_min is None or hi < hi_min):
                    hi_min = hi
                if lo_max is not None and hi_min is not None and not (lo_max < hi_min):
                    ok = False
                    break
            if not ok:
                break
        result = (ok, lo_max, hi_min)
        st.dep_ranges_cache[target_pk] = result
        return result

    def allowed_version(st, pk, vkey, dep_ranges):
        for tgt, lo, hi, valid in reqs_of(pk, vkey):
            if not valid:
                return False
            tkey = st.posts.get(tgt)
            if tkey is None:
                return False
            if not range_holds(lo, hi, tkey, valid):
                return False
        ok, lo_max, hi_min = dep_ranges
        if not ok:
            return False
        if lo_max is not None and vkey < lo_max:
            return False
        if hi_min is not None and not (vkey < hi_min):
            return False
        return True

    def recompute_state_pairs(st, only_pks=None):
        if only_pks is None:
            targets = st.pairs
        else:
            targets = [
                st.pair_by_pk[pk] for pk in only_pks if pk in st.pair_by_pk
            ]
        for p in targets:
            if p.used:
                continue
            pk = p.pk
            dep_ranges = get_dep_ranges(st, pk)
            allowed = []
            for vk, _vt, _net in p.cands:
                allowed.append(allowed_version(st, pk, vk, dep_ranges))
            best_idx = 0
            best_net = p.cands[0][2]
            for idx in range(1, len(p.cands)):
                net = p.cands[idx][2]
                if net > best_net:
                    best_net = net
                    best_idx = idx
            best_vk = p.cands[best_idx][0]
            if allowed[best_idx]:
                new_part = {p.cands[idx][0] for idx in range(len(p.cands)) if allowed[idx]}
            else:
                new_part = set()
                for idx in range(len(p.cands)):
                    if allowed[idx]:
                        new_part.add(p.cands[idx][0])
                        break
            if p.eco == "plain":
                chosen = None
                if best_vk in new_part:
                    chosen = best_vk
                elif new_part:
                    chosen = next(iter(new_part))
                if chosen is None:
                    if p.plain_active:
                        p.plain_active = False
                        p.plain_gen += 1
                        dirty_plain.add(p)
                else:
                    net = p.net_by_key[chosen]
                    text = p.text_by_key[chosen]
                    if (not p.plain_active) or p.plain_vkey != chosen or p.plain_value != net:
                        p.plain_active = True
                        p.plain_vkey = chosen
                        p.plain_vtext = text
                        p.plain_value = net
                        p.plain_gen += 1
                        dirty_plain.add(p)
            else:
                old = p.participating
                if new_part != old:
                    mp = groups_by_pk.get(pk)
                    for vk in old:
                        if vk not in new_part:
                            g = mp.get(vk) if mp else None
                            if g is not None:
                                group_remove(g, p)
                    for vk in new_part:
                        if vk not in old:
                            g = get_group(pk, vk, p.text_by_key[vk])
                            group_add(g, p, p.net_by_key[vk])
                    p.participating = new_part

    def state_set_upgrade(st, pk, vkey, vtext):
        st.upgrades[pk] = (vkey, vtext)
        st.posts[pk] = vkey
        st.state_id += 1
        st.dep_ranges_cache = {}

    def upgrade_and_affected(st, pk, vkey, vtext):
        old_key = st.posts.get(pk, st.current_keys.get(pk))
        state_set_upgrade(st, pk, vkey, vtext)
        affected = set()
        rev = reverse_targets.get(pk)
        if rev:
            for q in rev:
                if q in st.pair_by_pk:
                    affected.add(q)
        if old_key is not None:
            for tgt, _lo, _hi, _valid in reqs_of(pk, old_key):
                if tgt in st.pair_by_pk:
                    affected.add(tgt)
        for tgt, _lo, _hi, _valid in reqs_of(pk, vkey):
            if tgt in st.pair_by_pk:
                affected.add(tgt)
        affected.discard(pk)
        return affected

    def mark_pair_used(p):
        if p.used:
            return
        p.used = True
        if p.participating:
            mp = groups_by_pk.get(p.pk)
            for vk in list(p.participating):
                g = mp.get(vk) if mp else None
                if g is not None:
                    group_remove(g, p)
            p.participating.clear()
        if p.eco == "plain" and p.plain_active:
            p.plain_active = False
            p.plain_gen += 1
            dirty_plain.add(p)

    for st in states.values():
        if st.pairs:
            recompute_state_pairs(st)
    flush_heap()

    def run_greedy():
        nonlocal used_slots
        while used_slots < slots and heap:
            negval, eco, pkg, vkey, _tie, oid, gen, kind, obj = heapq.heappop(heap)
            if kind == 0:
                p = obj
                if p.used or not p.plain_active or p.plain_gen != gen:
                    continue
                use_vk = p.plain_vkey
                use_vt = p.plain_vtext
                affected = upgrade_and_affected(p.state, p.pk, use_vk, use_vt)
                mark_pair_used(p)
                used_slots += 1
                upgrades.append((p.did, p.eco, p.pkg, use_vt))
                recompute_state_pairs(p.state, affected)
                flush_heap()
                continue
            g = obj
            if g.taken or g.gen != gen:
                continue
            val = group_value(g)
            if val is None:
                continue
            if val != -negval:
                g.gen += 1
                dirty_groups.add(g)
                flush_heap()
                continue
            if g.pos_count > 0:
                chosen = [
                    (p, net) for p, net in g.members.items()
                    if net > 0 and not p.used
                ]
            else:
                h = g.neg_heap
                while h:
                    _nn, _pd, pair = h[0]
                    if pair.used or pair not in g.members:
                        heapq.heappop(h)
                        continue
                    break
                if not h:
                    continue
                pair = h[0][2]
                chosen = [(pair, -h[0][0])]
            if not chosen:
                continue
            g.taken = True
            g.gen += 1
            used_slots += 1
            plan_groups.add((g.pk, g.vkey))
            changed_states = {}
            for p, _net in chosen:
                if p.used:
                    continue
                affected = upgrade_and_affected(p.state, p.pk, g.vkey, g.vtext)
                mark_pair_used(p)
                bucket = changed_states.get(p.state)
                if bucket is None:
                    changed_states[p.state] = set(affected)
                else:
                    bucket.update(affected)
                upgrades.append((p.did, p.eco, p.pkg, g.vtext))
            for st, affected in changed_states.items():
                recompute_state_pairs(st, affected)
            flush_heap()

    def run_free_riders():
        for st in states.values():
            changed = True
            while changed:
                changed = False
                if not st.pairs:
                    continue
                for p in st.pairs:
                    if p.used or p.eco == "plain":
                        continue
                    dep_ranges = None
                    best = None
                    for vk, vt, net in p.cands:
                        if (p.pk, vk) not in plan_groups:
                            continue
                        if dep_ranges is None:
                            dep_ranges = get_dep_ranges(st, p.pk)
                        if not allowed_version(st, p.pk, vk, dep_ranges):
                            continue
                        if best is None or net > best[2] or (
                            net == best[2] and vk < best[0]
                        ):
                            best = (vk, vt, net)
                    if best is None:
                        continue
                    if not (used_slots < slots or best[2] > 0):
                        continue
                    vk, vt, _net = best
                    affected = upgrade_and_affected(st, p.pk, vk, vt)
                    mark_pair_used(p)
                    recompute_state_pairs(st, affected)
                    flush_heap()
                    upgrades.append((p.did, p.eco, p.pkg, vt))
                    changed = True
                    break

    def live_domain(st, pk):
        keys, texts = release_specs(pk)
        cur = st.current_keys.get(pk)
        if cur is None:
            return [], []
        start = bisect_right(keys, cur)
        return keys[start:], texts[start:]

    def find_fitting_set(st, exp, avail_slots):
        pk0 = (exp["ecosystem"], exp["package"])
        if pk0 not in st.pk_set:
            return None
        if pk0 in st.upgrades:
            return None
        aid = exp["advisory_id"]
        adv = advisories.get(aid)
        if adv is None:
            return None
        data = get_package_data(pk0)
        a = data["adv_index"].get(aid)
        if a is None:
            return None
        aranges = data["adv_parsed"][a]

        def in_adv(key):
            for lo, hi in aranges:
                if (lo is None or key >= lo) and (hi is None or key < hi):
                    return True
            return False

        cur_keys = st.current_keys
        pk_list = st.pk_list
        pk_set = st.pk_set
        U_d = st.upgrades

        def post_key(pk, S):
            up = U_d.get(pk)
            if up is not None:
                return up[0]
            val = S.get(pk)
            if val is not None:
                return val[0]
            return cur_keys[pk]

        def cost_of(S):
            c = 0
            for pk, (vk, _vt) in S.items():
                if pk[0] == "plain" or (pk, vk) not in plan_groups:
                    c += 1
            return c

        def constraints_on(pk, S):
            ranges = []
            for U, (uk, _ut) in U_d.items():
                for tgt, lo, hi, valid in reqs_of(U, uk):
                    if tgt == pk:
                        ranges.append((lo, hi, valid))
            for U, (uk, _ut) in S.items():
                for tgt, lo, hi, valid in reqs_of(U, uk):
                    if tgt == pk:
                        ranges.append((lo, hi, valid))
            return ranges

        def feasible_candidates(S, pk, base_cost):
            keysD, textsD = live_domain(st, pk)
            if not keysD:
                return []
            cons = constraints_on(pk, S)
            out = []
            for idx in range(len(keysD)):
                vk = keysD[idx]
                vt = textsD[idx]
                if pk == pk0 and in_adv(vk):
                    continue
                ok = True
                for lo, hi, valid in cons:
                    if not range_holds(lo, hi, vk, valid):
                        ok = False
                        break
                if not ok:
                    continue
                for tgt, lo, hi, valid in reqs_of(pk, vk):
                    if not valid or tgt not in pk_set:
                        ok = False
                        break
                    if tgt in U_d or tgt in S:
                        if not range_holds(lo, hi, post_key(tgt, S), valid):
                            ok = False
                            break
                if not ok:
                    continue
                addcost = 1 if (pk[0] == "plain" or (pk, vk) not in plan_groups) else 0
                if base_cost + addcost > avail_slots:
                    continue
                out.append((vk, vt))
            return out

        def analyze(S):
            post = {}
            for pk in pk_list:
                post[pk] = post_key(pk, S)
            demands = set()
            upgraded = list(U_d) + list(S)
            for U in upgraded:
                ukey = post[U]
                for tgt, lo, hi, valid in reqs_of(U, ukey):
                    if not valid or tgt not in post:
                        return False, None
                    if not range_holds(lo, hi, post[tgt], valid):
                        if tgt in U_d or tgt in S:
                            return False, None
                        demands.add(tgt)
                for P in pk_list:
                    for tgt, lo, hi, valid in reqs_of(P, post[P]):
                        if tgt != U:
                            continue
                        if not range_holds(lo, hi, ukey, valid):
                            if P in U_d or P in S:
                                return False, None
                            demands.add(P)
            return True, demands

        best_sol = None
        best_size = None
        best_key = None

        def tie_key(S):
            return tuple(
                sorted((pk[0], pk[1], vk) for pk, (vk, _vt) in S.items())
            )

        def dfs(S, cur_cost):
            nonlocal best_sol, best_size, best_key
            ok, demands = analyze(S)
            if not ok:
                return
            if not demands:
                if cur_cost <= avail_slots:
                    sz = len(S)
                    if best_sol is None or sz < best_size:
                        best_sol = dict(S)
                        best_size = sz
                        best_key = tie_key(S)
                    elif sz == best_size:
                        tk = tie_key(S)
                        if tk < best_key:
                            best_sol = dict(S)
                            best_key = tk
                return
            if best_sol is not None and len(S) + 1 > best_size:
                return
            if cur_cost > avail_slots:
                return
            chosen_pk = None
            chosen_cands = None
            for pk in demands:
                if pk in U_d or pk in S:
                    continue
                cands = feasible_candidates(S, pk, cur_cost)
                if not cands:
                    return
                if chosen_cands is None or len(cands) < len(chosen_cands):
                    chosen_pk = pk
                    chosen_cands = cands
                    if len(cands) == 1:
                        break
            if chosen_pk is None:
                return
            for vk, vt in chosen_cands:
                addcost = 1 if (
                    chosen_pk[0] == "plain" or (chosen_pk, vk) not in plan_groups
                ) else 0
                S[chosen_pk] = (vk, vt)
                dfs(S, cur_cost + addcost)
                del S[chosen_pk]

        init_cands = feasible_candidates({}, pk0, 0)
        for vk, vt in init_cands:
            addcost = 1 if (pk0[0] == "plain" or (pk0, vk) not in plan_groups) else 0
            S = {pk0: (vk, vt)}
            dfs(S, addcost)
        return best_sol

    def exposure_weight(exp):
        dep = deployments.get(exp["deployment_id"])
        adv = advisories.get(exp["advisory_id"])
        if dep is None or adv is None:
            return 0
        factor = 10 if (
            adv.get("exploited_day") is not None and adv["exploited_day"] <= day
        ) else 1
        if day > exp["fix_by"]:
            factor *= 5
        return dep["criticality"] * adv["severity"] * factor

    run_greedy()
    run_free_riders()

    ordered_exposures = sorted(
        exposures,
        key=lambda e: (-exposure_weight(e), e["deployment_id"], e["advisory_id"]),
    )

    while True:
        avail_slots = slots - used_slots
        chosen_sol = None
        chosen_st = None
        for exp in ordered_exposures:
            st = states.get(exp["deployment_id"])
            if st is None:
                continue
            if st.dep.get("frozen") or day % 7 not in st.dep["windows"]:
                continue
            pk0 = (exp["ecosystem"], exp["package"])
            if pk0 not in st.pk_set:
                continue
            adv = advisories.get(exp["advisory_id"])
            if adv is None:
                continue
            data = get_package_data(pk0)
            a = data["adv_index"].get(exp["advisory_id"])
            if a is None:
                continue
            aranges = data["adv_parsed"][a]
            post = st.posts[pk0]
            inside = False
            for lo, hi in aranges:
                if (lo is None or post >= lo) and (hi is None or post < hi):
                    inside = True
                    break
            if not inside:
                continue  # the plan already closes this exposure
            if pk0 in st.upgrades:
                continue  # already upgraded and still open; cannot upgrade again
            sol = find_fitting_set(st, exp, avail_slots)
            if sol is not None:
                chosen_sol = sol
                chosen_st = st
                break
        if chosen_sol is None:
            break
        st = chosen_st
        set_affected = set()
        for pk, (vk, vt) in chosen_sol.items():
            if pk[0] == "plain":
                used_slots += 1
            else:
                if (pk, vk) not in plan_groups:
                    plan_groups.add((pk, vk))
                    used_slots += 1
                g = groups_by_pk.get(pk, {}).get(vk)
                if g is not None and not g.taken:
                    g.taken = True
                    g.gen += 1
                    dirty_groups.add(g)
            pair = st.pair_by_pk.get(pk)
            affected = upgrade_and_affected(st, pk, vk, vt)
            set_affected.update(affected)
            upgrades.append((st.did, pk[0], pk[1], vt))
            if pair is not None and not pair.used:
                mark_pair_used(pair)
        recompute_state_pairs(st, set_affected)
        flush_heap()
        run_greedy()
        run_free_riders()

    upgrades.sort(key=lambda item: (item[0], item[1], item[2]))
    return [
        {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": text}
        for did, eco, pkg, text in upgrades
    ]
