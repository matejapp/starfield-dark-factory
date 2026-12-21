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
        "pair_by_pk", "live_domains", "cur_reqs", "rev_cur", "no_fit",
        "free_group_epoch", "ud_reqs", "struct_no_fit", "domain_cache",
        "struct_touched", "struct_rev", "direct_zero", "root_cache",
        "root_rev", "reverse_cand",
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
        self.dep_ranges_cache = None
        self.pairs = []
        self.pair_by_pk = {}
        self.live_domains = {}
        self.cur_reqs = None
        self.rev_cur = None
        self.no_fit = {}
        self.free_group_epoch = 0
        self.ud_reqs = None
        self.struct_no_fit = set()
        self.struct_touched = {}
        self.struct_rev = {}
        self.domain_cache = {}
        self.direct_zero = set()
        self.root_cache = {}
        self.root_rev = {}
        self.reverse_cand = {}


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

    states_by_pk = {}
    for st in states.values():
        for pk in st.pk_set:
            bucket = states_by_pk.get(pk)
            if bucket is None:
                states_by_pk[pk] = [st]
            else:
                bucket.append(st)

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
        mp_c = req_map.get(pk)
        if mp_c:
            pk_set_st = st.pk_set
            rc = st.reverse_cand
            for vk_c, _vt_c, _net_c in cands:
                for tgt_c in mp_c.get(vk_c, _EMPTY):
                    tgt_pk = tgt_c[0]
                    if tgt_pk in pk_set_st:
                        bucket = rc.get(tgt_pk)
                        if bucket is None:
                            rc[tgt_pk] = {pk}
                        else:
                            bucket.add(pk)

    # Dynamic groups and option heap.
    groups_by_pk = {}
    dirty_groups = set()
    dirty_plain = set()
    heap = []
    gid_counter = 0
    upgrades = []
    plan_groups = set()
    plan_groups_by_pk = {}
    plan_groups_version = 0
    used_slots = 0
    fr_dirty_pairs = set()
    fr_heap = []
    recheck_states = set()
    info_list = []
    exp_by_state = {}
    exp_aid_idx = {}
    pending = set()
    pending_heap = []

    def fr_enqueue(st, pk):
        key = (st, pk)
        if key not in fr_dirty_pairs:
            fr_dirty_pairs.add(key)
            heapq.heappush(fr_heap, (st.did, pk, st))

    def enqueue_fr(st, affected):
        for q in affected:
            if q in st.pair_by_pk:
                fr_enqueue(st, q)

    def ensure_current_reqs(st):
        if st.cur_reqs is not None:
            return
        cur_reqs = {}
        rev = {}
        for P in st.pk_list:
            rl = reqs_of(P, st.current_keys[P])
            cur_reqs[P] = rl
            for tgt, lo, hi, valid in rl:
                if tgt in st.pk_set:
                    bucket = rev.get(tgt)
                    if bucket is None:
                        rev[tgt] = [(P, lo, hi, valid)]
                    else:
                        bucket.append((P, lo, hi, valid))
        st.cur_reqs = cur_reqs
        st.rev_cur = rev

    def get_ud_reqs(st):
        cached = st.ud_reqs
        if cached is not None and cached[0] == st.state_id:
            return cached
        ud_targets = {}
        ud_out = []
        for U, (uk, _ut) in st.upgrades.items():
            rl = reqs_of(U, uk)
            ud_out.extend(rl)
            for tgt, lo, hi, valid in rl:
                bucket = ud_targets.get(tgt)
                if bucket is None:
                    ud_targets[tgt] = [(lo, hi, valid)]
                else:
                    bucket.append((lo, hi, valid))
        base_demands = set()
        base_invalid = False
        pk_set = st.pk_set
        cur_keys = st.current_keys
        posts = st.posts
        for tgt, lo, hi, valid in ud_out:
            if tgt in st.upgrades:
                if not range_holds(lo, hi, posts[tgt], valid):
                    base_invalid = True
            elif tgt not in pk_set:
                base_invalid = True
            elif not range_holds(lo, hi, cur_keys[tgt], valid):
                base_demands.add(tgt)
        cached = (st.state_id, ud_targets, ud_out, base_demands, base_invalid)
        st.ud_reqs = cached
        return cached

    def add_plan_group(pk, vkey):
        nonlocal plan_groups_version
        if (pk, vkey) in plan_groups:
            return False
        plan_groups.add((pk, vkey))
        gm = plan_groups_by_pk.get(pk)
        if gm is None:
            plan_groups_by_pk[pk] = {vkey: True}
        else:
            gm[vkey] = True
        plan_groups_version += 1
        for st in states_by_pk.get(pk, ()):
            st.free_group_epoch += 1
            if pk in st.pair_by_pk:
                fr_enqueue(st, pk)
            if st.no_fit:
                amap = exp_aid_idx.get(st)
                if amap:
                    for aid in list(st.no_fit):
                        idx = amap.get(aid)
                        if idx is not None and idx not in pending:
                            pending.add(idx)
                            heapq.heappush(pending_heap, idx)
        return True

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
        cache = st.dep_ranges_cache
        if cache is None:
            cache = {}
            posts = st.posts
            pk_set = st.pk_set
            req_map_get = req_map.get
            empty = _EMPTY
            for P in st.pk_list:
                mp = req_map_get(P)
                if not mp:
                    continue
                for tgt, lo, hi, valid in mp.get(posts[P], empty):
                    if tgt not in pk_set:
                        continue
                    cur = cache.get(tgt)
                    if cur is None:
                        if not valid:
                            cache[tgt] = (False, None, None)
                        else:
                            cache[tgt] = (True, lo, hi)
                    else:
                        ok, lo_max, hi_min = cur
                        if not ok:
                            continue
                        if not valid:
                            cache[tgt] = (False, None, None)
                            continue
                        if lo is not None and (lo_max is None or lo > lo_max):
                            lo_max = lo
                        if hi is not None and (hi_min is None or hi < hi_min):
                            hi_min = hi
                        if lo_max is not None and hi_min is not None and not (lo_max < hi_min):
                            ok = False
                        cache[tgt] = (ok, lo_max, hi_min)
            st.dep_ranges_cache = cache
        return cache.get(target_pk, (True, None, None))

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
        if not targets:
            return
        posts = st.posts
        req_map_get = req_map.get
        for p in targets:
            if p.used:
                continue
            pk = p.pk
            dep_ranges = get_dep_ranges(st, pk)
            dok, dlo, dhi = dep_ranges
            mp = req_map_get(pk)
            allowed = []
            for vk, _vt, _net in p.cands:
                ok = dok
                if ok and dlo is not None and vk < dlo:
                    ok = False
                if ok and dhi is not None and not (vk < dhi):
                    ok = False
                if ok and mp:
                    for tgt, lo, hi, valid in mp.get(vk, _EMPTY):
                        if not valid:
                            ok = False
                            break
                        tkey = posts.get(tgt)
                        if tkey is None:
                            ok = False
                            break
                        if lo is not None and tkey < lo:
                            ok = False
                            break
                        if hi is not None and not (tkey < hi):
                            ok = False
                            break
                allowed.append(ok)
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
        st.dep_ranges_cache = None
        st.no_fit.clear()
        st.direct_zero.clear()
        recheck_states.add(st)
        rcand = st.root_rev.pop(pk, None)
        if rcand:
            for rkey in rcand:
                entry = st.root_cache.get(rkey)
                if entry is not None and pk in entry[1]:
                    del st.root_cache[rkey]
        cand = st.struct_rev.pop(pk, None)
        if cand:
            for aid in cand:
                if aid in st.struct_no_fit:
                    tset = st.struct_touched.get(aid)
                    if tset is not None and pk in tset:
                        st.struct_no_fit.discard(aid)
                        st.struct_touched.pop(aid, None)

    def upgrade_and_affected(st, pk, vkey, vtext):
        old_key = st.posts.get(pk, st.current_keys.get(pk))
        state_set_upgrade(st, pk, vkey, vtext)
        affected = set()
        rev = st.reverse_cand.get(pk)
        if rev:
            affected.update(rev)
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
                enqueue_fr(p.state, affected)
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
            add_plan_group(g.pk, g.vkey)
            changed_states = {}
            for p, _net in chosen:
                if p.used:
                    continue
                affected = upgrade_and_affected(p.state, p.pk, g.vkey, g.vtext)
                enqueue_fr(p.state, affected)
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
        while fr_heap:
            _did, pk, st = heapq.heappop(fr_heap)
            key = (st, pk)
            if key not in fr_dirty_pairs:
                continue
            fr_dirty_pairs.remove(key)
            p = st.pair_by_pk.get(pk)
            if p is None or p.used or p.eco == "plain":
                continue
            gm = plan_groups_by_pk.get(pk)
            if not gm:
                continue
            dep_ranges = get_dep_ranges(st, pk)
            best = None
            net_by_key = p.net_by_key
            for vk in gm:
                net = net_by_key.get(vk)
                if net is None:
                    continue
                if not allowed_version(st, pk, vk, dep_ranges):
                    continue
                if best is None or net > best[2] or (
                    net == best[2] and vk < best[0]
                ):
                    best = (vk, p.text_by_key[vk], net)
            if best is None:
                continue
            if not (used_slots < slots or best[2] > 0):
                continue
            vk, vt, _net = best
            affected = upgrade_and_affected(st, pk, vk, vt)
            mark_pair_used(p)
            recompute_state_pairs(st, affected)
            enqueue_fr(st, affected)
            flush_heap()
            upgrades.append((p.did, p.eco, p.pkg, vt))

    def live_domain(st, pk):
        cached = st.live_domains.get(pk)
        if cached is not None:
            return cached
        keys, texts = release_specs(pk)
        cur = st.current_keys.get(pk)
        if cur is None:
            res = ([], [])
        else:
            start = bisect_right(keys, cur)
            res = (keys[start:], texts[start:])
        st.live_domains[pk] = res
        return res

    def get_domain_data(st, pk):
        dom = st.domain_cache.get(pk)
        if dom is not None:
            return dom
        keysD, textsD = live_domain(st, pk)
        m = len(keysD)
        all_mask = (1 << m) - 1
        base_valid = 0
        mp = req_map.get(pk)
        pk_set = st.pk_set
        target_ranges = {}
        if mp:
            bit = 1
            for vk in keysD:
                rl = mp.get(vk, _EMPTY)
                ok = True
                for tgt, _lo, _hi, valid in rl:
                    if not valid or tgt not in pk_set:
                        ok = False
                        break
                if ok:
                    base_valid |= bit
                    for tgt, lo, hi, valid in rl:
                        bucket = target_ranges.get(tgt)
                        if bucket is None:
                            target_ranges[tgt] = {(lo, hi, valid): bit}
                        else:
                            rkey = (lo, hi, valid)
                            bucket[rkey] = bucket.get(rkey, 0) | bit
                bit <<= 1
        else:
            base_valid = all_mask
        dom = {
            "keys": keysD,
            "texts": textsD,
            "all": all_mask,
            "base_valid": base_valid,
            "range_cache": {},
            "req_cache": {},
            "free_mask": 0,
            "free_version": -1,
            "ud_constraint_mask": 0,
            "ud_constraint_epoch": -1,
            "ud_out_mask": 0,
            "ud_out_epoch": -1,
            "closing_cache": {},
            "target_ranges": target_ranges,
        }
        tset = {pk}
        for tgt in target_ranges:
            if tgt in pk_set:
                tset.add(tgt)
        dom["touch_set"] = frozenset(tset)
        st.domain_cache[pk] = dom
        return dom

    def range_mask_for(dom, lo, hi, valid):
        key = (lo, hi, valid)
        cached = dom["range_cache"].get(key)
        if cached is not None:
            return cached
        mask = 0
        if valid:
            bit = 1
            for vk in dom["keys"]:
                if (lo is None or not (vk < lo)) and (hi is None or vk < hi):
                    mask |= bit
                bit <<= 1
        dom["range_cache"][key] = mask
        return mask

    def req_mask_for(dom, pk, tgt, tkey):
        key = (tgt, tkey)
        cached = dom["req_cache"].get(key)
        if cached is not None:
            return cached
        mask = dom["all"]
        bucket = dom["target_ranges"].get(tgt)
        if bucket:
            for (lo, hi, valid), vmask in bucket.items():
                if not range_holds(lo, hi, tkey, valid):
                    mask &= ~vmask
        dom["req_cache"][key] = mask
        return mask

    def free_mask_for(dom, pk):
        if pk[0] == "plain":
            return 0
        if dom["free_version"] != plan_groups_version:
            mask = 0
            bit = 1
            for vk in dom["keys"]:
                if (pk, vk) in plan_groups:
                    mask |= bit
                bit <<= 1
            dom["free_mask"] = mask
            dom["free_version"] = plan_groups_version
        return dom["free_mask"]

    def find_fitting_set(st, exp, avail_slots):
        aid = exp["advisory_id"]
        if aid in st.struct_no_fit:
            return None
        rec = st.no_fit.get(aid)
        if rec is not None and rec[0] == st.free_group_epoch and avail_slots <= rec[1]:
            return None
        slot_pruned = [False]
        touched = set()
        sol = _find_fitting_set_uncached(st, exp, avail_slots, slot_pruned, touched)
        if sol is None:
            if not slot_pruned[0]:
                st.struct_no_fit.add(aid)
                st.struct_touched[aid] = frozenset(touched)
                for q in touched:
                    bucket = st.struct_rev.get(q)
                    if bucket is None:
                        st.struct_rev[q] = {aid}
                    else:
                        bucket.add(aid)
                st.no_fit.pop(aid, None)
            elif rec is None or rec[0] != st.free_group_epoch or avail_slots > rec[1]:
                st.no_fit[aid] = (st.free_group_epoch, avail_slots)
        return sol

    def _find_fitting_set_uncached(st, exp, avail_slots, slot_pruned, touched):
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
        ensure_current_reqs(st)
        cur_reqs = st.cur_reqs
        rev_cur = st.rev_cur
        _ud_state, ud_target_ranges, ud_out, ud_base_demands, ud_base_invalid = get_ud_reqs(st)
        if ud_base_invalid:
            return None

        def in_adv(key):
            for lo, hi in aranges:
                if (lo is None or key >= lo) and (hi is None or key < hi):
                    return True
            return False

        cur_keys = st.current_keys
        pk_list = st.pk_list
        pk_set = st.pk_set
        U_d = st.upgrades
        no_cost = avail_slots >= len(pk_list)

        touched_ref = [touched]

        def touch_dom(q, dom):
            touched_ref[0].update(dom["touch_set"])

        dom0 = get_domain_data(st, pk0)
        touch_dom(pk0, dom0)
        closing_mask = dom0["closing_cache"].get(aid)
        if closing_mask is None:
            closing_mask = 0
            bit = 1
            for vk in dom0["keys"]:
                if not in_adv(vk):
                    closing_mask |= bit
                bit <<= 1
            dom0["closing_cache"][aid] = closing_mask

        # Quick initial candidate mask (S empty) before building the search
        # closures, so exposures that cannot start a set reject cheaply.
        epoch0 = st.state_id
        im = dom0["base_valid"]
        if not im:
            return None
        if dom0["ud_constraint_epoch"] != epoch0:
            cm = dom0["all"]
            cached = ud_target_ranges.get(pk0)
            if cached:
                for lo, hi, valid in cached:
                    cm &= range_mask_for(dom0, lo, hi, valid)
                    if not cm:
                        break
            dom0["ud_constraint_mask"] = cm
            dom0["ud_constraint_epoch"] = epoch0
        im &= dom0["ud_constraint_mask"] & closing_mask
        if not im:
            return None
        if dom0["ud_out_epoch"] != epoch0:
            om = dom0["all"]
            for tgt, (tkey, _tt) in U_d.items():
                if tgt != pk0:
                    om &= req_mask_for(dom0, pk0, tgt, tkey)
                    if not om:
                        break
            dom0["ud_out_mask"] = om
            dom0["ud_out_epoch"] = epoch0
        im &= dom0["ud_out_mask"]
        if not im:
            return None
        if not no_cost:
            if pk0[0] == "plain":
                if avail_slots < 1:
                    slot_pruned[0] = True
                    return None
            elif avail_slots <= 0:
                free = free_mask_for(dom0, pk0)
                if im & ~free:
                    slot_pruned[0] = True
                im &= free
                if not im:
                    return None
        init_cands = []
        keys0 = dom0["keys"]
        texts0 = dom0["texts"]
        while im:
            lsb = im & -im
            idx = lsb.bit_length() - 1
            init_cands.append((keys0[idx], texts0[idx]))
            im ^= lsb

        def direct_lower_bound(v0, c0):
            key = (pk0, v0)
            if key in st.direct_zero:
                return 0
            res = _direct_lower_bound(v0, c0)
            if res == 0:
                st.direct_zero.add(key)
            return res

        def _direct_lower_bound(v0, c0):
            # Cheap admissible lower bound using candidate masks: P0 plus
            # packages its target release forces to upgrade, and current
            # packages whose requirement on P0 would break.
            forced = {}
            for tgt, lo, hi, valid in reqs_of(pk0, v0):
                if not valid or tgt not in pk_set:
                    return 0
                up = U_d.get(tgt)
                if up is not None:
                    if not range_holds(lo, hi, up[0], valid):
                        return 0
                    continue
                if range_holds(lo, hi, cur_keys[tgt], valid):
                    continue
                domq = get_domain_data(st, tgt)
                touch_dom(tgt, domq)
                m = domq["base_valid"]
                if m:
                    m &= range_mask_for(domq, lo, hi, valid)
                entry = forced.get(tgt)
                if entry is None:
                    if not m:
                        return 0
                    forced[tgt] = [domq, m]
                else:
                    entry[1] &= m
                    if not entry[1]:
                        return 0
            for P, lo, hi, valid in rev_cur.get(pk0, ()):
                if P in U_d:
                    continue
                if not range_holds(lo, hi, v0, valid):
                    domP = get_domain_data(st, P)
                    touch_dom(P, domP)
                    m = domP["base_valid"] & req_mask_for(domP, P, pk0, v0)
                    if not m:
                        return 0
                    entry = forced.get(P)
                    if entry is None:
                        forced[P] = [domP, m]
                    else:
                        entry[1] &= m
                        if not entry[1]:
                            return 0
            if no_cost:
                return 1
            total = c0
            for q, (domq, mask) in forced.items():
                if q[0] == "plain":
                    min_cost = 1
                else:
                    min_cost = 0 if (mask & free_mask_for(domq, q)) else 1
                total += min_cost
                if total > avail_slots:
                    slot_pruned[0] = True
                    return 2
            return 1

        filtered_init = []
        for vk, vt in init_cands:
            if no_cost:
                addcost = 0
            else:
                addcost = 1 if (pk0[0] == "plain" or (pk0, vk) not in plan_groups) else 0
            if direct_lower_bound(vk, addcost) == 1:
                filtered_init.append((vk, vt, addcost))
        if not filtered_init:
            return None
        init_cands = filtered_init

        def feasible_candidates(S, pk, base_cost):
            dom = get_domain_data(st, pk)
            touch_dom(pk, dom)
            mask = dom["base_valid"]
            if not mask:
                return []
            epoch = st.state_id
            if dom["ud_constraint_epoch"] != epoch:
                cm = dom["all"]
                cached = ud_target_ranges.get(pk)
                if cached:
                    for lo, hi, valid in cached:
                        cm &= range_mask_for(dom, lo, hi, valid)
                        if not cm:
                            break
                dom["ud_constraint_mask"] = cm
                dom["ud_constraint_epoch"] = epoch
            mask &= dom["ud_constraint_mask"]
            if not mask:
                return []
            mp_by = req_map.get
            if pk == pk0:
                mask &= closing_mask
                if not mask:
                    return []
            if dom["ud_out_epoch"] != epoch:
                om = dom["all"]
                for tgt, (tkey, _tt) in U_d.items():
                    if tgt != pk:
                        om &= req_mask_for(dom, pk, tgt, tkey)
                        if not om:
                            break
                dom["ud_out_mask"] = om
                dom["ud_out_epoch"] = epoch
            mask &= dom["ud_out_mask"]
            if not mask:
                return []
            for U, (uk, _ut) in S.items():
                if U != pk:
                    mask &= req_mask_for(dom, pk, U, uk)
                    if not mask:
                        return []
                mp = mp_by(U)
                if not mp:
                    continue
                for tgt, lo, hi, valid in mp.get(uk, _EMPTY):
                    if tgt == pk:
                        mask &= range_mask_for(dom, lo, hi, valid)
                        if not mask:
                            return []
            if not no_cost:
                if base_cost > avail_slots:
                    slot_pruned[0] = True
                    return []
                if pk[0] == "plain":
                    if base_cost + 1 > avail_slots:
                        slot_pruned[0] = True
                        return []
                else:
                    if base_cost >= avail_slots:
                        free = free_mask_for(dom, pk)
                        if mask & ~free:
                            slot_pruned[0] = True
                        mask &= free
                        if not mask:
                            return []
            keysD = dom["keys"]
            textsD = dom["texts"]
            out = []
            append = out.append
            while mask:
                lsb = mask & -mask
                idx = lsb.bit_length() - 1
                append((keysD[idx], textsD[idx]))
                mask ^= lsb
            return out

        def analyze(S):
            demands = set()
            for tgt in ud_base_demands:
                if tgt not in S:
                    demands.add(tgt)
            mp_by = req_map.get
            for U, (uk, _ut) in S.items():
                mpU = mp_by(U)
                if not mpU:
                    continue
                for tgt, lo, hi, valid in mpU.get(uk, _EMPTY):
                    if tgt in U_d or tgt in S:
                        continue
                    pt = cur_keys.get(tgt)
                    if pt is None:
                        return False, None
                    if not valid or lo is not None and pt < lo or hi is not None and not (pt < hi):
                        if tgt in U_d or tgt in S:
                            return False, None
                        demands.add(tgt)
            for U in U_d:
                uk = U_d[U][0]
                rev = rev_cur.get(U)
                if not rev:
                    continue
                for P, lo, hi, valid in rev:
                    touched_ref[0].add(P)
                    if P in U_d or P in S:
                        continue
                    if not valid or lo is not None and uk < lo or hi is not None and not (uk < hi):
                        demands.add(P)
            for U, (uk, _ut) in S.items():
                rev = rev_cur.get(U)
                if not rev:
                    continue
                for P, lo, hi, valid in rev:
                    touched_ref[0].add(P)
                    if P in U_d or P in S:
                        continue
                    if not valid or lo is not None and uk < lo or hi is not None and not (uk < hi):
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
            if best_sol is not None and len(S) + len(demands) > best_size:
                return
            if not no_cost and cur_cost > avail_slots:
                slot_pruned[0] = True
                return
            chosen_pk = None
            chosen_cands = None
            extra_min = 0
            for pk in demands:
                if pk in U_d or pk in S:
                    continue
                cands = feasible_candidates(S, pk, cur_cost)
                if not cands:
                    return
                if not no_cost:
                    if pk[0] == "plain":
                        mc = 1
                    else:
                        gm = plan_groups_by_pk.get(pk)
                        mc = 0 if (gm and any(vk in gm for vk, _vt in cands)) else 1
                    extra_min += mc
                if chosen_cands is None or len(cands) < len(chosen_cands):
                    chosen_pk = pk
                    chosen_cands = cands
            if chosen_pk is None:
                return
            if not no_cost and cur_cost + extra_min > avail_slots:
                slot_pruned[0] = True
                return
            for vk, vt in chosen_cands:
                if no_cost:
                    addcost = 0
                else:
                    addcost = 1 if (
                        chosen_pk[0] == "plain" or (chosen_pk, vk) not in plan_groups
                    ) else 0
                S[chosen_pk] = (vk, vt)
                dfs(S, cur_cost + addcost)
                del S[chosen_pk]

        overall_sol = None
        overall_size = None
        overall_key = None
        root_cache = st.root_cache
        root_rev = st.root_rev
        for vk, vt, addcost in init_cands:
            root_sol = None
            if no_cost:
                rkey = (pk0, vk)
                cached_root = root_cache.get(rkey)
                if cached_root is not None:
                    root_sol = cached_root[0]
                    touched.update(cached_root[1])
                else:
                    best_sol = None
                    best_size = None
                    best_key = None
                    root_tset = set()
                    touched_ref[0] = root_tset
                    dfs({pk0: (vk, vt)}, addcost)
                    touched_ref[0] = touched
                    touched.update(root_tset)
                    root_sol = best_sol
                    ftset = frozenset(root_tset)
                    root_cache[rkey] = (root_sol, ftset)
                    for q in ftset:
                        bucket = root_rev.get(q)
                        if bucket is None:
                            root_rev[q] = {rkey}
                        else:
                            bucket.add(rkey)
            else:
                best_sol = None
                best_size = None
                best_key = None
                dfs({pk0: (vk, vt)}, addcost)
                root_sol = best_sol
            if root_sol is not None:
                sz = len(root_sol)
                if overall_sol is None or sz < overall_size:
                    overall_sol = root_sol
                    overall_size = sz
                    overall_key = tie_key(root_sol)
                elif sz == overall_size:
                    tk = tie_key(root_sol)
                    if tk < overall_key:
                        overall_sol = root_sol
                        overall_key = tk
        return overall_sol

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

    for st in states.values():
        if st.pairs:
            recompute_state_pairs(st)
    flush_heap()

    run_greedy()
    run_free_riders()

    ordered_exposures = sorted(
        exposures,
        key=lambda e: (-exposure_weight(e), e["deployment_id"], e["advisory_id"]),
    )
    for exp in ordered_exposures:
        st = states.get(exp["deployment_id"])
        if st is None:
            continue
        if st.dep.get("frozen") or day % 7 not in st.dep["windows"]:
            continue
        pk0 = (exp["ecosystem"], exp["package"])
        if pk0 not in st.pk_set:
            continue
        aid = exp["advisory_id"]
        if advisories.get(aid) is None:
            continue
        idx = len(info_list)
        info_list.append((st, pk0, aid, exp))
        bucket = exp_by_state.get(st)
        if bucket is None:
            exp_by_state[st] = [idx]
        else:
            bucket.append(idx)
        amap = exp_aid_idx.get(st)
        if amap is None:
            exp_aid_idx[st] = {aid: idx}
        else:
            amap[aid] = idx
        if pk0 not in st.upgrades:
            pending.add(idx)
            heapq.heappush(pending_heap, idx)
    recheck_states.clear()

    def flush_recheck():
        while recheck_states:
            st = recheck_states.pop()
            for idx in exp_by_state.get(st, ()):
                if idx in pending:
                    continue
                info = info_list[idx]
                if info[1] in st.upgrades or info[2] in st.struct_no_fit:
                    continue
                pending.add(idx)
                heapq.heappush(pending_heap, idx)

    while True:
        avail_slots = slots - used_slots
        chosen_sol = None
        chosen_st = None
        while pending_heap:
            idx = heapq.heappop(pending_heap)
            if idx not in pending:
                continue
            pending.remove(idx)
            st, pk0, aid, exp = info_list[idx]
            if pk0 in st.upgrades:
                continue
            if aid in st.struct_no_fit:
                continue
            rec = st.no_fit.get(aid)
            if rec is not None and rec[0] == st.free_group_epoch and avail_slots <= rec[1]:
                continue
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
                if add_plan_group(pk, vk):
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
        enqueue_fr(st, set_affected)
        flush_heap()
        run_greedy()
        run_free_riders()
        flush_recheck()

    upgrades.sort(key=lambda item: (item[0], item[1], item[2]))
    return [
        {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": text}
        for did, eco, pkg, text in upgrades
    ]
