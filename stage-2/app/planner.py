"""Planner for stage 1 (decision D9).

make_plan(day, slots, deployments, releases, advisories, exposures) -> list
returns the upgrades for a plan on ``day``, sorted by deployment_id then package.

The function is pure: it reads its arguments and changes nothing.
"""

from bisect import bisect_left, bisect_right

from app.versions import in_any_range, in_range, parse_version


def _pair_exposures(exposures):
    """Group open exposures by (deployment_id, package)."""
    groups = {}
    for exp in exposures:
        key = (exp["deployment_id"], exp["package"])
        bucket = groups.get(key)
        if bucket is None:
            groups[key] = [exp]
        else:
            bucket.append(exp)
    return groups


def _package_advisories(needed, advisories):
    """Group advisories by package, keeping only packages that have exposures."""
    groups = {}
    for adv_id, adv in advisories.items():
        pkg = adv.get("package")
        if pkg in needed:
            bucket = groups.get(pkg)
            if bucket is None:
                groups[pkg] = [(adv_id, adv)]
            else:
                bucket.append((adv_id, adv))
    return groups


def _build_package_data(rel_strings, advisories, day):
    """Pre-parse releases and advisories of one package.

    releases are sorted ascending by parsed tuple. For every release index i:
      masks[i]  bitmask of the package's advisories whose ranges contain release i
      fresh[i]  sum of base weights (severity * exploited factor) of those advisories
    adv_base[a] is the base weight of advisory a on ``day``.
    """
    specs = []
    for text in rel_strings:
        parsed = parse_version(text)
        if parsed is not None:
            specs.append((parsed, text))
    specs.sort()

    parsed_releases = [p for p, _ in specs]
    texts = [s for _, s in specs]
    n = len(parsed_releases)
    masks = [0] * n
    fresh = [0] * n

    adv_base = []
    adv_raw = []
    adv_index = {}
    for a, (adv_id, adv) in enumerate(advisories):
        severity = adv["severity"]
        exploited_day = adv.get("exploited_day")
        base = severity * (10 if exploited_day is not None and exploited_day <= day else 1)
        adv_base.append(base)
        raw_ranges = adv["ranges"]
        adv_raw.append(raw_ranges)
        adv_index[adv_id] = a
        bit = 1 << a
        for rng in raw_ranges:
            introduced = rng.get("introduced")
            fixed = rng.get("fixed")
            lo = parse_version(introduced) if introduced is not None else None
            hi = parse_version(fixed) if fixed is not None else None
            start = 0 if lo is None else bisect_left(parsed_releases, lo)
            end = n if hi is None else bisect_left(parsed_releases, hi)
            for i in range(start, end):
                if not (masks[i] & bit):
                    masks[i] |= bit
                    fresh[i] += base

    return {
        "parsed": parsed_releases,
        "texts": texts,
        "index": {p: i for i, p in enumerate(parsed_releases)},
        "masks": masks,
        "fresh": fresh,
        "adv_base": adv_base,
        "adv_raw": adv_raw,
        "adv_index": adv_index,
    }


def _newly_base_array(data, containing_c):
    """For each release, base weight of advisories containing it but not containing c."""
    masks = data["masks"]
    fresh = data["fresh"]
    adv_base = data["adv_base"]
    out = []
    append = out.append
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
    return out


def make_plan(day, slots, deployments, releases, advisories, exposures):
    if slots <= 0 or not exposures:
        return []

    groups = _pair_exposures(exposures)
    needed_packages = {pkg for (_, pkg) in groups}
    advisories_by_pkg = _package_advisories(needed_packages, advisories)

    package_cache = {}

    def get_package_data(pkg):
        data = package_cache.get(pkg)
        if data is None:
            data = _build_package_data(
                releases.get(pkg, []), advisories_by_pkg.get(pkg, []), day
            )
            # containing_c bitmask -> newly opened base weights per release
            data["newly_cache"] = {}
            package_cache[pkg] = data
        return data

    candidates = []

    for (dep_id, pkg), exp_list in groups.items():
        dep = deployments.get(dep_id)
        if dep is None:
            continue
        if day % 7 not in dep["windows"]:
            continue
        packages_run = dep.get("packages")
        if not packages_run:
            continue
        current_text = packages_run.get(pkg)
        if current_text is None:
            continue
        parsed_c = parse_version(current_text)
        if parsed_c is None:
            continue

        data = get_package_data(pkg)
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

        masks = data["masks"]
        parsed_releases = data["parsed"]
        if not masks:
            continue

        idx_c = data["index"].get(parsed_c)
        if idx_c is not None:
            containing_c = masks[idx_c]
            start = idx_c + 1
        else:
            containing_c = 0
            for a, raw in enumerate(data["adv_raw"]):
                if in_any_range(parsed_c, raw):
                    containing_c |= 1 << a
            start = bisect_right(parsed_releases, parsed_c)
        if start >= len(masks):
            continue

        newly_cache = data["newly_cache"]
        newly_arr = newly_cache.get(containing_c)
        if newly_arr is None:
            newly_arr = _newly_base_array(data, containing_c)
            newly_cache[containing_c] = newly_arr

        best_net = None
        best_i = -1
        n_exps = len(pair_exps)

        if n_exps == 1:
            bit0, w0 = pair_exps[0]
            for i in range(start, len(masks)):
                if masks[i] & bit0:
                    continue
                net = w0 - crit * newly_arr[i]
                if best_net is None or net > best_net:
                    best_net = net
                    best_i = i
        elif n_exps == 2:
            (bit0, w0), (bit1, w1) = pair_exps
            for i in range(start, len(masks)):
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
            for i in range(start, len(masks)):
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

        if best_i < 0:
            continue
        candidates.append((-best_net, dep_id, pkg, data["texts"][best_i]))

    candidates.sort()
    chosen = candidates[:slots]
    chosen.sort(key=lambda item: (item[1], item[2]))
    return [
        {"deployment_id": dep_id, "package": pkg, "version": version}
        for _, dep_id, pkg, version in chosen
    ]
