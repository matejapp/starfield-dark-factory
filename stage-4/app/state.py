"""In-memory state of the exposure service and its JSON (de)serialisation (stage 2)."""

import base64
import hashlib
import json
import zlib
from bisect import bisect_right

from . import versions as V

FORMAT = "exposure-state-v4"
FORMAT_V3 = "exposure-state-v3"
FORMAT_V2 = "exposure-state-v2"
FORMAT_V1 = "exposure-state-v1"
ECOSYSTEMS = tuple(V.ECOSYSTEMS)


class ApiError(Exception):
    def __init__(self, status, code, message):
        Exception.__init__(self, message)
        self.status = status
        self.code = code
        self.message = message

    def payload(self):
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message):
    return ApiError(422, "validation_failed", message)


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def copy_requires(reqs):
    """A release's requirements as [{"package", "range": {"introduced", "fixed"}}], copied."""
    return [
        {"package": r["package"],
         "range": {"introduced": r["range"]["introduced"], "fixed": r["range"]["fixed"]}}
        for r in reqs
    ]


def _first(entry):
    return entry[0]


def digest(text):
    """Digest of a request body's canonical text, kept instead of the text for the repeat check."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def pack_resp(resp):
    """A stored response as a compact ASCII string."""
    raw = json.dumps(resp, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(zlib.compress(raw, 1)).decode("ascii")


def unpack_resp(z):
    return json.loads(zlib.decompress(base64.b64decode(z)).decode("utf-8"))


def fix_offset(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


class State:
    def __init__(self):
        self.teams = {}  # team_id -> token
        self.feed_token = None
        self.scanner_token = None
        self.ops_token = None
        self.used_tokens = set()
        # deployment_id -> {"team_id","criticality","windows","packages":{(eco,pkg):text},"last_scan_day"}
        self.deployments = {}
        # (eco, pkg) -> [{"version": text, "yanked_day": int|None, "requires": [...]}] in release order
        self.releases = {}
        self.advisories = {}  # advisory_id -> record (as returned by the API)
        self.exposures = {}  # deployment_id -> {advisory_id: {"opened_day"}}: the exposures that hold now
        self.freezes = {}  # deployment_id -> [[from, until, day], ...]
        self.plans = {}  # day -> plan
        self.highest_day = 0
        self.idem = {}  # caller -> key -> {"path","body": digest,"status","z": packed response}
        # History, for reading the fleet as it stood at the end of a past day (as_of) and as it was known (known).
        self.floor = 0  # the earliest day as_of and known may name, and the earliest day of a scan after an import
        self.horizon = None  # day of a baseline (an imported document), moment (horizon, 0); None for a native state
        self.seq = 0  # accepted requests so far; the order of same-day requests
        self.cur_seq = 0  # the sequence number of the request being applied
        self.hi_after = []  # highest accepted day after request number 1, 2, ...
        self.late = []  # (seq, deployment_id, day) of the scans accepted with a day below the highest
        self.dep_hist = {}  # deployment_id -> [(day, criticality, windows)] in order; the first entry is day 0
        # deployment_id -> [[day, seq, [(eco, pkg, version text | None), ...]]] sorted by (day, seq); the
        # list is what the scan changed from the scan before it in that order
        self.scan_hist = {}
        self.pkg_hist = {}  # deployment_id -> {(eco, pkg): [(day, seq, version text | None), ...]} derived from scan_hist
        self.exp_hist = {}  # deployment_id -> {advisory_id: [[opened_day, end_day | None], ...]}
        # advisory_id -> [[day, seq, ranges, severity, withdrawn 0|1, parsed ranges], ...] in order
        self.adv_hist = {}
        self.flag_seq = {}  # advisory_id -> the sequence number of its exploited flag
        self.acc = {}  # (deployment_id, advisory_id) -> [(from, until, seq), ...]
        self.base_open = {}  # (deployment_id, advisory_id) -> opened_day, exposures open at the horizon
        # deployment_id -> {advisory_id: [[opened_day, end_day], ...]}: exposures an imported document records as
        # over by its horizon; they are part of the baseline and never recomputed
        self.pre_exp = {}
        self.rebuild_indexes()

    # ---- derived data -------------------------------------------------
    def rebuild_indexes(self):
        self.tokens = {}
        for team_id, tok in self.teams.items():
            self.tokens[tok] = ("team", team_id)
        if self.feed_token is not None:
            self.tokens[self.feed_token] = ("feed",)
        if self.scanner_token is not None:
            self.tokens[self.scanner_token] = ("scanner",)
        if self.ops_token is not None:
            self.tokens[self.ops_token] = ("ops",)
        self.release_idx = {}  # (eco, pkg) -> {key: entry}
        for pk, entries in self.releases.items():
            idx = {}
            for e in entries:
                key = V.parse(pk[0], e["version"])
                if key is None:
                    raise ValueError("bad release version")
                idx.setdefault(key, e)
            self.release_idx[pk] = idx
        self.adv_by_pkg = {}
        self.adv_parsed = {}
        for adv_id, adv in self.advisories.items():
            self.index_advisory(adv_id, adv)

    def index_advisory(self, adv_id, adv):
        eco = adv["ecosystem"]
        self.adv_by_pkg.setdefault((eco, adv["package"]), []).append(adv_id)
        parsed = []
        for r in adv["ranges"]:
            lo = V.parse(eco, r["introduced"]) if r["introduced"] is not None else None
            hi = V.parse(eco, r["fixed"]) if r["fixed"] is not None else None
            if (r["introduced"] is not None and lo is None) or (r["fixed"] is not None and hi is None):
                raise ValueError("bad range bound")
            parsed.append((lo, hi))
        self.adv_parsed[adv_id] = parsed

    def in_advisory(self, adv_id, key):
        """True when the version key lies inside one of the advisory's ranges."""
        for lo, hi in self.adv_parsed[adv_id]:
            if (lo is None or not key < lo) and (hi is None or key < hi):
                return True
        return False

    def is_frozen(self, dep_id, day):
        for f in self.freezes.get(dep_id, ()):
            if f[0] <= day <= f[1]:
                return True
        return False

    # ---- history --------------------------------------------------------
    def start_history(self, dep_id):
        self.dep_hist[dep_id] = [(0, self.deployments[dep_id]["criticality"],
                                  list(self.deployments[dep_id]["windows"]))]

    def parse_ranges(self, eco, ranges):
        parsed = []
        for r in ranges:
            lo = V.parse(eco, r["introduced"]) if r["introduced"] is not None else None
            hi = V.parse(eco, r["fixed"]) if r["fixed"] is not None else None
            if (r["introduced"] is not None and lo is None) or (r["fixed"] is not None and hi is None):
                raise ValueError("bad range bound")
            parsed.append((lo, hi))
        return parsed

    def record_adv(self, adv_id, day, ranges, severity, withdrawn):
        a = self.advisories[adv_id]
        parsed = self.parse_ranges(a["ecosystem"], ranges)
        self.adv_hist.setdefault(adv_id, []).append(
            [day, self.cur_seq, [dict(r) for r in ranges], severity, withdrawn, parsed]
        )

    def seed_history(self):
        """The baseline of a state that arrives without history: it is what is known at day floor."""
        self.floor = self.highest_day
        self.horizon = self.highest_day
        self.seq = 0
        self.cur_seq = 0
        self.hi_after = []
        self.late = []
        self.flag_seq = {a: 0 for a in self.advisories}
        self.acc = {}
        self.dep_hist, self.scan_hist, self.pkg_hist, self.exp_hist = {}, {}, {}, {}
        self.adv_hist = {}
        self.base_open = {}
        self.pre_exp = {}
        for adv_id, a in self.advisories.items():
            self.record_adv(adv_id, a["published_day"], a["ranges"], a["severity"], 0)
        for dep_id, d in self.deployments.items():
            self.start_history(dep_id)
            lsd = d["last_scan_day"]
            if lsd is not None or d["packages"]:
                day0 = lsd if lsd is not None else 0
                self.scan_hist[dep_id] = [[day0, 0, [(e, p, v) for (e, p), v in sorted(d["packages"].items())]]]
                self.pkg_hist[dep_id] = {pk: [(day0, 0, v)] for pk, v in d["packages"].items()}
        for dep_id, exps in self.exposures.items():
            self.exp_hist[dep_id] = {adv: [[e["opened_day"], None]] for adv, e in exps.items()}
            for adv, e in exps.items():
                self.base_open[(dep_id, adv)] = e["opened_day"]

    def load_history_v3(self, h):
        """The history a stage-3 document carries: as_of may name any day from the document's own floor."""
        self.seed_history()
        floor = h["floor"]
        if not is_int(floor) or floor < 0 or floor > self.highest_day:
            raise ValueError("floor")
        self.floor = floor
        self.dep_hist = {}
        for k, v in h["dep"].items():
            if k not in self.deployments or not v:
                raise ValueError("history")
            self.dep_hist[k] = [(e[0], e[1], list(e[2])) for e in v]
        if set(self.dep_hist) != set(self.deployments):
            raise ValueError("history")
        by_day = {}
        for k, v in h["pkgs"].items():
            if k not in self.deployments:
                raise ValueError("history")
            for eco, pkg, entries in v:
                if eco not in ECOSYSTEMS:
                    raise ValueError("ecosystem")
                for day, ver in entries:
                    by_day.setdefault(k, {}).setdefault(day, []).append((eco, pkg, ver))
        self.scan_hist, self.pkg_hist = {}, {}
        for k in set(h["scans"]) | set(by_day):
            if k not in self.deployments:
                raise ValueError("history")
            days = sorted(h["scans"].get(k, ()))
            changes = by_day.get(k, {})
            sl = []
            for day in sorted(set(days) | set(changes)):
                diff = sorted(changes.get(day, ()), key=lambda x: (x[0], x[1]))
                n = days.count(day) or 1
                sl.append([day, 0, diff])
                for _ in range(n - 1):
                    sl.append([day, 0, []])
            if sl:
                self.scan_hist[k] = sl
        self.exp_hist, self.pre_exp = {}, {}
        for k, v in h["exp"].items():
            if k not in self.deployments:
                raise ValueError("history")
            for adv, ivs in v:
                if adv not in self.advisories:
                    raise ValueError("history")
                out = []
                for start, opened, fix_by, end in ivs:
                    out.append([opened, end])
                    if end is not None:
                        self.pre_exp.setdefault(k, {}).setdefault(adv, []).append([opened, end])
                    elif self.base_open.get((k, adv)) != opened:
                        raise ValueError("history")
                if out:
                    self.exp_hist.setdefault(k, {})[adv] = out
        for (k, adv), opened in self.base_open.items():
            if not any(iv[1] is None for iv in self.exp_hist.get(k, {}).get(adv, ())):
                raise ValueError("history")

    def record_change(self, dep_id, day):
        d = self.deployments[dep_id]
        self.dep_hist[dep_id].append((day, d["criticality"], list(d["windows"])))

    @staticmethod
    def diff(old, new):
        return [(pk[0], pk[1], new.get(pk)) for pk in sorted(set(old) | set(new)) if old.get(pk) != new.get(pk)]

    def record_scan(self, dep_id, day, old, new):
        """A scan that comes last in the order: what it changed from the packages the deployment ran."""
        diff = self.diff(old, new)
        log = self.pkg_log(dep_id)
        self.scan_hist.setdefault(dep_id, []).append([day, self.cur_seq, diff])
        if diff:
            for e, p, v in diff:
                log.setdefault((e, p), []).append((day, self.cur_seq, v))

    def pkg_log(self, dep_id):
        """The per-package timeline of a deployment; built from its scans the first time it is needed."""
        log = self.pkg_hist.get(dep_id)
        if log is None:
            sl = self.scan_hist.get(dep_id)
            log = self.pkg_hist[dep_id] = self.build_pkg_log(sl) if sl else {}
        return log

    def insert_scan(self, dep_id, day, new):
        """A late scan: put it in its place in the order, and rebuild the timeline of the deployment.
        Returns the packages the deployment runs after the last scan."""
        sl = self.scan_hist.setdefault(dep_id, [])
        i = bisect_right(sl, day, key=_first)
        before = {}
        for e in sl[:i]:
            self.apply_diff(before, e[2])
        if i < len(sl):
            after = dict(before)
            self.apply_diff(after, sl[i][2])
            sl[i] = [sl[i][0], sl[i][1], self.diff(new, after)]
        sl.insert(i, [day, self.cur_seq, self.diff(before, new)])
        self.late.append((self.cur_seq, dep_id, day))
        final = {}
        self.pkg_hist[dep_id] = self.build_pkg_log(sl, final)
        return final

    @staticmethod
    def apply_diff(state, diff):
        for e, p, v in diff:
            if v is None:
                state.pop((e, p), None)
            else:
                state[(e, p)] = v

    @staticmethod
    def build_pkg_log(sl, final=None, exclude=None):
        """The per-package timeline of a deployment from its scans, leaving out the scans whose seq is in exclude.
        When final is a dict, it receives the packages after the last scan that is left."""
        log = {}
        if not exclude:
            state = final if final is not None else {}
            for day, seq, diff in sl:
                for e, p, v in diff:
                    log.setdefault((e, p), []).append((day, seq, v))
                    if v is None:
                        state.pop((e, p), None)
                    else:
                        state[(e, p)] = v
            return log
        state = {}
        seen = {}
        for day, seq, diff in sl:
            State.apply_diff(state, diff)
            if seq in exclude:
                continue
            for pk in set(state) | set(seen):
                v = state.get(pk)
                if seen.get(pk) != v:
                    log.setdefault(pk, []).append((day, seq, v))
            seen = dict(state)
        if final is not None:
            final.update(seen)
        return log

    def record_open(self, dep_id, adv_id, day):
        self.exp_hist.setdefault(dep_id, {}).setdefault(adv_id, []).append([day, None])

    def record_close(self, dep_id, adv_id, day):
        ivs = self.exp_hist[dep_id][adv_id]
        if ivs[-1][0] == day:
            ivs.pop()  # opened and closed on the same day: no day ever shows it
            if not ivs:
                del self.exp_hist[dep_id][adv_id]
                if not self.exp_hist[dep_id]:
                    del self.exp_hist[dep_id]
        else:
            ivs[-1][1] = day

    def _pair_intervals(self, dep_id, adv_id, vlog, eco):
        """The intervals [opened_day, end_day | None] in which one deployment is exposed to one advisory."""
        alog = self.adv_hist[adv_id]
        i = j = 0
        nv, na = len(vlog), len(alog)
        ver = cov = None
        keys = {}
        base = self.base_open.get((dep_id, adv_id))
        prev, start = base is not None, base
        out = []
        while i < nv or j < na:
            mv = (vlog[i][0], vlog[i][1]) if i < nv else None
            ma = (alog[j][0], alog[j][1]) if j < na else None
            m = mv if ma is None or (mv is not None and mv <= ma) else ma
            if mv == m:
                ver = vlog[i][2]
                i += 1
            if ma == m:
                cov = None if alog[j][4] else alog[j][5]
                j += 1
            if m[1] == 0:
                continue  # the baseline: what holds at the horizon is base_open
            hold = False
            if ver is not None and cov is not None:
                key = keys.get(ver)
                if key is None:
                    key = keys[ver] = V.parse(eco, ver)
                for lo, hi in cov:
                    if (lo is None or not key < lo) and (hi is None or key < hi):
                        hold = True
                        break
            if hold and not prev:
                prev, start = True, m[0]
            elif prev and not hold:
                prev = False
                if start != m[0]:
                    out.append([start, m[0]])
        if prev:
            out.append([start, None])
        return out

    def compute_intervals(self, dep_id, pkg_log):
        out = {}
        for pk, vlog in pkg_log.items():
            for adv_id in self.adv_by_pkg.get(pk, ()):
                ivs = self._pair_intervals(dep_id, adv_id, vlog, pk[0])
                if ivs:
                    out[adv_id] = ivs
        for adv_id, ivs in self.pre_exp.get(dep_id, {}).items():
            out[adv_id] = [list(iv) for iv in ivs] + out.get(adv_id, [])
        return out

    def set_intervals(self, dep_id, intervals):
        """Replace the exposure history of a deployment, and the exposures that hold now with it."""
        if intervals:
            self.exp_hist[dep_id] = intervals
        else:
            self.exp_hist.pop(dep_id, None)
        now = {adv: {"opened_day": ivs[-1][0]} for adv, ivs in intervals.items() if ivs[-1][1] is None}
        if now:
            self.exposures[dep_id] = now
        else:
            self.exposures.pop(dep_id, None)

    def attrs_at(self, dep_id, d):
        """(criticality, windows) the deployment had at the end of day d."""
        log = self.dep_hist[dep_id]
        i = bisect_right(log, d, key=_first)
        e = log[i - 1] if i else log[0]
        return e[1], e[2]

    def last_scan_at(self, dep_id, d):
        sl = self.scan_hist.get(dep_id)
        if not sl:
            return None
        i = bisect_right(sl, d, key=_first)
        return sl[i - 1][0] if i else None

    @staticmethod
    def packages_in(log, d):
        """{(eco, pkg): version text} a per-package timeline gives at the end of day d."""
        out = {}
        for pk, entries in log.items():
            i = bisect_right(entries, d, key=_first)
            if i:
                v = entries[i - 1][2]
                if v is not None:
                    out[pk] = v
        return out

    def packages_at(self, dep_id, d):
        return self.packages_in(self.pkg_log(dep_id), d)

    def severity_at(self, adv_id, d):
        log = self.adv_hist[adv_id]
        i = bisect_right(log, d, key=_first)
        return log[(i - 1) if i else 0][3]

    def known_cut(self, known):
        """The requests with a sequence number up to the result were accepted before the first request with a
        day above `known`."""
        return bisect_right(self.hi_after, known)

    def accepted_until(self, dep_id, adv_id, d):
        best = None
        for frm, until, _ in self.acc.get((dep_id, adv_id), ()):
            if frm <= d <= until and (best is None or until > best):
                best = until
        return best

    @staticmethod
    def open_at(intervals, d):
        """The interval of an exposure that is open at the end of day d, or None."""
        for iv in intervals:
            if iv[0] <= d and (iv[1] is None or iv[1] > d):
                return iv
        return None

    def history_to_dict(self):
        return {
            "floor": self.floor,
            "horizon": self.horizon,
            "seq": self.seq,
            "hi": list(self.hi_after),
            "late": [list(x) for x in self.late],
            "flags": dict(self.flag_seq),
            "dep": {k: [[e[0], e[1], list(e[2])] for e in v] for k, v in self.dep_hist.items()},
            "scans": {k: [[e[0], e[1], [list(x) for x in e[2]]] for e in v] for k, v in self.scan_hist.items()},
            "exp": {
                k: [[adv, [list(iv) for iv in ivs]] for adv, ivs in sorted(v.items())]
                for k, v in self.exp_hist.items()
            },
            "adv": {k: [list(e[:5]) for e in v] for k, v in self.adv_hist.items()},
            "acc": [[d, a, f, u, q] for (d, a), v in sorted(self.acc.items()) for f, u, q in v],
            "base": [[d, a, o] for (d, a), o in sorted(self.base_open.items())],
            "pre": [[d, a, [list(iv) for iv in ivs]] for d, v in sorted(self.pre_exp.items())
                    for a, ivs in sorted(v.items())],
        }

    def load_history(self, h):
        for k in ("floor", "seq"):
            if not is_int(h[k]):
                raise ValueError(k)
        self.floor = h["floor"]
        self.horizon = h["horizon"]
        if self.horizon is not None and not is_int(self.horizon):
            raise ValueError("horizon")
        self.seq = h["seq"]
        self.cur_seq = self.seq
        self.hi_after = [int(x) for x in h["hi"]]
        if len(self.hi_after) > self.seq:
            raise ValueError("hi")
        self.late = [(x[0], x[1], x[2]) for x in h["late"]]
        self.flag_seq = {str(k): int(v) for k, v in h["flags"].items()}
        self.dep_hist = {}
        for k, v in h["dep"].items():
            if k not in self.deployments or not v:
                raise ValueError("history")
            self.dep_hist[k] = [(e[0], e[1], list(e[2])) for e in v]
        if set(self.dep_hist) != set(self.deployments):
            raise ValueError("history")
        self.scan_hist = {}
        self.pkg_hist = {}
        for k, v in h["scans"].items():
            if k not in self.deployments:
                raise ValueError("history")
            sl = []
            for day, seq, diff in v:
                for e, _, _ in diff:
                    if e not in ECOSYSTEMS:
                        raise ValueError("ecosystem")
                sl.append([day, seq, [(e, p, ver) for e, p, ver in diff]])
            self.scan_hist[k] = sl
        self.exp_hist = {
            k: {adv: [[iv[0], iv[1]] for iv in ivs] for adv, ivs in v}
            for k, v in h["exp"].items()
        }
        self.adv_hist = {}
        for adv_id, v in h["adv"].items():
            if adv_id not in self.advisories:
                raise ValueError("history")
            for day, seq, ranges, sev, wd in v:
                self.cur_seq = seq
                self.record_adv(adv_id, day, ranges, sev, wd)
        self.cur_seq = self.seq
        if set(self.adv_hist) != set(self.advisories):
            raise ValueError("history")
        self.acc = {}
        for d, a, f, u, q in h["acc"]:
            self.acc.setdefault((d, a), []).append((f, u, q))
        self.base_open = {(d, a): o for d, a, o in h["base"]}
        self.pre_exp = {}
        for d, a, ivs in h.get("pre", ()):
            self.pre_exp.setdefault(d, {})[a] = [[iv[0], iv[1]] for iv in ivs]

    # ---- serialisation ------------------------------------------------
    def to_dict(self):
        return {
            "teams": dict(self.teams),
            "feed_token": self.feed_token,
            "scanner_token": self.scanner_token,
            "ops_token": self.ops_token,
            "used_tokens": sorted(self.used_tokens),
            "deployments": {
                k: {
                    "team_id": d["team_id"],
                    "criticality": d["criticality"],
                    "windows": list(d["windows"]),
                    "packages": [[e, p, v] for (e, p), v in sorted(d["packages"].items())],
                    "last_scan_day": d["last_scan_day"],
                }
                for k, d in self.deployments.items()
            },
            "releases": [
                {
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "versions": [
                        {"version": e["version"], "yanked_day": e["yanked_day"], "requires": copy_requires(e["requires"])}
                        for e in entries
                    ],
                }
                for pk, entries in sorted(self.releases.items())
            ],
            "advisories": {
                k: {
                    "advisory_id": a["advisory_id"],
                    "ecosystem": a["ecosystem"],
                    "package": a["package"],
                    "ranges": [dict(r) for r in a["ranges"]],
                    "severity": a["severity"],
                    "likelihood": a["likelihood"],
                    "published_day": a["published_day"],
                    "exploited_day": a["exploited_day"],
                    "amended_day": a["amended_day"],
                    "withdrawn_day": a["withdrawn_day"],
                }
                for k, a in self.advisories.items()
            },
            "exposures": {
                dep: {adv: {"opened_day": e["opened_day"]} for adv, e in exps.items()}
                for dep, exps in self.exposures.items()
            },
            "freezes": {dep: [list(f) for f in fs] for dep, fs in self.freezes.items()},
            "plans": {
                str(day): {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for day, p in self.plans.items()
            },
            "highest_day": self.highest_day,
            "idem": {caller: dict(keys) for caller, keys in self.idem.items()},
            "history": self.history_to_dict(),
        }

    @staticmethod
    def from_dict(d, history=True):
        """Rebuild a state from to_dict() output. Raises on anything malformed.

        history=False builds the state without the history of the document (a stage-1, 2 or 3 document)."""
        s = State()
        s.teams = {str(k): str(v) for k, v in d["teams"].items()}
        s.feed_token = d["feed_token"]
        s.scanner_token = d["scanner_token"]
        s.ops_token = d["ops_token"]
        s.used_tokens = set(d["used_tokens"])
        s.deployments = {}
        for k, x in d["deployments"].items():
            pk = {}
            for e, p, v in x["packages"]:
                if e not in ECOSYSTEMS:
                    raise ValueError("ecosystem")
                pk[(e, p)] = v
            s.deployments[k] = {
                "team_id": x["team_id"],
                "criticality": x["criticality"],
                "windows": list(x["windows"]),
                "packages": pk,
                "last_scan_day": x["last_scan_day"],
            }
        s.releases = {}
        for r in d["releases"]:
            if r["ecosystem"] not in ECOSYSTEMS:
                raise ValueError("ecosystem")
            s.releases[(r["ecosystem"], r["package"])] = [
                {"version": v["version"], "yanked_day": v["yanked_day"], "requires": copy_requires(v.get("requires", []))}
                for v in r["versions"]
            ]
        s.advisories = {}
        for k, a in d["advisories"].items():
            if a["ecosystem"] not in ECOSYSTEMS:
                raise ValueError("ecosystem")
            s.advisories[k] = {
                "advisory_id": a["advisory_id"],
                "ecosystem": a["ecosystem"],
                "package": a["package"],
                "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in a["ranges"]],
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
                "amended_day": a.get("amended_day"),
                "withdrawn_day": a.get("withdrawn_day"),
            }
        s.exposures = {
            dep: {adv: {"opened_day": e["opened_day"]} for adv, e in exps.items()}
            for dep, exps in d["exposures"].items()
        }
        s.freezes = {dep: [[f[0], f[1], f[2]] for f in fs] for dep, fs in d["freezes"].items()}
        s.plans = {}
        for day, p in d["plans"].items():
            s.plans[int(day)] = {
                "day": p["day"],
                "slots": p["slots"],
                "upgrades": [
                    {
                        "deployment_id": u["deployment_id"],
                        "ecosystem": u["ecosystem"],
                        "package": u["package"],
                        "version": u["version"],
                    }
                    for u in p["upgrades"]
                ],
            }
        s.highest_day = d["highest_day"]
        if not is_int(s.highest_day):
            raise ValueError("highest_day")
        s.idem = {}
        for caller, keys in d["idem"].items():
            s.idem[caller] = {
                key: {"path": r["path"], "body": r["body"], "status": r["status"], "z": r["z"]}
                for key, r in keys.items()
            }
        s.rebuild_indexes()
        if history == 3 and d.get("history") is not None:
            s.load_history_v3(d["history"])
        elif history is True and d.get("history") is not None:
            s.load_history(d["history"])
        else:
            s.seed_history()
        return s

    @staticmethod
    def from_stage1_dict(d):
        """Rebuild a state from the state part of a stage-1 export: every package is in plain."""
        v2 = {
            "teams": d["teams"],
            "feed_token": d["feed_token"],
            "scanner_token": d["scanner_token"],
            "ops_token": d["ops_token"],
            "used_tokens": d["used_tokens"],
            "deployments": {
                k: {
                    "team_id": x["team_id"],
                    "criticality": x["criticality"],
                    "windows": x["windows"],
                    "packages": [["plain", p, v] for p, v in sorted(x["packages"].items())],
                    "last_scan_day": x["last_scan_day"],
                }
                for k, x in d["deployments"].items()
            },
            "releases": [
                {
                    "ecosystem": "plain",
                    "package": p,
                    "versions": [{"version": v, "yanked_day": None, "requires": []} for v in vs],
                }
                for p, vs in sorted(d["releases"].items())
            ],
            "advisories": {
                k: dict(a, ecosystem="plain") for k, a in d["advisories"].items()
            },
            "exposures": d["exposures"],
            "freezes": {},
            "plans": {
                day: {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u, ecosystem="plain") for u in p["upgrades"]],
                }
                for day, p in d["plans"].items()
            },
            "highest_day": d["highest_day"],
            "idem": {
                caller: {
                    key: {
                        "path": r["path"],
                        "body": digest(r["body"]),
                        "status": r["status"],
                        "z": pack_resp(r["resp"]),
                    }
                    for key, r in keys.items()
                }
                for caller, keys in d["idem"].items()
            },
        }
        return State.from_dict(v2, history=False)


def state_from_reset(body):
    """Build a fresh State from a validated reset body."""
    s = State()
    for t in body["teams"]:
        s.teams[t["team_id"]] = t["token"]
        s.used_tokens.add(t["token"])
    s.feed_token = body["feed_token"]
    s.scanner_token = body["scanner_token"]
    s.ops_token = body["ops_token"]
    s.used_tokens.update([s.feed_token, s.scanner_token, s.ops_token])
    for d in body["deployments"]:
        s.deployments[d["deployment_id"]] = {
            "team_id": d["team_id"],
            "criticality": d["criticality"],
            "windows": sorted(d["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
        s.start_history(d["deployment_id"])
    s.rebuild_indexes()
    return s
