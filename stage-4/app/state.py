"""In-memory state of the exposure service and its JSON (de)serialisation (stage 2)."""

import base64
import hashlib
import json
import zlib
from bisect import bisect_right

from . import versions as V

FORMAT = "exposure-state-v3"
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
        self.exposures = {}  # deployment_id -> {advisory_id: {"opened_day","fix_by"}}
        self.freezes = {}  # deployment_id -> [[from, until, day], ...]
        self.plans = {}  # day -> plan
        self.highest_day = 0
        self.idem = {}  # caller -> key -> {"path","body": digest,"status","z": packed response}
        # History, for reading the fleet as it stood at the end of a past day (as_of).
        self.floor = 0  # the earliest day as_of may name (the highest day an imported stage-1/2 document records)
        self.dep_hist = {}  # deployment_id -> [(day, criticality, windows)] in order; the first entry is day 0
        self.scan_hist = {}  # deployment_id -> [scan day, ...] in order
        self.pkg_hist = {}  # deployment_id -> {(eco, pkg): [(day, version text | None), ...]} changes only
        self.exp_hist = {}  # deployment_id -> {advisory_id: [[start, opened_day, fix_by, end | None], ...]}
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

    def seed_history(self):
        """History of a state that arrives without any: the state as it is stands for every day from now on."""
        self.floor = self.highest_day
        self.dep_hist, self.scan_hist, self.pkg_hist, self.exp_hist = {}, {}, {}, {}
        for dep_id, d in self.deployments.items():
            self.start_history(dep_id)
            lsd = d["last_scan_day"]
            if lsd is not None:
                self.scan_hist[dep_id] = [lsd]
            if d["packages"]:
                self.pkg_hist[dep_id] = {pk: [(lsd or 0, v)] for pk, v in d["packages"].items()}
        for dep_id, exps in self.exposures.items():
            self.exp_hist[dep_id] = {
                adv: [[0, e["opened_day"], e["fix_by"], None]] for adv, e in exps.items()
            }

    def record_change(self, dep_id, day):
        d = self.deployments[dep_id]
        self.dep_hist[dep_id].append((day, d["criticality"], list(d["windows"])))

    def record_scan(self, dep_id, day, old, new):
        self.scan_hist.setdefault(dep_id, []).append(day)
        log = None
        for pk, v in new.items():
            if old.get(pk) != v:
                if log is None:
                    log = self.pkg_hist.setdefault(dep_id, {})
                log.setdefault(pk, []).append((day, v))
        for pk in old:
            if pk not in new:
                if log is None:
                    log = self.pkg_hist.setdefault(dep_id, {})
                log.setdefault(pk, []).append((day, None))

    def record_open(self, dep_id, adv_id, day, fix_by):
        self.exp_hist.setdefault(dep_id, {}).setdefault(adv_id, []).append([day, day, fix_by, None])

    def record_close(self, dep_id, adv_id, day):
        self.exp_hist[dep_id][adv_id][-1][3] = day

    def attrs_at(self, dep_id, d):
        """(criticality, windows) the deployment had at the end of day d."""
        log = self.dep_hist[dep_id]
        i = bisect_right(log, d, key=_first)
        e = log[i - 1] if i else log[0]
        return e[1], e[2]

    def last_scan_at(self, dep_id, d):
        days = self.scan_hist.get(dep_id)
        if not days:
            return None
        i = bisect_right(days, d)
        return days[i - 1] if i else None

    def packages_at(self, dep_id, d):
        """{(eco, pkg): version text} the latest scan up to day d reported."""
        out = {}
        for pk, log in self.pkg_hist.get(dep_id, {}).items():
            i = bisect_right(log, d, key=_first)
            if i:
                v = log[i - 1][1]
                if v is not None:
                    out[pk] = v
        return out

    @staticmethod
    def open_at(intervals, d):
        """The interval of an exposure that is open at the end of day d, or None."""
        for iv in intervals:
            if iv[0] <= d and (iv[3] is None or iv[3] > d):
                return iv
        return None

    def history_to_dict(self):
        return {
            "floor": self.floor,
            "dep": {k: [[e[0], e[1], list(e[2])] for e in v] for k, v in self.dep_hist.items()},
            "scans": {k: list(v) for k, v in self.scan_hist.items()},
            "pkgs": {
                k: [[pk[0], pk[1], [[e[0], e[1]] for e in log]] for pk, log in sorted(v.items())]
                for k, v in self.pkg_hist.items()
            },
            "exp": {
                k: [[adv, [list(iv) for iv in ivs]] for adv, ivs in sorted(v.items())]
                for k, v in self.exp_hist.items()
            },
        }

    def load_history(self, h):
        floor = h["floor"]
        if not is_int(floor):
            raise ValueError("floor")
        self.floor = floor
        self.dep_hist = {}
        for k, v in h["dep"].items():
            if k not in self.deployments or not v:
                raise ValueError("history")
            self.dep_hist[k] = [(e[0], e[1], list(e[2])) for e in v]
        if set(self.dep_hist) != set(self.deployments):
            raise ValueError("history")
        self.scan_hist = {k: list(v) for k, v in h["scans"].items()}
        self.pkg_hist = {}
        for k, v in h["pkgs"].items():
            log = {}
            for eco, pkg, entries in v:
                if eco not in ECOSYSTEMS:
                    raise ValueError("ecosystem")
                log[(eco, pkg)] = [(e[0], e[1]) for e in entries]
            self.pkg_hist[k] = log
        self.exp_hist = {
            k: {adv: [[iv[0], iv[1], iv[2], iv[3]] for iv in ivs] for adv, ivs in v}
            for k, v in h["exp"].items()
        }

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
                }
                for k, a in self.advisories.items()
            },
            "exposures": {
                dep: {adv: dict(e) for adv, e in exps.items()}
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
    def from_dict(d):
        """Rebuild a state from to_dict() output. Raises on anything malformed."""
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
            }
        s.exposures = {
            dep: {adv: {"opened_day": e["opened_day"], "fix_by": e["fix_by"]} for adv, e in exps.items()}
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
        if d.get("history") is not None:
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
        return State.from_dict(v2)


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
