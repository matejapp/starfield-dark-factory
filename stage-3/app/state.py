"""In-memory state of the exposure service and its JSON (de)serialisation (stage 2)."""

import base64
import hashlib
import json
import zlib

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
    s.rebuild_indexes()
    return s
