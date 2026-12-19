"""In-memory state of the exposure service and its JSON (de)serialisation."""

from . import versions as V

FORMAT = "exposure-state-v1"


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
        # deployment_id -> {"team_id","criticality","windows","packages":{pkg:ver},"last_scan_day"}
        self.deployments = {}
        self.releases = {}  # package -> [version, ...] in release order
        self.advisories = {}  # advisory_id -> record (as returned by the API)
        self.exposures = {}  # deployment_id -> {advisory_id: {"opened_day","fix_by"}}
        self.plans = {}  # day -> plan
        self.highest_day = 0
        self.idem = {}  # caller -> key -> {"path","body","status","resp"}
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
        self.release_set = set()
        for pkg, vs in self.releases.items():
            for v in vs:
                self.release_set.add((pkg, v))
        self.adv_by_pkg = {}
        self.adv_parsed = {}
        for adv_id, adv in self.advisories.items():
            self.index_advisory(adv_id, adv)

    def index_advisory(self, adv_id, adv):
        self.adv_by_pkg.setdefault(adv["package"], []).append(adv_id)
        parsed = []
        for r in adv["ranges"]:
            lo = V.parse_version(r["introduced"]) if r["introduced"] is not None else None
            hi = V.parse_version(r["fixed"]) if r["fixed"] is not None else None
            parsed.append({"introduced": lo, "fixed": hi})
        self.adv_parsed[adv_id] = parsed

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
                    "packages": dict(d["packages"]),
                    "last_scan_day": d["last_scan_day"],
                }
                for k, d in self.deployments.items()
            },
            "releases": {k: list(v) for k, v in self.releases.items()},
            "advisories": {
                k: {
                    "advisory_id": a["advisory_id"],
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
            "plans": {
                str(day): {
                    "day": p["day"],
                    "slots": p["slots"],
                    "upgrades": [dict(u) for u in p["upgrades"]],
                }
                for day, p in self.plans.items()
            },
            "highest_day": self.highest_day,
            "idem": {
                caller: {
                    key: {"path": r["path"], "body": r["body"], "status": r["status"], "resp": r["resp"]}
                    for key, r in keys.items()
                }
                for caller, keys in self.idem.items()
            },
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
            s.deployments[k] = {
                "team_id": x["team_id"],
                "criticality": x["criticality"],
                "windows": list(x["windows"]),
                "packages": dict(x["packages"]),
                "last_scan_day": x["last_scan_day"],
            }
        s.releases = {k: list(v) for k, v in d["releases"].items()}
        s.advisories = {}
        for k, a in d["advisories"].items():
            s.advisories[k] = {
                "advisory_id": a["advisory_id"],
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
        s.plans = {}
        for day, p in d["plans"].items():
            s.plans[int(day)] = {
                "day": p["day"],
                "slots": p["slots"],
                "upgrades": [
                    {"deployment_id": u["deployment_id"], "package": u["package"], "version": u["version"]}
                    for u in p["upgrades"]
                ],
            }
        s.highest_day = d["highest_day"]
        if not is_int(s.highest_day):
            raise ValueError("highest_day")
        s.idem = {}
        for caller, keys in d["idem"].items():
            s.idem[caller] = {
                key: {"path": r["path"], "body": r["body"], "status": r["status"], "resp": r["resp"]}
                for key, r in keys.items()
            }
        s.rebuild_indexes()
        return s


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
