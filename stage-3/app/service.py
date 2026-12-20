"""Request handling for the exposure service: routing, checks, operations, durability."""

import hashlib
import hmac
import inspect
import json
import os
import re
import threading
from urllib.parse import parse_qsl, unquote

from . import versions as V
from .journal import Journal
from .state import (
    ECOSYSTEMS, FORMAT, FORMAT_V1, FORMAT_V2, ApiError, State, copy_requires, digest, fix_offset, invalid,
    is_int, pack_resp, state_from_reset, unpack_resp,
)

EXPORT_KEY = b"exposure-stage3-export-key-v3"
EXPORT_KEY_V2 = b"exposure-stage2-export-key-v2"
EXPORT_KEY_V1 = b"exposure-stage1-export-key-v1"

# (method, path regex, operation, callers allowed, needs Idempotency-Key)
ROUTES = [
    ("POST", r"/tokens", "tokens", ("ops",), True),
    ("POST", r"/releases", "releases", ("feed",), True),
    ("POST", r"/advisories", "advisories", ("feed",), True),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",), True),
    ("GET", r"/advisories/([^/]+)", "get_advisory", ("ops",), False),
    ("POST", r"/deployments/([^/]+)/scans", "scans", ("scanner",), True),
    ("GET", r"/deployments/([^/]+)", "get_deployment", ("ops", "team"), False),
    ("POST", r"/deployments/([^/]+)/changes", "changes", ("ops",), True),
    ("GET", r"/exposures", "list_exposures", ("ops", "team"), False),
    ("POST", r"/plans", "plans", ("ops",), True),
    ("GET", r"/summary", "summary", ("ops",), False),
]
ROUTES += [
    ("POST", r"/yanks", "yanks", ("feed",), True),
    ("POST", r"/freezes", "freezes", ("team", "ops"), True),
]
ROUTES = [(m, re.compile(p), op, who, idem) for (m, p, op, who, idem) in ROUTES]
DEPLOYMENT_OPS = ("scans", "get_deployment", "changes")
ADVISORY_OPS = ("exploited", "get_advisory")


# ---------------------------------------------------------------- validation
def _obj(body, required, optional=()):
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    for k in body:
        if k not in required and k not in optional:
            raise invalid("unknown field: %s" % k)
    for k in required:
        if k not in body:
            raise invalid("missing field: %s" % k)
    return body


def _day(x, name="day"):
    if not is_int(x) or x < 0:
        raise invalid("%s must be an integer of 0 or more" % name)
    return x


def _version(eco, x, name="version"):
    if V.parse(eco, x) is None:
        raise invalid("%s is not a valid %s version" % (name, eco))
    return x


def _eco(b):
    eco = b.get("ecosystem", "plain")
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise invalid("unknown ecosystem")
    return eco


def _package(x):
    if not V.is_package_name(x):
        raise invalid("invalid package name")
    return x


def _id(x, name):
    if not V.is_id(x):
        raise invalid("invalid %s" % name)
    return x


def _criticality(x):
    if not is_int(x) or x < 1 or x > 5:
        raise invalid("criticality must be an integer from 1 to 5")
    return x


def _windows(x):
    if not isinstance(x, list) or not x:
        raise invalid("windows must be a non-empty list")
    for w in x:
        if not is_int(w) or w < 0 or w > 6:
            raise invalid("windows hold integers from 0 to 6")
    if len(set(x)) != len(x):
        raise invalid("windows must be distinct")
    return sorted(x)


def _token_str(x):
    if not isinstance(x, str) or not x:
        raise invalid("token must be a non-empty string")
    return x


def validate_tokens(b):
    keys = [k for k in ("role", "team_id") if k in b]
    _obj(b, ("token", "day"), ("role", "team_id"))
    if len(keys) != 1:
        raise invalid("name exactly one of role and team_id")
    _token_str(b["token"])
    _day(b["day"])
    if "role" in b:
        if b["role"] not in ("feed", "scanner"):
            raise invalid("role must be feed or scanner")
        return {"token": b["token"], "day": b["day"], "role": b["role"]}
    _id(b["team_id"], "team_id")
    return {"token": b["token"], "day": b["day"], "team_id": b["team_id"]}


def validate_requires(eco, own, reqs):
    if not isinstance(reqs, list) or len(reqs) > 10:
        raise invalid("requires must be a list of at most 10 requirements")
    out, seen = [], set()
    for r in reqs:
        _obj(r, ("package", "range"))
        pkg = _package(r["package"])
        if pkg == own:
            raise invalid("a release cannot require its own package")
        if pkg in seen:
            raise invalid("a package may be required at most once")
        seen.add(pkg)
        rng = r["range"]
        _obj(rng, ("introduced", "fixed"))
        lo, hi = rng["introduced"], rng["fixed"]
        if lo is not None:
            _version(eco, lo, "introduced")
        if hi is not None:
            _version(eco, hi, "fixed")
        if lo is not None and hi is not None and not V.parse(eco, lo) < V.parse(eco, hi):
            raise invalid("introduced must be older than fixed")
        out.append({"package": pkg, "range": {"introduced": lo, "fixed": hi}})
    return out


def validate_releases(b):
    _obj(b, ("package", "version", "day"), ("ecosystem", "requires"))
    eco = _eco(b)
    package = _package(b["package"])
    out = {
        "ecosystem": eco,
        "package": package,
        "version": _version(eco, b["version"]),
        "day": _day(b["day"]),
        "requires": validate_requires(eco, package, b["requires"]) if "requires" in b else [],
    }
    return out


def validate_yanks(b):
    _obj(b, ("package", "version", "day"), ("ecosystem",))
    eco = _eco(b)
    return {
        "ecosystem": eco,
        "package": _package(b["package"]),
        "version": _version(eco, b["version"]),
        "day": _day(b["day"]),
    }


def validate_freezes(b):
    _obj(b, ("deployment_id", "from", "until", "day"))
    _id(b["deployment_id"], "deployment_id")
    day, frm, until = _day(b["day"]), _day(b["from"], "from"), _day(b["until"], "until")
    if frm < day or until < frm:
        raise invalid("from must be at least day, and until at least from")
    return {"deployment_id": b["deployment_id"], "from": frm, "until": until, "day": day}


def validate_advisories(b):
    _obj(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
    eco = _eco(b)
    _id(b["advisory_id"], "advisory_id")
    _package(b["package"])
    rs = b["ranges"]
    if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    ranges = []
    for r in rs:
        _obj(r, ("introduced", "fixed"))
        lo, hi = r["introduced"], r["fixed"]
        if lo is not None:
            _version(eco, lo, "introduced")
        if hi is not None:
            _version(eco, hi, "fixed")
        if lo is not None and hi is not None and not V.parse(eco, lo) < V.parse(eco, hi):
            raise invalid("introduced must be older than fixed")
        ranges.append({"introduced": lo, "fixed": hi})
    sev, lik = b["severity"], b["likelihood"]
    if not is_int(sev) or sev < 0 or sev > 100:
        raise invalid("severity must be an integer from 0 to 100")
    if not is_int(lik) or lik < 0 or lik > 1000:
        raise invalid("likelihood must be an integer from 0 to 1000")
    return {
        "advisory_id": b["advisory_id"],
        "ecosystem": eco,
        "package": b["package"],
        "ranges": ranges,
        "severity": sev,
        "likelihood": lik,
        "day": _day(b["day"]),
    }


def validate_exploited(b):
    _obj(b, ("day",))
    return {"day": _day(b["day"])}


def validate_scans(b):
    _obj(b, ("day", "packages"))
    pk = b["packages"]
    if not isinstance(pk, list):
        raise invalid("packages must be a list")
    out, seen = [], set()
    for p in pk:
        _obj(p, ("package", "version"), ("ecosystem",))
        eco = _eco(p)
        _package(p["package"])
        _version(eco, p["version"])
        if (eco, p["package"]) in seen:
            raise invalid("package listed twice")
        seen.add((eco, p["package"]))
        out.append({"ecosystem": eco, "package": p["package"], "version": p["version"]})
    return {"day": _day(b["day"]), "packages": out}


def validate_changes(b):
    _obj(b, ("day",), ("criticality", "windows"))
    if "criticality" not in b and "windows" not in b:
        raise invalid("a change needs criticality or windows")
    out = {"day": _day(b["day"])}
    if "criticality" in b:
        out["criticality"] = _criticality(b["criticality"])
    if "windows" in b:
        out["windows"] = _windows(b["windows"])
    return out


def validate_plans(b):
    _obj(b, ("day", "slots"))
    s = b["slots"]
    if not is_int(s) or s < 0 or s > 1000:
        raise invalid("slots must be an integer from 0 to 1000")
    return {"day": _day(b["day"]), "slots": s}


VALIDATORS = {
    "tokens": validate_tokens,
    "releases": validate_releases,
    "advisories": validate_advisories,
    "exploited": validate_exploited,
    "scans": validate_scans,
    "changes": validate_changes,
    "plans": validate_plans,
    "yanks": validate_yanks,
    "freezes": validate_freezes,
}


def validate_reset(b):
    _obj(b, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
        raise invalid("teams and deployments must be lists")
    tokens = set()

    def add_token(t):
        _token_str(t)
        if t in tokens:
            raise invalid("tokens must be unique")
        tokens.add(t)

    team_ids = set()
    for t in b["teams"]:
        _obj(t, ("team_id", "token"))
        _id(t["team_id"], "team_id")
        if t["team_id"] in team_ids:
            raise invalid("team ids must be unique")
        team_ids.add(t["team_id"])
        add_token(t["token"])
    for k in ("feed_token", "scanner_token", "ops_token"):
        add_token(b[k])
    dep_ids = set()
    for d in b["deployments"]:
        _obj(d, ("deployment_id", "team_id", "criticality", "windows"))
        _id(d["deployment_id"], "deployment_id")
        if d["deployment_id"] in dep_ids:
            raise invalid("deployment ids must be unique")
        dep_ids.add(d["deployment_id"])
        if not isinstance(d["team_id"], str) or d["team_id"] not in team_ids:
            raise invalid("deployment team_id must be a listed team")
        _criticality(d["criticality"])
        _windows(d["windows"])
    return b


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _sign(state_dict, key=EXPORT_KEY):
    return hmac.new(key, canonical(state_dict).encode("utf-8"), hashlib.sha256).hexdigest()


class Raw:
    """A non-JSON response body."""

    def __init__(self, data, content_type):
        self.data = data
        self.content_type = content_type


_PLACEHOLDER = (
    b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Exposure dashboard</title></head>"
    b"<body><h1>Exposure dashboard</h1></body></html>"
)


def _load_dashboard():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), "rb") as f:
            return f.read()
    except OSError:
        return _PLACEHOLDER


def _get_planner():
    from app.planner import make_plan

    return make_plan


def _caller_id(caller):
    if caller[0] == "team":
        return "team:" + caller[1]
    return "role:" + caller[0]


# ------------------------------------------------------------------- service
class Service:
    def __init__(self, data_dir):
        self.lock = threading.RLock()
        self.journal = Journal(data_dir)
        self.state = State()
        self.dashboard = _load_dashboard()
        self._replay()
        self.journal.open_append()

    # ---- durability ---------------------------------------------------
    def _replay(self):
        for e in self.journal.read_all():
            try:
                k = e["k"]
                if k == "reset":
                    self.state = state_from_reset(e["body"])
                elif k == "snapshot":
                    self.state = State.from_dict(e["state"])
                elif k == "idem":
                    self._store_idem(e["caller"], e["key"], e["path"], e["body"], e["status"], e["resp"])
                elif k == "op":
                    # the response is recomputed: applying an operation is deterministic
                    try:
                        status, resp, _ = self._apply(e["op"], e["args"], e.get("id"), e.get("upgrades"))
                    except ApiError:
                        continue
                    i = e["idem"]
                    self._store_idem(i["caller"], i["key"], i["path"], i["body"], status, resp)
            except (KeyError, ValueError, TypeError):
                continue

    def _store_idem(self, caller, key, path, body_digest, status, resp):
        self.state.idem.setdefault(caller, {})[key] = {
            "path": path,
            "body": body_digest,
            "status": status,
            "z": pack_resp(resp),
        }

    # ---- entry point --------------------------------------------------
    def handle(self, method, rawpath, auth_header, idem_header, raw_body):
        """Return (status, payload or None)."""
        path, _, qs = rawpath.partition("?")
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and path == "/dashboard":
            return 200, Raw(self.dashboard, "text/html; charset=utf-8")
        if path.startswith("/_test/"):
            return self._handle_test(method, path, raw_body)
        for m, rx, op, who, needs_key in ROUTES:
            if m != method:
                continue
            mt = rx.fullmatch(path)
            if mt:
                break
        else:
            return 404, ApiError(404, "not_found", "no such route").payload()
        ids = [unquote(g) for g in mt.groups()]
        try:
            with self.lock:
                return self._handle_route(method, path, qs, op, who, needs_key, ids, auth_header, idem_header, raw_body)
        except ApiError as e:
            return e.status, e.payload()

    def _authenticate(self, auth_header):
        if not auth_header:
            return None
        parts = auth_header.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        return self.state.tokens.get(parts[1].strip())

    def _handle_route(self, method, path, qs, op, who, needs_key, ids, auth_header, idem_header, raw_body):
        st = self.state
        caller = self._authenticate(auth_header)
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        if caller[0] not in who:
            raise ApiError(403, "forbidden", "this caller may not make this call")
        path_id = ids[0] if ids else None
        as_of = None
        if method == "GET" and op == "get_deployment":
            as_of = self._as_of(self._params(qs))  # a bad as_of is a 422 before the 404
        if op in DEPLOYMENT_OPS:
            dep = st.deployments.get(path_id)
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise ApiError(404, "not_found", "unknown deployment")
        elif op in ADVISORY_OPS:
            if path_id not in st.advisories:
                raise ApiError(404, "not_found", "unknown advisory")
        if method == "GET":
            return self._read(op, caller, path_id, qs, as_of)
        # body
        body = self._parse_body(raw_body)
        args = VALIDATORS[op](body)
        if op == "freezes":
            args["_team"] = caller[1] if caller[0] == "team" else None
        if idem_header is None or not 1 <= len(idem_header) <= 200:
            raise invalid("Idempotency-Key header of 1 to 200 characters required")
        cid = _caller_id(caller)
        sig = "%s %s" % (method, path)
        canon = digest(canonical(body))
        rec = st.idem.get(cid, {}).get(idem_header)
        if rec is not None:
            if rec["path"] == sig and rec["body"] == canon:
                return rec["status"], unpack_resp(rec["z"])
            raise ApiError(409, "idempotency_key_reuse", "key already used for another request")
        try:
            if args["day"] < st.highest_day:
                raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
            status, resp, upgrades = self._apply(op, args, path_id, None)
        except ApiError as e:
            if e.status in (409, 404):
                resp = e.payload()
                self.journal.append(
                    {"k": "idem", "caller": cid, "key": idem_header, "path": sig, "body": canon,
                     "status": e.status, "resp": resp}
                )
                self._store_idem(cid, idem_header, sig, canon, e.status, resp)
                return e.status, resp
            raise
        entry = {
            "k": "op", "op": op, "id": path_id, "args": args,
            "idem": {"caller": cid, "key": idem_header, "path": sig, "body": canon},
        }
        if upgrades is not None:
            entry["upgrades"] = upgrades
        self.journal.append(entry)
        self._store_idem(cid, idem_header, sig, canon, status, resp)
        return status, resp

    @staticmethod
    def _parse_body(raw):
        try:
            body = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise invalid("body is not valid JSON")
        if not isinstance(body, dict):
            raise invalid("body must be a JSON object")
        return body

    # ---- test endpoints -------------------------------------------------
    def _handle_test(self, method, path, raw_body):
        try:
            if method == "POST" and path == "/_test/reset":
                body = validate_reset(self._parse_body(raw_body))
                with self.lock:
                    new = state_from_reset(body)
                    self.journal.rewrite([{"k": "reset", "body": body}])
                    self.state = new
                return 204, None
            if method == "GET" and path == "/_test/export":
                with self.lock:
                    text = canonical(self.state.to_dict())  # sorted keys: valid JSON and the signed text
                    mac = hmac.new(EXPORT_KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()
                    body = '{"format":"%s","state":%s,"hmac":"%s"}' % (FORMAT, text, mac)
                    return 200, Raw(body.encode("utf-8"), "application/json")
            if method == "POST" and path == "/_test/import":
                doc = self._parse_body(raw_body)
                try:
                    fmt = doc.get("format")
                    if fmt not in (FORMAT, FORMAT_V2, FORMAT_V1) or set(doc) != {"format", "state", "hmac"}:
                        raise ValueError("format")
                    sd = doc["state"]
                    key = {FORMAT: EXPORT_KEY, FORMAT_V2: EXPORT_KEY_V2, FORMAT_V1: EXPORT_KEY_V1}[fmt]
                    text = canonical(sd)
                    mac = hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()
                    if not isinstance(doc["hmac"], str) or not hmac.compare_digest(doc["hmac"], mac):
                        raise ValueError("hmac")
                    new = State.from_stage1_dict(sd) if fmt == FORMAT_V1 else State.from_dict(sd)
                except (ValueError, KeyError, TypeError, AttributeError):
                    raise invalid("not a document this service produced")
                if fmt == FORMAT:
                    # a stage-3 document is already the state's own text: journal it as it is
                    snapshot = ('{"k":"snapshot","state":%s}\n' % text).encode("utf-8")
                else:
                    snapshot = {"k": "snapshot", "state": new.to_dict()}
                with self.lock:
                    self.journal.rewrite([snapshot])
                    self.state = new
                return 204, None
        except ApiError as e:
            return e.status, e.payload()
        return 404, ApiError(404, "not_found", "no such route").payload()

    # ---- reads ----------------------------------------------------------
    def _dep_record(self, dep_id, as_of=None):
        st = self.state
        d = st.deployments[dep_id]
        if as_of is None:
            crit, windows, packages, last = d["criticality"], d["windows"], d["packages"], d["last_scan_day"]
        else:
            crit, windows = st.attrs_at(dep_id, as_of)
            packages, last = st.packages_at(dep_id, as_of), st.last_scan_at(dep_id, as_of)
        return {
            "deployment_id": dep_id,
            "team_id": d["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": [
                {"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(packages.items())
            ],
            "last_scan_day": last,
        }

    def _adv_record(self, adv_id):
        a = self.state.advisories[adv_id]
        return {
            "advisory_id": a["advisory_id"],
            "ecosystem": a["ecosystem"],
            "package": a["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in a["ranges"]],
            "severity": a["severity"],
            "likelihood": a["likelihood"],
            "published_day": a["published_day"],
            "exploited_day": a["exploited_day"],
        }

    def _via_map(self, pk):
        """{(eco, pkg): sorted names of the top-level packages that reach it} for the packages one deployment runs."""
        st = self.state
        edges = {}
        has_in = set()
        for node, ver in pk.items():
            rel = st.release_idx.get(node, {}).get(V.parse(node[0], ver))
            if rel is None:
                continue
            outs = []
            for r in rel["requires"]:
                q = (node[0], r["package"])
                if q in pk:
                    outs.append(q)
                    has_in.add(q)
            if outs:
                edges[node] = outs
        reach = {}
        for top in pk:
            if top in has_in:
                continue
            seen = {top}
            stack = [top]
            while stack:
                for q in edges.get(stack.pop(), ()):
                    if q not in seen:
                        seen.add(q)
                        stack.append(q)
            for n in seen:
                reach.setdefault(n, set()).add(top[1])
        return {n: sorted(s) for n, s in reach.items()}

    def _exposure_record(self, dep_id, adv_id, via_cache=None):
        st = self.state
        e = st.exposures[dep_id][adv_id]
        a = st.advisories[adv_id]
        if via_cache is None:
            via_cache = {}
        vm = via_cache.get(dep_id)
        if vm is None:
            vm = via_cache[dep_id] = self._via_map(st.deployments[dep_id]["packages"])
        return {
            "deployment_id": dep_id,
            "advisory_id": adv_id,
            "ecosystem": a["ecosystem"],
            "package": a["package"],
            "version": st.deployments[dep_id]["packages"][(a["ecosystem"], a["package"])],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "exploited": a["exploited_day"] is not None,
            "overdue": st.highest_day > e["fix_by"],
            "via": list(vm.get((a["ecosystem"], a["package"]), ())),
        }

    @staticmethod
    def _params(qs):
        """The first value of each query parameter this service knows."""
        params = {}
        for k, v in parse_qsl(qs, keep_blank_values=True):
            if k in ("deployment_id", "limit", "after", "ecosystem", "as_of") and k not in params:
                params[k] = v
        return params

    def _as_of(self, params):
        """The as_of day, or None; 422 unless it is a day from the import floor to the highest accepted day."""
        v = params.get("as_of")
        if v is None:
            return None
        st = self.state
        digits = v.lstrip("0")
        if not re.fullmatch(r"[0-9]+", v) or len(digits) > 12:
            raise invalid("as_of must be a day: an integer from %d to %d" % (st.floor, st.highest_day))
        n = int(digits or "0")
        if n < st.floor or n > st.highest_day:
            raise invalid("as_of must be a day: an integer from %d to %d" % (st.floor, st.highest_day))
        return n

    def _read(self, op, caller, path_id, qs, as_of=None):
        if op == "get_advisory":
            return 200, {"advisory": self._adv_record(path_id)}
        if op == "get_deployment":
            return 200, {"deployment": self._dep_record(path_id, as_of)}
        if op == "summary":
            return 200, self._summary(self._as_of(self._params(qs)))
        return self._list_exposures(caller, qs)

    def _summary_past(self, d):
        st = self.state
        n = overdue = exploited = risk = 0
        for dep_id, advs in st.exp_hist.items():
            crit = None
            for adv_id, ivs in advs.items():
                iv = st.open_at(ivs, d)
                if iv is None:
                    continue
                if crit is None:
                    crit = st.attrs_at(dep_id, d)[0]
                a = st.advisories[adv_id]
                n += 1
                w = crit * a["severity"]
                xd = a["exploited_day"]
                if xd is not None and xd <= d:
                    exploited += 1
                    w *= 10
                if d > iv[2]:
                    overdue += 1
                    w *= 5
                risk += w
        return {"day": d, "open_exposures": n, "overdue": overdue, "exploited_open": exploited, "risk": risk}

    def _summary(self, as_of=None):
        st = self.state
        if as_of is not None:
            return self._summary_past(as_of)
        d = st.highest_day
        n = overdue = exploited = risk = 0
        for dep_id, exps in st.exposures.items():
            crit = st.deployments[dep_id]["criticality"]
            for adv_id, e in exps.items():
                a = st.advisories[adv_id]
                n += 1
                w = crit * a["severity"]
                if a["exploited_day"] is not None:
                    exploited += 1
                    if a["exploited_day"] <= d:
                        w *= 10
                if d > e["fix_by"]:
                    overdue += 1
                    w *= 5
                risk += w
        return {"day": d, "open_exposures": n, "overdue": overdue, "exploited_open": exploited, "risk": risk}

    def _list_exposures(self, caller, qs):
        st = self.state
        params = self._params(qs)
        eco = params.get("ecosystem")
        if eco is not None and eco not in ECOSYSTEMS:
            raise invalid("unknown ecosystem")
        limit = 100
        if "limit" in params:
            lv = params["limit"]
            if not re.fullmatch(r"[0-9]{1,6}", lv) or not 1 <= int(lv) <= 500:
                raise invalid("limit must be an integer from 1 to 500")
            limit = int(lv)
        after = None
        if "after" in params:
            parts = params["after"].split("/")
            if len(parts) != 2 or not V.is_id(parts[0]) or not V.is_id(parts[1]):
                raise invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        as_of = self._as_of(params)
        only = None
        if "deployment_id" in params:
            only = params["deployment_id"]
            dep = st.deployments.get(only)
            if dep is None or (caller[0] == "team" and dep["team_id"] != caller[1]):
                raise ApiError(404, "not_found", "unknown deployment")
        if only is not None:
            dep_ids = [only]
        else:
            dep_ids = sorted(st.exposures)
        if as_of is not None:
            return self._list_past(caller, as_of, only, eco, limit, after)
        out = []
        more = False
        via_cache = {}
        for dep_id in dep_ids:
            if caller[0] == "team" and st.deployments[dep_id]["team_id"] != caller[1]:
                continue
            if after is not None and dep_id < after[0]:
                continue
            exps = st.exposures.get(dep_id)
            if not exps:
                continue
            for adv_id in sorted(exps):
                if after is not None and (dep_id, adv_id) <= after:
                    continue
                if eco is not None and st.advisories[adv_id]["ecosystem"] != eco:
                    continue
                if len(out) == limit:
                    more = True
                    break
                out.append(self._exposure_record(dep_id, adv_id, via_cache))
            if more:
                break
        return 200, {"exposures": out, "has_more": more}

    def _list_past(self, caller, d, only, eco, limit, after):
        st = self.state
        dep_ids = [only] if only is not None else sorted(st.exp_hist)
        out = []
        more = False
        for dep_id in dep_ids:
            advs = st.exp_hist.get(dep_id)
            if not advs:
                continue
            if caller[0] == "team" and st.deployments[dep_id]["team_id"] != caller[1]:
                continue
            if after is not None and dep_id < after[0]:
                continue
            pk = vm = None
            for adv_id in sorted(advs):
                if after is not None and (dep_id, adv_id) <= after:
                    continue
                a = st.advisories[adv_id]
                if eco is not None and a["ecosystem"] != eco:
                    continue
                iv = st.open_at(advs[adv_id], d)
                if iv is None:
                    continue
                if len(out) == limit:
                    more = True
                    break
                if pk is None:
                    pk = st.packages_at(dep_id, d)
                    vm = self._via_map(pk)
                node = (a["ecosystem"], a["package"])
                xd = a["exploited_day"]
                out.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": a["ecosystem"],
                    "package": a["package"],
                    "version": pk[node],
                    "opened_day": iv[1],
                    "fix_by": iv[2],
                    "exploited": xd is not None and xd <= d,
                    "overdue": d > iv[2],
                    "via": list(vm.get(node, ())),
                })
            if more:
                break
        return 200, {"exposures": out, "has_more": more}

    # ---- operations -----------------------------------------------------
    def _apply(self, op, args, path_id, upgrades):
        """Check the state the request needs, then change it. Returns (status, resp, upgrades)."""
        st = self.state
        if op == "tokens":
            if "role" in args:
                who = ("role", args["role"])
            else:
                if args["team_id"] not in st.teams:
                    raise ApiError(404, "not_found", "unknown team")
                who = ("team", args["team_id"])
            if args["token"] in st.used_tokens:
                raise ApiError(409, "token_taken", "token is or was held by a caller")
            if who[0] == "role" and who[1] == "feed":
                st.tokens.pop(st.feed_token, None)
                st.feed_token = args["token"]
                st.tokens[args["token"]] = ("feed",)
            elif who[0] == "role":
                st.tokens.pop(st.scanner_token, None)
                st.scanner_token = args["token"]
                st.tokens[args["token"]] = ("scanner",)
            else:
                st.tokens.pop(st.teams[who[1]], None)
                st.teams[who[1]] = args["token"]
                st.tokens[args["token"]] = ("team", who[1])
            st.used_tokens.add(args["token"])
            if who[0] == "role":
                resp = {"token": {"role": who[1], "day": args["day"]}}
            else:
                resp = {"token": {"team_id": who[1], "day": args["day"]}}
            st.highest_day = max(st.highest_day, args["day"])
            return 200, resp, None

        if op == "releases":
            eco, pkg = args["ecosystem"], args["package"]
            key = V.parse(eco, args["version"])
            idx = st.release_idx.setdefault((eco, pkg), {})
            if key in idx:
                raise ApiError(409, "already_released", "package and version already released")
            entry = {"version": args["version"], "yanked_day": None, "requires": copy_requires(args["requires"])}
            idx[key] = entry
            st.releases.setdefault((eco, pkg), []).append(entry)
            st.highest_day = max(st.highest_day, args["day"])
            return 201, {"release": {"ecosystem": eco, "package": pkg, "version": args["version"],
                                     "day": args["day"], "requires": copy_requires(args["requires"])}}, None

        if op == "yanks":
            eco, pkg = args["ecosystem"], args["package"]
            entry = st.release_idx.get((eco, pkg), {}).get(V.parse(eco, args["version"]))
            if entry is None:
                raise ApiError(409, "unknown_release", "package and version have not been released")
            if entry["yanked_day"] is not None:
                raise ApiError(409, "already_yanked", "release already yanked")
            entry["yanked_day"] = args["day"]
            st.highest_day = max(st.highest_day, args["day"])
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": entry["version"],
                                  "day": args["day"]}}, None

        if op == "freezes":
            dep = st.deployments.get(args["deployment_id"])
            if dep is None or (args.get("_team") is not None and dep["team_id"] != args["_team"]):
                raise ApiError(404, "not_found", "unknown deployment")
            st.freezes.setdefault(args["deployment_id"], []).append([args["from"], args["until"], args["day"]])
            st.highest_day = max(st.highest_day, args["day"])
            return 201, {"freeze": {"deployment_id": args["deployment_id"], "from": args["from"],
                                    "until": args["until"], "day": args["day"]}}, None

        if op == "advisories":
            if args["advisory_id"] in st.advisories:
                raise ApiError(409, "already_exists", "advisory already exists")
            rec = {
                "advisory_id": args["advisory_id"],
                "ecosystem": args["ecosystem"],
                "package": args["package"],
                "ranges": [dict(r) for r in args["ranges"]],
                "severity": args["severity"],
                "likelihood": args["likelihood"],
                "published_day": args["day"],
                "exploited_day": None,
            }
            st.advisories[rec["advisory_id"]] = rec
            st.index_advisory(rec["advisory_id"], rec)
            off = fix_offset(rec["severity"])
            pk = (rec["ecosystem"], rec["package"])
            for dep_id, dep in st.deployments.items():
                ver = dep["packages"].get(pk)
                if ver is None:
                    continue
                if st.in_advisory(rec["advisory_id"], V.parse(pk[0], ver)):
                    st.exposures.setdefault(dep_id, {})[rec["advisory_id"]] = {
                        "opened_day": args["day"],
                        "fix_by": args["day"] + off,
                    }
                    st.record_open(dep_id, rec["advisory_id"], args["day"], args["day"] + off)
            st.highest_day = max(st.highest_day, args["day"])
            return 201, {"advisory": self._adv_record(rec["advisory_id"])}, None

        if op == "exploited":
            adv = st.advisories[path_id]
            if adv["exploited_day"] is not None:
                raise ApiError(409, "already_exploited", "advisory already flagged exploited")
            adv["exploited_day"] = args["day"]
            st.highest_day = max(st.highest_day, args["day"])
            return 200, {"advisory": self._adv_record(path_id)}, None

        if op == "scans":
            dep = st.deployments[path_id]
            new = {}
            keys = {}
            for p in args["packages"]:
                pk = (p["ecosystem"], p["package"])
                key = V.parse(pk[0], p["version"])
                if key not in st.release_idx.get(pk, {}):
                    raise ApiError(409, "unknown_release", "package and version have not been released")
                new[pk] = p["version"]
                keys[pk] = key
            st.record_scan(path_id, args["day"], dep["packages"], new)
            dep["packages"] = new
            dep["last_scan_day"] = args["day"]
            exps = st.exposures.get(path_id, {})
            for adv_id in list(exps):
                a = st.advisories[adv_id]
                pk = (a["ecosystem"], a["package"])
                if pk not in keys or not st.in_advisory(adv_id, keys[pk]):
                    del exps[adv_id]
                    st.record_close(path_id, adv_id, args["day"])
            for pk, key in keys.items():
                for adv_id in st.adv_by_pkg.get(pk, ()):
                    if adv_id not in exps and st.in_advisory(adv_id, key):
                        fix_by = args["day"] + fix_offset(st.advisories[adv_id]["severity"])
                        exps[adv_id] = {"opened_day": args["day"], "fix_by": fix_by}
                        st.record_open(path_id, adv_id, args["day"], fix_by)
            if exps:
                st.exposures[path_id] = exps
            else:
                st.exposures.pop(path_id, None)
            st.highest_day = max(st.highest_day, args["day"])
            return 200, {"deployment": self._dep_record(path_id)}, None

        if op == "changes":
            dep = st.deployments[path_id]
            if "criticality" in args:
                dep["criticality"] = args["criticality"]
            if "windows" in args:
                dep["windows"] = sorted(args["windows"])
            st.record_change(path_id, args["day"])
            st.highest_day = max(st.highest_day, args["day"])
            return 200, {"deployment": self._dep_record(path_id)}, None

        if op == "plans":
            if args["day"] in st.plans:
                raise ApiError(409, "already_planned", "a plan exists for this day")
            if upgrades is None:
                upgrades = self._make_plan(args["day"], args["slots"])
            plan = {"day": args["day"], "slots": args["slots"], "upgrades": upgrades}
            st.plans[args["day"]] = plan
            st.highest_day = max(st.highest_day, args["day"])
            return 201, {"plan": {"day": plan["day"], "slots": plan["slots"],
                                  "upgrades": [dict(u) for u in upgrades]}}, upgrades

        raise ApiError(404, "not_found", "no such route")

    def _make_plan(self, day, slots):
        st = self.state
        make_plan = _get_planner()
        deployments = {
            k: {
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "frozen": st.is_frozen(k, day),
                "packages": dict(d["packages"]),
            }
            for k, d in st.deployments.items()
        }
        releases = {}
        for pk, entries in st.releases.items():
            live = [e["version"] for e in entries if e["yanked_day"] is None]
            if live:
                releases[pk] = sorted(live, key=lambda t, eco=pk[0]: V.parse(eco, t))
        advisories = {
            k: {
                "ecosystem": a["ecosystem"],
                "package": a["package"],
                "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in a["ranges"]],
                "severity": a["severity"],
                "exploited_day": a["exploited_day"],
            }
            for k, a in st.advisories.items()
        }
        exposures = []
        for dep_id in sorted(st.exposures):
            for adv_id in sorted(st.exposures[dep_id]):
                e = st.exposures[dep_id][adv_id]
                a = st.advisories[adv_id]
                exposures.append({
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "ecosystem": a["ecosystem"],
                    "package": a["package"],
                    "version": st.deployments[dep_id]["packages"][(a["ecosystem"], a["package"])],
                    "fix_by": e["fix_by"],
                })
        try:
            takes_requires = "requires" in inspect.signature(make_plan).parameters
        except (TypeError, ValueError):
            takes_requires = False
        if takes_requires:
            req = {
                pk: [
                    (e["version"], [
                        {"package": r["package"],
                         "range": {"introduced": r["range"]["introduced"], "fixed": r["range"]["fixed"]}}
                        for r in e["requires"]
                    ])
                    for e in entries
                ]
                for pk, entries in st.releases.items()
            }
            result = make_plan(day, slots, deployments, releases, advisories, exposures, requires=req)
        else:
            result = make_plan(day, slots, deployments, releases, advisories, exposures)
        return [
            {"deployment_id": u["deployment_id"], "ecosystem": u["ecosystem"],
             "package": u["package"], "version": u["version"]}
            for u in result
        ]
