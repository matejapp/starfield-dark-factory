"""Stage 4 operations helpers: amendment, withdrawal, exploited and acceptance validation."""

from app import versions as V
from app.state import ApiError, invalid, is_int


def _obj(body, required, optional=()):
    if not isinstance(body, dict):
        raise invalid("body must be a JSON object")
    for key in body:
        if key not in required and key not in optional:
            raise invalid("unknown field: %s" % key)
    for key in required:
        if key not in body:
            raise invalid("missing field: %s" % key)
    return body


def _day(x, name="day"):
    if not is_int(x) or x < 0:
        raise invalid("%s must be an integer of 0 or more" % name)
    return x


def _version(eco, x, name):
    if not isinstance(x, str) or V.parse(eco, x) is None:
        raise invalid("%s is not a valid %s version" % (name, eco))
    return x


def _id(x, name):
    if not isinstance(x, str) or not V.is_id(x):
        raise invalid("invalid %s" % name)
    return x


def _ranges(eco, ranges):
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    out = []
    for rng in ranges:
        _obj(rng, ("introduced", "fixed"))
        lo, hi = rng["introduced"], rng["fixed"]
        if lo is not None:
            _version(eco, lo, "introduced")
        if hi is not None:
            _version(eco, hi, "fixed")
        if lo is not None and hi is not None and not V.parse(eco, lo) < V.parse(eco, hi):
            raise invalid("introduced must be older than fixed")
        out.append({"introduced": lo, "fixed": hi})
    return out


def _severity(x):
    if not is_int(x) or x < 0 or x > 100:
        raise invalid("severity must be an integer from 0 to 100")
    return x


def validate_amendment(body, eco):
    """Validate an amendment body for an advisory in ecosystem ``eco``."""
    _obj(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    out = {"day": _day(body["day"]), "ranges": None, "severity": None}
    if "ranges" in body:
        out["ranges"] = _ranges(eco, body["ranges"])
    if "severity" in body:
        out["severity"] = _severity(body["severity"])
    return out


def validate_withdrawal(body):
    """Validate a withdrawal body: exactly {"day"}."""
    _obj(body, ("day",))
    return {"day": _day(body["day"])}


def validate_exploited(body):
    """Validate an exploited flag body: day required, optional since in 0..day."""
    _obj(body, ("day",), ("since",))
    day = _day(body["day"])
    if "since" not in body:
        return {"day": day, "since": None}
    since = body["since"]
    if not is_int(since) or since < 0 or since > day:
        raise invalid("since must be an integer from 0 to day")
    return {"day": day, "since": since}


def validate_acceptance(body):
    """Validate an acceptance body: exactly deployment_id, advisory_id, until, day."""
    _obj(body, ("deployment_id", "advisory_id", "until", "day"))
    dep = _id(body["deployment_id"], "deployment_id")
    adv = _id(body["advisory_id"], "advisory_id")
    day = _day(body["day"])
    until = body["until"]
    if not is_int(until) or until < day:
        raise invalid("until must be an integer of at least day")
    return {"deployment_id": dep, "advisory_id": adv, "until": until, "day": day}


class AcceptanceLog:
    """Accepted-risk records, in acceptance sequence order."""

    def __init__(self, items=None):
        self._items = []
        if items:
            for item in items:
                if isinstance(item, dict):
                    self.add(
                        item["deployment_id"], item["advisory_id"],
                        item["from"], item["until"], item["seq"],
                    )
                else:
                    self.add(item[0], item[1], item[2], item[3], item[4])

    def add(self, dep, adv, frm, until, seq):
        self._items.append((dep, adv, frm, until, seq))

    def accepted_until(self, dep, adv, day, max_seq=None):
        best = None
        for d, a, frm, until, seq in self._items:
            if d != dep or a != adv:
                continue
            if max_seq is not None and seq >= max_seq:
                continue
            if frm <= day <= until:
                if best is None or until > best:
                    best = until
        return best

    def is_accepted(self, dep, adv, day, max_seq=None):
        return self.accepted_until(dep, adv, day, max_seq) is not None

    def to_list(self):
        rows = [
            {"deployment_id": d, "advisory_id": a, "from": frm,
             "until": until, "seq": seq}
            for d, a, frm, until, seq in self._items
        ]
        rows.sort(key=lambda r: (r["seq"], r["deployment_id"], r["advisory_id"],
                                 r["from"], r["until"]))
        return rows

    @classmethod
    def from_list(cls, items):
        return cls(items)
