"""Version and identifier helpers shared by the planner and the service core."""

import re

_VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def parse_version(text):
    """Return (major, minor, patch) for a valid MAJOR.MINOR.PATCH string, else None."""
    if not isinstance(text, str):
        return None
    m = _VERSION_RE.fullmatch(text)
    if m is None:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def in_range(v, rng):
    """True when v >= introduced (if set) and v < fixed (if set)."""
    introduced = rng.get("introduced")
    fixed = rng.get("fixed")
    if introduced is not None:
        lo = parse_version(introduced) if isinstance(introduced, str) else tuple(introduced)
        if lo is None or v < lo:
            return False
    if fixed is not None:
        hi = parse_version(fixed) if isinstance(fixed, str) else tuple(fixed)
        if hi is None or v >= hi:
            return False
    return True


def in_any_range(v, ranges):
    return any(in_range(v, r) for r in ranges)


def is_package_name(s):
    return isinstance(s, str) and _PACKAGE_RE.fullmatch(s) is not None


def is_id(s):
    return isinstance(s, str) and _ID_RE.fullmatch(s) is not None
