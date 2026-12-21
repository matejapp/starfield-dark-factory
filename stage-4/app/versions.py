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


# ---------------------------------------------------------------------------
# Stage 2: ecosystems
# ---------------------------------------------------------------------------

ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_MAX_VERSION_LEN = 64

# A "number": non-negative decimal integer, at most 9 digits, no leading zero.
_NUMBER_RE = re.compile(r"(0|[1-9][0-9]{0,8})")
_N = r"(?:0|[1-9][0-9]{0,8})"

_WREN_RE = re.compile(
    rf"({_N})\.({_N})\.({_N})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
)

_HERON_RE = re.compile(
    rf"(?:({_N})!)?"
    r"([0-9]+(?:\.[0-9]+){0,4})"
    r"(?:(a|b|rc|\.post|\.dev)([0-9]+))?"
)

_CRANE_RE = re.compile(
    r"(?:([0-9]+):)?"
    r"([0-9A-Za-z.+~]+)"
    r"(?:-([0-9A-Za-z.+~]+))?"
)

_HERON_SUFFIX_RANK = {
    ".dev": 0,
    "a": 1,
    "b": 2,
    "rc": 3,
    None: 4,
    ".post": 5,
}


def _parse_plain(text):
    parsed = parse_version(text)
    if parsed is None:
        return None
    return ("plain", parsed)


def _is_ascii_digits(s):
    if not s:
        return False
    for ch in s:
        if ch < "0" or ch > "9":
            return False
    return True


def _parse_wren(text):
    m = _WREN_RE.fullmatch(text)
    if m is None:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre_text = m.group(4)
    if pre_text is None:
        return ("wren", major, minor, patch, 1, ())
    ids = []
    for ident in pre_text.split("."):
        if _is_ascii_digits(ident):
            # A numeric pre-release identifier must be a number.
            if _NUMBER_RE.fullmatch(ident) is None:
                return None
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return ("wren", major, minor, patch, 0, tuple(ids))


def _parse_heron(text):
    m = _HERON_RE.fullmatch(text)
    if m is None:
        return None
    epoch_text = m.group(1)
    epoch = 0 if epoch_text is None else int(epoch_text)
    release_parts = m.group(2).split(".")
    if len(release_parts) > 5:
        return None
    nums = []
    for part in release_parts:
        if _NUMBER_RE.fullmatch(part) is None:
            return None
        nums.append(int(part))
    nums.extend([0] * (5 - len(nums)))
    suffix = m.group(3)
    if suffix is None:
        suffix_num = 0
    else:
        suffix_text = m.group(4)
        if _NUMBER_RE.fullmatch(suffix_text) is None:
            return None
        suffix_num = int(suffix_text)
    return ("heron", epoch, tuple(nums), _HERON_SUFFIX_RANK[suffix], suffix_num)


_CRANE_END = ((1, ""),)
_CRANE_SENTINEL = (_CRANE_END, 0)


def _crane_char_key(ch):
    if ch == "~":
        return (0, "")
    if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
        return (2, ch)
    if ch == ".":
        return (3, "")
    # ch == "+"
    return (4, "")


def _crane_part_key(part):
    n = len(part)
    i = 0
    pairs = []
    while i < n:
        nd = []
        while i < n and not ("0" <= part[i] <= "9"):
            nd.append(_crane_char_key(part[i]))
            i += 1
        start = i
        while i < n and "0" <= part[i] <= "9":
            i += 1
        digits = int(part[start:i]) if i > start else 0
        pairs.append((tuple(nd) + _CRANE_END, digits))
    # A missing trailing run compares as an empty non-digit run and digit 0.
    pairs.append(_CRANE_SENTINEL)
    return tuple(pairs)


def _crane_digit_runs_ok(part):
    run = 0
    for ch in part:
        if "0" <= ch <= "9":
            run += 1
            if run > 9:
                return False
        else:
            run = 0
    return True


def _parse_crane(text):
    m = _CRANE_RE.fullmatch(text)
    if m is None:
        return None
    epoch_text = m.group(1)
    if epoch_text is not None and _NUMBER_RE.fullmatch(epoch_text) is None:
        return None
    epoch = 0 if epoch_text is None else int(epoch_text)
    upstream = m.group(2)
    if not ("0" <= upstream[0] <= "9"):
        return None
    if not _crane_digit_runs_ok(upstream):
        return None
    revision = m.group(3)
    if revision is None:
        revision = "0"
    elif not _crane_digit_runs_ok(revision):
        return None
    return (
        "crane",
        epoch,
        _crane_part_key(upstream),
        _crane_part_key(revision),
    )


def parse(eco, text):
    """Return a comparable, hashable version key for ``text`` in ``eco``, or None."""
    if eco not in ECOSYSTEMS:
        return None
    if not isinstance(text, str) or len(text) > _MAX_VERSION_LEN:
        return None
    if eco == "plain":
        return _parse_plain(text)
    if eco == "wren":
        return _parse_wren(text)
    if eco == "heron":
        return _parse_heron(text)
    return _parse_crane(text)


def range_contains(eco, key, rng):
    """True when ``key`` lies in the range with bounds written in ``eco``."""
    if eco not in ECOSYSTEMS or key is None:
        return False
    introduced = rng.get("introduced")
    if introduced is not None:
        lo = parse(eco, introduced)
        if lo is None or key < lo:
            return False
    fixed = rng.get("fixed")
    if fixed is not None:
        hi = parse(eco, fixed)
        if hi is None or not (key < hi):
            return False
    return True


def ranges_contain(eco, key, ranges):
    """True when ``key`` lies in any of ``ranges``."""
    for rng in ranges:
        if range_contains(eco, key, rng):
            return True
    return False
