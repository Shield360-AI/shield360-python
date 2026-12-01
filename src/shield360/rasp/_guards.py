"""CVE function guards (README "CVE function guards"): sink rules that carry
advisory ids and guard the vulnerable function of a third-party package until
the app upgrades. This module holds what is not the wrapper itself: reading
the guard fields, the package version order and ranges, the three guard
checks (``proto``, ``budget``, ``input``), the per-guard call counters and the
reachability report. ``_hooks/sinks.py`` applies guards like any sink rule.

Mirrors sdk/typescript/src/rasp/guards.ts; the shared cases are
sdk/rasp/testdata/guards.json. Everything here is pure or touches only the
counters, so a guarded library function called outside a request costs a
counter increment and a context lookup.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple, Union

from shield360.rasp._types import RaspInput
from shield360.rasp._vpatch import compile_pattern

GUARD_CHECKS = frozenset(("proto", "budget", "input"))
MAX_GUARDS = 256
GUARD_ID = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*", re.ASCII)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.ASCII)
_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.ASCII)
_VERSION_TEXT = re.compile(r"v?[0-9A-Za-z][0-9A-Za-z.+_~\-]{0,63}", re.ASCII)
_MAX_CVES = 16
_MAX_RANGES = 32
MAX_BUDGET_LENGTH = 10_000_000
# Inputs are cut at 4096 characters ("Sources of untrusted input"); a longer minimum could never match.
_INPUT_CUT = 4096
DEFAULT_MIN_LENGTH = 8
# The shortest input that makes a call count as carrying request input (inputCalls).
TAINT_MIN = 4
_MAX_PATTERN_TEXT = 64 * 1024


@dataclass(frozen=True)
class Guard:
    """The guard part of a sink rule (present exactly when the rule carries ``cves``)."""

    cves: Tuple[str, ...]
    # The first CVE id among cves (the event's shield360.rasp.cve), if any.
    cve: Optional[str] = None
    versions: Optional[Tuple[Tuple[str, str], ...]] = None
    max_length: Optional[int] = None
    max_ms: Optional[int] = None
    min_length: int = DEFAULT_MIN_LENGTH
    pattern: Optional["re.Pattern[str]"] = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def parse_guard(raw: Mapping[str, Any], check: str) -> Optional[Guard]:  # pylint: disable=too-many-return-statements,too-many-branches
    """The guard fields of a raw rule whose ``cves`` is present, checked; None drops the rule."""
    cves = raw.get("cves")
    if not isinstance(cves, list) or not cves or len(cves) > _MAX_CVES:
        return None
    if not all(isinstance(c, str) and (_CVE.fullmatch(c) or _GHSA.fullmatch(c)) for c in cves):
        return None
    versions: Optional[Tuple[Tuple[str, str], ...]] = None
    if "versions" in raw:
        v = raw["versions"]
        if not isinstance(v, list) or len(v) > _MAX_RANGES:
            return None
        if not all(
            isinstance(p, list) and len(p) == 2 and all(isinstance(x, str) and _VERSION_TEXT.fullmatch(x) for x in p) for p in v
        ):
            return None
        versions = tuple((p[0], p[1]) for p in v) or None
    max_length = raw.get("maxLength")
    if check == "budget":
        if not _is_int(max_length) or not 1 <= max_length <= MAX_BUDGET_LENGTH:
            return None
    elif max_length is not None:
        return None
    max_ms = raw.get("maxMs")
    if max_ms is not None and (check != "budget" or not _is_int(max_ms) or not 1 <= max_ms <= 600_000):
        return None
    min_length = raw.get("minLength", DEFAULT_MIN_LENGTH)
    if "minLength" in raw and (check != "input" or not _is_int(min_length) or not 1 <= min_length <= _INPUT_CUT):
        return None
    pattern = None
    if "pattern" in raw:
        if check != "input" or not isinstance(raw["pattern"], str):
            return None
        pattern = compile_pattern(raw["pattern"])
        if pattern is None:
            return None
    return Guard(
        cves=tuple(cves),
        cve=next((c for c in cves if _CVE.fullmatch(c)), None),
        versions=versions,
        max_length=max_length,
        max_ms=max_ms,
        min_length=min_length,
        pattern=pattern,
    )


# ---- Versions -------------------------------------------------------------------

_RELEASE = re.compile(r"(\d+(?:\.\d+)*)(.*)", re.ASCII | re.DOTALL)
_IDENT = re.compile(r"\d+|[A-Za-z]+", re.ASCII)


def _parse_version(v: str) -> Tuple[List[int], List[Union[int, str]], int]:
    s = v.strip()
    if s[:1] in ("v", "V"):
        s = s[1:]
    s = s.split("+")[0]
    m = _RELEASE.match(s)
    release = [int(x) for x in m.group(1).split(".")] if m else []
    rest = m.group(2) if m else s
    if rest[:1] in ("-", ".", "_"):
        rest = rest[1:]
    tag: List[Union[int, str]] = [int(x) if x[0].isdigit() else x.lower() for x in _IDENT.findall(rest)]
    first = tag[0] if tag else None
    kind = 1 if not tag else -1 if first == "dev" else 2 if first == "post" else 0
    return release, tag, kind


def compare_versions(a: str, b: str) -> int:  # pylint: disable=too-many-return-statements
    """Compares two versions in the package's own order (README "Version order"): -1, 0 or 1."""
    ra, ta, ka = _parse_version(a)
    rb, tb, kb = _parse_version(b)
    for i in range(max(len(ra), len(rb))):
        x = ra[i] if i < len(ra) else 0
        y = rb[i] if i < len(rb) else 0
        if x != y:
            return -1 if x < y else 1
    if ka != kb:
        return -1 if ka < kb else 1
    for i in range(max(len(ta), len(tb))):
        if i >= len(ta):
            return -1
        if i >= len(tb):
            return 1
        x2, y2 = ta[i], tb[i]
        if x2 == y2:
            continue
        if isinstance(x2, int) and isinstance(y2, int):
            return -1 if x2 < y2 else 1
        if isinstance(x2, int):
            return -1
        if isinstance(y2, int):
            return 1
        return -1 if x2 < y2 else 1
    return 0


def version_in_ranges(version: Optional[str], ranges: Optional[Sequence[Sequence[str]]]) -> bool:
    """Whether a guard applies to this loaded version: no ranges, or an unreadable version, applies."""
    if not ranges or not version:
        return True
    return any(compare_versions(version, r[1]) < 0 <= compare_versions(version, r[0]) for r in ranges)


_owners: Optional[Mapping[str, List[str]]] = None


def distribution_version(module: str) -> Optional[str]:
    """The installed version of the distribution that provides ``module``
    (``yaml`` is PyYAML), from importlib.metadata; None when it cannot be read."""
    global _owners
    from importlib import metadata  # pylint: disable=import-outside-toplevel

    top = module.split(".")[0]
    try:
        if _owners is None:
            _owners = metadata.packages_distributions()
        names = list(_owners.get(top, [])) or [top]
    except Exception:  # pylint: disable=broad-exception-caught
        names = [top]
    for name in names:
        try:
            v = metadata.version(name)
            if isinstance(v, str) and v:
                return v
        except Exception:  # pylint: disable=broad-exception-caught
            continue
    return None


# ---- Checks ---------------------------------------------------------------------

_PROTO_TOKEN = re.compile(r"[A-Za-z0-9_$]+", re.ASCII)
_MAX_NODES = 2000
_MAX_DEPTH = 16


# Python only: class pollution (pydash CVE-2023-26145 and its family) walks
# dunder attributes from an object to its class, globals and builtins.
CLASS_POLLUTION = frozenset(
    ("__class__", "__globals__", "__init__", "__dict__", "__base__", "__bases__", "__mro__", "__subclasses__")
)
_POLLUTING = frozenset(("__proto__", "prototype")) | CLASS_POLLUTION


def _proto_in_string(s: str, found: List[str]) -> None:
    if "__" not in s and "prototype" not in s:
        return
    for t in _PROTO_TOKEN.findall(s):
        if t in _POLLUTING and t not in found:
            found.append(t)


def proto_segments(value: Any) -> List[str]:
    """Every polluting segment (``__proto__``, ``prototype``, or in Python a
    class-pollution dunder such as ``__class__`` or ``__globals__``) the value
    names: a property path string, a list of segments (or of strings such as
    argv), or a mapping tree's keys. Bounded: 2000 nodes, depth 16."""
    found: List[str] = []
    if isinstance(value, str):
        _proto_in_string(value, found)
        return found
    if not isinstance(value, (Mapping, list, tuple)):
        return found
    stack: List[Tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_NODES:
            break
        if isinstance(node, str):
            _proto_in_string(node, found)
            continue
        if depth > _MAX_DEPTH:
            continue
        if isinstance(node, (list, tuple)):
            stack.extend((el, depth + 1) for el in node if isinstance(el, (str, Mapping, list, tuple)))
        elif isinstance(node, Mapping):
            for key, child in node.items():
                if isinstance(key, str):
                    _proto_in_string(key, found)
                if isinstance(child, (Mapping, list, tuple)):
                    stack.append((child, depth + 1))
    return found


def proto_segment(value: Any) -> Optional[str]:
    """The first polluting segment the value names, or None."""
    found = proto_segments(value)
    return found[0] if found else None


def _strings(value: Any) -> Any:
    """Each string leaf of a value, bounded (2000 nodes, depth 16)."""
    if isinstance(value, str):
        yield value
        return
    if not isinstance(value, (Mapping, list, tuple)):
        return
    stack: List[Tuple[Any, int]] = [(value, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_NODES:
            return
        if isinstance(node, str):
            yield node
        elif depth <= _MAX_DEPTH and isinstance(node, (list, tuple)):
            stack.extend((el, depth + 1) for el in node)
        elif depth <= _MAX_DEPTH and isinstance(node, Mapping):
            stack.extend((child, depth + 1) for child in node.values())


def input_in(
    value: Any, inputs: Sequence[RaspInput], minimum: int, accept: Optional[Callable[[RaspInput], bool]] = None
) -> Optional[RaspInput]:
    """The first input of at least ``minimum`` characters the value (a string,
    or a container's string leaves) contains verbatim."""
    for s in _strings(value):
        for i in inputs:
            if minimum <= len(i.value) <= len(s) and i.value in s and (accept is None or accept(i)):
                return i
    return None


class GuardResult(NamedTuple):
    finding: bool
    input: Optional[RaspInput]
    tainted: bool


def run_guard_check(check: str, g: Guard, value: Any, inputs: Optional[Sequence[RaspInput]]) -> GuardResult:
    """Runs one of the guard checks on the checked value. ``inputs`` None means
    no request context. A finding without an input (proto outside a request)
    is monitor-level only; the caller caps it."""
    if inputs is None:
        return GuardResult(check == "proto" and proto_segment(value) is not None, None, False)
    if not inputs:
        return GuardResult(False, None, False)
    found: Optional[RaspInput] = None
    if check == "proto":
        # Any segment the value names that came from input (not only the first one found).
        segs = proto_segments(value)
        if segs:
            found = next((i for i in inputs if any(seg in i.value or seg in i.key for seg in segs)), None)
    elif check == "budget":
        limit = g.max_length or 0
        if isinstance(value, str) and len(value) > limit:
            found = input_in(value, inputs, min(limit, _INPUT_CUT))
    elif check == "input":
        pattern = g.pattern
        accept = (lambda i: bool(pattern.search(i.value[:_MAX_PATTERN_TEXT]))) if pattern is not None else None
        found = input_in(value, inputs, g.min_length, accept)
    tainted = found is not None or input_in(value, inputs, TAINT_MIN) is not None
    return GuardResult(found is not None, found, tainted)


# ---- Reachability ---------------------------------------------------------------


class GuardStats:  # pylint: disable=too-few-public-methods
    __slots__ = ("id", "wrapped", "version", "calls", "input_calls", "first_call_at")

    def __init__(self, gid: str):
        self.id = gid
        self.wrapped = False
        self.version: Optional[str] = None
        self.calls = 0
        self.input_calls = 0
        self.first_call_at: Optional[str] = None

    def entry(self) -> Dict[str, Any]:
        """The report entry (README "Reachability report")."""
        return {
            "id": self.id,
            "wrapped": self.wrapped,
            "version": self.version,
            "calls": self.calls,
            "inputCalls": self.input_calls,
            "firstCallAt": self.first_call_at,
        }


_stats: Dict[str, GuardStats] = {}
_in_force: List[str] = []
_lock = threading.Lock()


def guard_stats(gid: str) -> GuardStats:
    """The counters of a guard id, kept for the life of the process (a new config keeps them)."""
    s = _stats.get(gid)
    if s is None:
        with _lock:
            s = _stats.setdefault(gid, GuardStats(gid))
    return s


def set_guards_in_force(ids: Sequence[str]) -> None:
    """The guards of the rule set in force: only they are reported; each starts unwrapped until applied."""
    global _in_force
    _in_force = list(ids)[:MAX_GUARDS]
    for gid in _in_force:
        guard_stats(gid).wrapped = False


def guard_report() -> List[Dict[str, Any]]:
    """The ``guards`` array of the components report, at most 256 entries."""
    return [guard_stats(gid).entry() for gid in _in_force]


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def count_call(s: GuardStats) -> None:
    """Counts one call of a guarded function; the first call of any guard asks for a report."""
    s.calls += 1
    if s.first_call_at is None:
        s.first_call_at = _iso_now()
        _schedule_first_call_report()


FIRST_CALL_SETTLE_S = 5.0
FIRST_CALL_EVERY_S = 600.0
_send: Optional[Callable[[List[Dict[str, Any]]], None]] = None
_timer: Optional[Any] = None
_last_first_call_report = float("-inf")
# Tests replace these with a fake clock and timer.
_now: Callable[[], float] = time.monotonic
_timer_factory: Callable[[float, Callable[[], None]], Any] = threading.Timer


def set_guard_report_sink(fn: Optional[Callable[[List[Dict[str, Any]]], None]]) -> None:
    """Where reports go (the RASP reporter), or None to stop. Cancels a pending first-call report."""
    global _send, _timer
    _send = fn
    with _lock:
        timer, _timer = _timer, None
    if timer is not None:
        try:
            timer.cancel()
        except Exception:  # pylint: disable=broad-exception-caught
            pass


def report_guards_now() -> None:
    """Sends the report now when guards are in force. Never raises."""
    try:
        entries = guard_report()
        send = _send
        if send is not None and entries:
            send(entries)
    except Exception:  # pylint: disable=broad-exception-caught
        pass


def _fire() -> None:
    global _timer, _last_first_call_report
    with _lock:
        _timer = None
        _last_first_call_report = _now()
    report_guards_now()


def _schedule_first_call_report() -> None:
    """The first call of a guard: one report after a short settle, at most once per 10 minutes."""
    global _timer
    if _send is None:
        return
    with _lock:
        if _timer is not None:
            return
        wait = max(FIRST_CALL_SETTLE_S, _last_first_call_report + FIRST_CALL_EVERY_S - _now())
        try:
            t = _timer_factory(wait, _fire)
            if hasattr(t, "daemon"):
                t.daemon = True
            t.start()
            _timer = t
        except Exception:  # pylint: disable=broad-exception-caught
            _timer = None


def reset_guards() -> None:
    """Tests: forget every counter and the debounce."""
    global _in_force, _last_first_call_report, _owners
    set_guard_report_sink(_send)
    _stats.clear()
    _in_force = []
    _last_first_call_report = float("-inf")
    _owners = None
