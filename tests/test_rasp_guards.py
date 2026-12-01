"""CVE function guards (README "CVE function guards"): the shared cases
(sdk/rasp/testdata/guards.json), the guard at work on stand-in modules
(PyYAML load, a Jinja2-style template, a pydash-style set, a ReDoS-prone
parser), the virtual_patch mode cap, version gating, the counters and the
reachability report with its first-call debounce.

Mirrors sdk/typescript/src/rasp/__tests__/guards.test.ts.
"""

import asyncio
import sys
import time
import types
from datetime import datetime

import pytest

from rasp_corpus import load_json
from rasp_hook_kit import in_request, req, stop_engine, use_engine
from shield360.rasp import RaspBlockedError, _guards, _sinks
from shield360.rasp._hooks.sinks import apply_rule, install_sink_hooks, uninstall_sink_hooks
from shield360.rasp._reporter import RASP_GUARDS, RaspReporter

FIXTURE = load_json("testdata/guards.json")


@pytest.fixture(autouse=True)
def _cleanup():
    _guards.reset_guards()
    yield
    uninstall_sink_hooks()
    _sinks.set_sink_rules(_sinks.BUILT_IN_SINKS)
    _guards.set_guard_report_sink(None)
    _guards.reset_guards()
    stop_engine()


# ---- guards.json conformance ------------------------------------------------------


@pytest.mark.parametrize("case", FIXTURE["versions"], ids=lambda c: f"{c['a']} vs {c['b']}")
def test_version_order(case):
    assert _guards.compare_versions(case["a"], case["b"]) == case["cmp"]
    assert _guards.compare_versions(case["b"], case["a"]) == -case["cmp"]


@pytest.mark.parametrize("case", FIXTURE["ranges"], ids=lambda c: f"{c['version']} in {c.get('ranges')}")
def test_version_ranges(case):
    assert _guards.version_in_ranges(case["version"], case.get("ranges")) is case["in"]


@pytest.mark.parametrize("case", FIXTURE["rules"], ids=lambda c: c["name"])
def test_rule_validation(case):
    parsed = _sinks.parse_sink_rule(case["raw"])
    assert (parsed is not None) is case["valid"]
    if parsed is not None:
        assert parsed.guard is not None and list(parsed.guard.cves) == case["raw"]["cves"]


@pytest.mark.parametrize("case", [c for c in FIXTURE["checks"] if "python" in c.get("runtimes", ["python"])], ids=lambda c: c["name"])
def test_checks(case):
    rule = _sinks.parse_sink_rule({"id": "guard.case", "cves": ["CVE-2021-23337"], "module": "m", "target": "f", **case["rule"]})
    assert rule is not None and rule.guard is not None
    inputs = None if case["inputs"] is None else [req(i["value"], i["key"]) for i in case["inputs"]]
    r = _guards.run_guard_check(rule.check, rule.guard, case["value"], inputs)
    assert (r.finding, r.tainted) == (case["finding"], case["tainted"])


# ---- parsing ----------------------------------------------------------------------


def _guard(i):
    return {"id": f"guard.g{i}", "cves": ["CVE-2020-8203"], "module": "pydash", "target": "set_", "check": "proto"}


def test_guards_have_their_own_cap_of_256_and_do_not_crowd_out_sink_rules():
    sinks = [{"id": f"sink.s{i}", "module": "m", "target": "a", "check": "sql"} for i in range(70)]
    parsed = _sinks.parse_sink_rules([_guard(i) for i in range(300)] + sinks)
    assert len([r for r in parsed if r.guard is not None]) == _guards.MAX_GUARDS
    assert len([r for r in parsed if r.guard is None]) == 64


def test_invalid_guards_are_dropped_one_by_one():
    parsed = _sinks.parse_sink_rules(
        [_guard(1), {**_guard(2), "cves": []}, {**_guard(3), "check": "budget"}, _guard(4), {**_guard(5), "versions": "x"}]
    )
    assert [r.id for r in parsed] == ["guard.g1", "guard.g4"]


def test_a_guard_for_another_runtime_only_is_dropped():
    assert _sinks.parse_sink_rule({**_guard(1), "runtimes": ["node"]}) is None


def test_the_event_cve_is_the_first_cve_id():
    rule = _sinks.parse_sink_rule({**_guard(1), "cves": ["GHSA-xvch-5gv4-984h", "CVE-2021-44906"]})
    assert rule.guard.cve == "CVE-2021-44906"


# ---- stand-in modules ------------------------------------------------------------


@pytest.fixture(name="libs")
def _libs(monkeypatch):
    yaml = types.ModuleType("rasp_fake_yaml")
    yaml.load = lambda stream, Loader=None: {"loaded": stream}  # pylint: disable=invalid-name
    tpl = types.ModuleType("rasp_fake_jinja")

    class Environment:
        def from_string(self, source):
            return f"compiled:{source}"

    tpl.Environment = Environment
    dash = types.ModuleType("rasp_fake_dash")
    dash.set_ = lambda obj, path, value: obj
    dash.merge = lambda obj, *sources: obj

    async def aset(obj, path, value):
        return obj

    dash.aset = aset
    parser = types.ModuleType("rasp_fake_semver")

    class Range:
        def __init__(self, raw):
            self.raw = raw

    parser.Range = Range

    def slow(s):
        time.sleep(0.02)
        return s

    parser.parse = slow
    for m in (yaml, tpl, dash, parser):
        monkeypatch.setitem(sys.modules, m.__name__, m)
    return types.SimpleNamespace(yaml=yaml, tpl=tpl, dash=dash, parser=parser)


def guard_rule(**fields):
    rule = _sinks.parse_sink_rule({"cves": ["CVE-2020-14343"], **fields})
    assert rule is not None, fields
    return rule


def yaml_guard(action="block"):
    return guard_rule(
        id="guard.cve_2020_14343.pyyaml_load",
        module="rasp_fake_yaml",
        target="load",
        check="deser",
        format="yaml",
        versions=[["0", "5.4"]],
        action=action,
    )


def set_guard(action="block"):
    return guard_rule(
        id="guard.cve_2023_26145.pydash_set",
        cves=["CVE-2023-26145"],
        module="rasp_fake_dash",
        target="set_",
        check="proto",
        arg=1,
        action=action,
    )


def use(*rules):
    _sinks.set_sink_rules(list(rules))
    install_sink_hooks()


PAYLOAD = "!!python/object/apply:os.system ['id']"


def test_pyyaml_load_blocks_when_vp_mode_and_rule_say_block(libs):
    events = use_engine("block")
    use(yaml_guard())
    with pytest.raises(RaspBlockedError):
        in_request([req(PAYLOAD, "body.doc")], lambda: libs.yaml.load(PAYLOAD))
    attrs = events[0]["attrs"]
    assert attrs["shield360.rasp.attack"] == "virtual_patch"
    assert attrs["shield360.rasp.rule"] == "vp.guard.cve_2020_14343.pyyaml_load"
    assert attrs["shield360.rasp.sink"] == "rule:guard.cve_2020_14343.pyyaml_load"
    assert attrs["shield360.rasp.cve"] == "CVE-2020-14343"
    assert attrs["shield360.rasp.decision"] == "blocked"
    assert attrs["shield360.rasp.input_key"] == "body.doc"


def test_a_benign_call_passes(libs):
    events = use_engine("block")
    use(yaml_guard())
    assert in_request([req("a: 1")], lambda: libs.yaml.load("a: 1")) == {"loaded": "a: 1"}
    assert not events


def test_capped_by_virtual_patch_not_by_the_check_attack_type(libs):
    use_engine("monitor", attacks={"virtual_patch": "block", "deserialization": "off"})
    use(yaml_guard())
    with pytest.raises(RaspBlockedError):
        in_request([req(PAYLOAD)], lambda: libs.yaml.load(PAYLOAD))


def test_virtual_patch_monitor_never_blocks(libs):
    events = use_engine("block", attacks={"virtual_patch": "monitor"})
    use(yaml_guard("block"))
    assert in_request([req(PAYLOAD)], lambda: libs.yaml.load(PAYLOAD)) == {"loaded": PAYLOAD}
    assert events.attacks() == [("virtual_patch", "vp.guard.cve_2020_14343.pyyaml_load", "monitored")]


def test_virtual_patch_block_blocks_only_when_the_rule_says_block(libs):
    events = use_engine("block")
    use(yaml_guard("monitor"))
    assert in_request([req(PAYLOAD)], lambda: libs.yaml.load(PAYLOAD)) == {"loaded": PAYLOAD}
    assert events.attacks()[0][2] == "monitored"


def test_virtual_patch_off_checks_nothing_but_counts(libs):
    events = use_engine("block", attacks={"virtual_patch": "off"})
    use(yaml_guard())
    in_request([req(PAYLOAD)], lambda: libs.yaml.load(PAYLOAD))
    assert not events
    assert _guards.guard_report()[0]["calls"] == 1


def test_proto_blocks_from_input_and_is_monitor_only_outside_a_request(libs):
    events = use_engine("block")
    use(set_guard())
    with pytest.raises(RaspBlockedError):
        in_request([req("__proto__.isAdmin", "query.path")], lambda: libs.dash.set_({}, "__proto__.isAdmin", True))
    events.clear()
    assert libs.dash.set_({}, ["constructor", "prototype", "x"], 1) == {}
    assert events.attacks() == [("virtual_patch", "vp.guard.cve_2023_26145.pydash_set", "monitored")]
    assert "shield360.rasp.input_key" not in events[0]["attrs"]
    events.clear()
    libs.dash.set_({}, "a.b", 1)
    assert not events


def test_proto_on_a_coroutine_function(libs):
    use_engine("block")
    use(
        guard_rule(
            id="guard.aset", cves=["CVE-2023-26145"], module="rasp_fake_dash", target="aset", check="proto", arg=1, action="block"
        )
    )
    with pytest.raises(RaspBlockedError):
        in_request([req("__proto__.x")], lambda: asyncio.run(libs.dash.aset({}, "__proto__.x", 1)))
    assert asyncio.run(libs.dash.aset({}, "a", 1)) == {}


def test_budget_blocks_a_long_input_and_passes_a_short_one(libs):
    use_engine("block")
    use(
        guard_rule(
            id="guard.cve_2022_25883.semver_range",
            cves=["CVE-2022-25883"],
            module="rasp_fake_semver",
            target="Range",
            check="budget",
            maxLength=256,
            action="block",
        )
    )
    evil = "1" * 300 + ".0.0"
    with pytest.raises(RaspBlockedError):
        in_request([req(evil, "query.range")], lambda: libs.parser.Range(evil))
    assert in_request([req("^1.2.3")], lambda: libs.parser.Range("^1.2.3")).raw == "^1.2.3"
    assert libs.parser.Range(evil).raw == evil


def test_budget_max_ms_reports_a_slow_call_and_never_blocks(libs):
    events = use_engine("block")
    use(
        guard_rule(
            id="guard.slow",
            cves=["CVE-2017-16137"],
            module="rasp_fake_semver",
            target="parse",
            check="budget",
            maxLength=10000,
            maxMs=5,
            action="block",
        )
    )
    assert in_request([req("1d")], lambda: libs.parser.parse("1d")) == "1d"
    assert events.attacks() == [("virtual_patch", "vp.guard.slow", "monitored")]


def test_input_template_from_the_request_blocks_and_the_apps_own_passes(libs):
    use_engine("block")
    use(
        guard_rule(
            id="guard.cve_2019_10906.jinja2",
            cves=["CVE-2019-10906"],
            module="rasp_fake_jinja",
            target="Environment.from_string",
            check="input",
            pattern=r"\{\{|\{%",
            action="block",
        )
    )
    env = libs.tpl.Environment()
    ssti = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
    with pytest.raises(RaspBlockedError):
        in_request([req(ssti, "body.name")], lambda: env.from_string(f"Hi {ssti}"))
    assert in_request([req("Alice Smith", "body.name")], lambda: env.from_string("Hi {{ name }}")) == "compiled:Hi {{ name }}"


# ---- version gating -----------------------------------------------------------------


@pytest.mark.parametrize("version,wrapped", [("5.3.1", True), ("5.4", False), ("6.0.1", False), (None, True)])
def test_wraps_only_a_version_in_range(libs, version, wrapped):
    use_engine("block")
    rule = yaml_guard()
    original = libs.yaml.load
    _guards.set_guards_in_force([rule.id])
    apply_rule(rule, libs.yaml, version)
    assert (libs.yaml.load is not original) is wrapped
    assert _guards.guard_report()[0]["wrapped"] is wrapped
    assert _guards.guard_report()[0]["version"] == version


def test_reads_the_installed_distribution_version():
    from importlib import metadata  # pylint: disable=import-outside-toplevel

    assert _guards.distribution_version("pytest") == metadata.version("pytest")
    assert _guards.distribution_version("_pytest.python") == metadata.version("pytest")
    assert _guards.distribution_version("no_such_module_shield360") is None


# ---- reachability ---------------------------------------------------------------------


def test_counts_calls_tainted_calls_and_the_first_call(libs):
    events = use_engine("block")
    use(set_guard("monitor"))
    libs.dash.set_({}, "a.b", 1)
    in_request([req("user.name", "query.path")], lambda: libs.dash.set_({}, "user.name", 1))
    in_request([req("nothing")], lambda: libs.dash.set_({}, "a.b", 1))
    g = _guards.guard_report()[0]
    assert {k: g[k] for k in ("id", "wrapped", "calls", "inputCalls")} == {
        "id": "guard.cve_2023_26145.pydash_set",
        "wrapped": True,
        "calls": 3,
        "inputCalls": 1,
    }
    assert datetime.fromisoformat(g["firstCallAt"].replace("Z", "+00:00"))
    assert not events


def test_loaded_not_called_and_not_loaded_guards():
    use_engine("block")
    rules = _sinks.parse_sink_rules(
        [
            {"id": "guard.x", "cves": ["CVE-2020-8203"], "module": "not_installed_shield360", "target": "set", "check": "proto"},
            {"id": "sink.y", "module": "m", "target": "a", "check": "sql"},
        ]
    )
    use(*rules)
    assert _guards.guard_report() == [
        {"id": "guard.x", "wrapped": False, "version": None, "calls": 0, "inputCalls": 0, "firstCallAt": None}
    ]


def test_the_reporter_sends_one_guards_record():
    reporter = RaspReporter("https://s.example", "k", "orders-api", now=lambda: 1764583200.0)
    reporter.report_guards(
        [
            {
                "id": "guard.x",
                "wrapped": True,
                "version": "4.17.20",
                "calls": 12,
                "inputCalls": 3,
                "firstCallAt": "2026-12-01T10:00:00.000Z",
            }
        ]
    )
    reporter.report_guards([])
    pending = reporter.pending()
    assert len(pending) == 1
    rec = pending[0]
    assert rec["name"] == RASP_GUARDS
    assert rec["attrs"] == {"shield360.rasp.app": "orders-api"}
    assert rec["guards"] == [
        {
            "id": "guard.x",
            "wrapped": True,
            "version": "4.17.20",
            "calls": 12,
            "inputCalls": 3,
            "firstCallAt": "2026-12-01T10:00:00.000Z",
        }
    ]


class _FakeTimers:
    """A clock and threading.Timer stand-in the test advances by hand."""

    def __init__(self):
        self.now = 1000.0
        self.timers = []

    def factory(self, wait, fn):
        timers = self

        class T:
            def __init__(self):
                self.at = timers.now + wait
                self.fn = fn
                self.cancelled = False

            def start(self):
                timers.timers.append(self)

            def cancel(self):
                self.cancelled = True

        return T()

    def advance(self, s):
        self.now += s
        for t in [t for t in self.timers if not t.cancelled and t.at <= self.now]:
            self.timers.remove(t)
            t.fn()


def test_the_first_call_sends_one_report_after_a_settle_then_at_most_every_10_minutes(libs, monkeypatch):
    clock = _FakeTimers()
    monkeypatch.setattr(_guards, "_now", lambda: clock.now)
    monkeypatch.setattr(_guards, "_timer_factory", clock.factory)
    use_engine("block")
    merge = guard_rule(id="guard.merge", cves=["CVE-2018-16487"], module="rasp_fake_dash", target="merge", check="proto", arg=1)
    use(set_guard(), merge)
    sent = []
    _guards.set_guard_report_sink(lambda g: sent.append(len([x for x in g if x["calls"] > 0])))
    libs.dash.set_({}, "a", 1)
    libs.dash.set_({}, "b", 1)
    clock.advance(_guards.FIRST_CALL_SETTLE_S - 0.001)
    assert not sent
    clock.advance(0.001)
    assert sent == [1]
    libs.dash.merge({}, {})
    clock.advance(_guards.FIRST_CALL_SETTLE_S)
    assert sent == [1]
    clock.advance(_guards.FIRST_CALL_EVERY_S - _guards.FIRST_CALL_SETTLE_S - 0.001)
    assert sent == [1]
    clock.advance(0.001)
    assert sent == [1, 2]
    clock.advance(_guards.FIRST_CALL_EVERY_S * 3)
    assert sent == [1, 2]


def test_pydash_class_pollution_from_input_blocks(libs):
    events = use_engine("block")
    use(set_guard())
    path = "__class__.__init__.__globals__.SECRET"
    with pytest.raises(RaspBlockedError):
        in_request([req(path, "body.path")], lambda: libs.dash.set_({}, path, "x"))
    assert events.attacks() == [("virtual_patch", "vp.guard.cve_2023_26145.pydash_set", "blocked")]
