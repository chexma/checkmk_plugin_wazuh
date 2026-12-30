"""Rulesets, special agent call, graphing and man pages."""

import re
from pathlib import Path

import pytest
from cmk.rulesets.v1.form_specs import Dictionary, SimpleLevels, TimeSpan
from cmk.rulesets.v1.form_specs.validators import ValidationError
from cmk.rulesets.v1.rule_specs import CheckParameters, HostAndItemCondition
from cmk.server_side_calls.v1 import HostConfig, IPv4Config, Secret
from cmk_addons.plugins.wazuh.graphing import wazuh as graphing
from cmk_addons.plugins.wazuh.rulesets import check_params, special_agent
from cmk_addons.plugins.wazuh.server_side_calls.special_agent import special_agent_wazuh

PLUGIN = Path(__file__).parent.parent / "plugins/wazuh"
RULES = {
    spec.name: spec
    for name, spec in vars(check_params).items()
    if name.startswith("rule_spec_") and isinstance(spec, CheckParameters)
}
CHECKS = {
    path.stem: path.read_text() for path in sorted((PLUGIN / "agent_based").glob("wazuh_*.py"))
}


def test_every_check_has_a_man_page():
    for name in CHECKS:
        page = (PLUGIN / "checkman" / name).read_text()
        for field in ("title:", "agents:", "catalog:", "license:", "distribution:", "description:"):
            assert re.search(rf"^{field}", page, re.M), f"{name}: {field}"
        assert ("%s" in CHECKS[name]) == bool(re.search(r"^item:", page, re.M)), name


def test_rules_and_checks_match():
    used = set(re.findall(r'check_ruleset_name="(\w+)"', "".join(CHECKS.values())))
    assert used == set(RULES)
    for name, code in CHECKS.items():
        if name in RULES:
            has_item = isinstance(RULES[name].condition, HostAndItemCondition)
            assert has_item == ("%s" in code), name


def test_every_metric_is_defined_and_used():
    defined = {m.name for n, m in vars(graphing).items() if n.startswith("metric_")}
    code = "".join(CHECKS.values()) + (PLUGIN / "agent_based/wazuh_daemon_stats.py").read_text()
    emitted = set(re.findall(r'Metric\(\s*"(wazuh_\w+)"', code))
    emitted |= set(re.findall(r'metric_name="(wazuh_\w+)"', code))
    emitted |= set(re.findall(r'"(wazuh_\w+_rate)"', code))
    emitted |= {f"wazuh_tasks_{s}" for s in ("in_progress", "pending", "done")}
    emitted |= {f"wazuh_alerts_{s}" for s in ("critical", "high")}
    emitted |= {f"wazuh_vulnerabilities_{s}" for s in ("critical", "high", "medium", "low")}
    emitted |= {"wazuh_rules_total", "wazuh_decoders_total", "wazuh_tls_remaining_validity"}
    emitted |= {"wazuh_remoted_queue_usage", "wazuh_analysisd_queue_usage"}
    assert emitted == defined


@pytest.mark.parametrize(
    "rule, key", [("wazuh_agent", "levels_keepalive_age"), ("wazuh_syscheck", "scan_age_levels")]
)
def test_saved_levels_in_whole_seconds_still_load(rule, key):
    form = RULES[rule].parameter_form().elements[key].parameter_form
    assert isinstance(form, SimpleLevels) and isinstance(form.form_spec_template, TimeSpan)
    migrated = form.migrate(("fixed", (3600, 86400)))
    assert migrated == ("fixed", (3600.0, 86400.0))
    assert all(isinstance(v, float) for v in migrated[1])
    assert form.migrate(("no_levels", None)) == ("no_levels", None)


def test_rule_keys_of_0_0_5_still_exist():
    form = special_agent.rule_spec_wazuh.parameter_form()
    assert isinstance(form, Dictionary)
    assert {
        "port",
        "username",
        "password",
        "no_cert_check",
        "timeout",
        "piggyback_agents",
        "piggyback_all_agents",
        "piggyback_sca",
        "piggyback_syscheck",
    } <= set(form.elements)


def command(params, ip="192.0.2.1"):
    host = HostConfig(name="wazuh.example", ipv4_config=IPv4Config(address=ip) if ip else None)
    (cmd,) = special_agent_wazuh(params, host)
    return list(cmd.command_arguments)


def test_command_minimal():
    secret = Secret(0)
    args = command({"username": "monitoring", "password": secret})
    assert args[args.index("--password-id") + 1] is secret
    assert "--hostname=192.0.2.1" in args
    assert "--password" not in args


def test_command_indexer():
    secret = Secret(1)
    indexer = {"username": "checkmk", "password": secret, "data": ["alerts", "sca"]}
    base = {"username": "u", "password": Secret(0)}
    args = command({**base, "indexer": indexer})
    assert args[args.index("--indexer-password-id") + 1] is secret
    assert [
        a for a in args if str(a).startswith("--indexer-") and a != "--indexer-password-id"
    ] == [
        "--indexer-username=checkmk",
        "--indexer-data=alerts",
        "--indexer-data=sca",
    ]
    more = {"address": "indexer.example", "port": 9201, "no_cert_check": True}
    args = command({**base, "indexer": {**indexer, **more}})
    assert {"--indexer-address=indexer.example", "--indexer-port=9201"} <= set(args)
    assert "--indexer-no-cert-check" in args
    assert not any("indexer" in str(a) for a in command(base))


def test_command_options():
    params = {
        "username": "u",
        "password": Secret(0),
        "address": "master.example",
        "node": "worker-1",
        "port": 55001,
        "no_cert_check": True,
        "piggyback_all_agents": True,
        "piggyback_sca": False,
    }
    args = command(params)
    assert {"--hostname=master.example", "--node=worker-1", "--port=55001"} <= set(args)
    assert "--no-cert-check" in args and "--piggyback-all-agents" in args
    assert "--piggyback-sca" not in args


def test_command_intervals(agent):
    base = {"username": "u", "password": Secret(0)}
    assert not any("interval" in str(a) for a in command(base))
    args = command({**base, "vulnerabilities_interval": 0.0, "scans_interval": 7200.0})
    parsed = agent.parse_arguments(["x" if isinstance(a, Secret) else a for a in args])
    assert (parsed.vulnerabilities_interval, parsed.scans_interval) == (0, 7200)


def test_interval_forms_show_the_defaults_of_the_agent(agent):
    elements = special_agent.rule_spec_wazuh.parameter_form().elements
    defaults = agent.parse_arguments(["--hostname=x", "--password=x"])
    for name in ("vulnerabilities_interval", "scans_interval"):
        form = elements[name].parameter_form
        assert isinstance(form, TimeSpan)
        assert form.prefill.value == getattr(defaults, name)
        assert accepts(form, 0.0) and not accepts(form, -60.0) and not accepts(form, 90000.0)


def test_command_host_without_ip_uses_its_name():
    args = command({"username": "u", "password": Secret(0)}, ip=None)
    assert "--hostname=wazuh.example" in args


def test_agent_understands_values_with_a_leading_dash(agent):
    params = {"username": "-mon", "password": Secret(0), "node": "-n1", "address": "-a"}
    args = agent.parse_arguments(["x" if isinstance(a, Secret) else a for a in command(params)])
    assert (args.username, args.node, args.hostname) == ("-mon", "-n1", "-a")


def accepts(form, value):
    try:
        for validate in form.custom_validate or ():
            validate(value)
    except ValidationError:
        return False
    return True


@pytest.mark.parametrize(
    "value, valid",
    [
        ("wazuh.example", True),
        ("192.0.2.1", True),
        ("2001:db8::1", True),
        ("[2001:db8::1]", True),
        ("https://wazuh.example", False),
        ("wazuh.example/api", False),
        (" wazuh.example", False),
        ("wazuh.example\n", False),
        ("", False),
    ],
)
def test_address_form_refuses_what_cannot_work(value, valid):
    form = special_agent.rule_spec_wazuh.parameter_form().elements["address"].parameter_form
    assert accepts(form, value) == valid


def test_forms_refuse_empty_names():
    user = special_agent.rule_spec_wazuh.parameter_form().elements["username"].parameter_form
    processes = RULES["wazuh_manager"].parameter_form().elements["required_processes"]
    for form in (user, processes.parameter_form.element_template):
        assert accepts(form, "wazuh-db") and not accepts(form, "")


def test_package_lists_all_files():
    manifest = eval((PLUGIN.parent.parent / "package").read_text())  # noqa: S307
    listed = set(manifest["files"]["cmk_addons_plugins"])
    existing = {
        str(path.relative_to(PLUGIN.parent))
        for path in PLUGIN.rglob("*")
        if path.is_file() and path.suffix != ".pyc" and not path.name.startswith(".")
    }
    assert listed == existing
    assert manifest["version.min_required"] == "2.5.0"


def test_agent_has_the_version_of_the_package(agent):
    package = (PLUGIN.parent.parent / "package").read_text()
    assert f"'version': '{agent.VERSION}'" in package
