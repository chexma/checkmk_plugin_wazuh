"""Check plugins, fed with what the special agent makes of the recorded answers."""

import json

import pytest
from cmk.agent_based.v2 import Metric, Result, State
from cmk_addons.plugins.wazuh.agent_based import (
    wazuh_agent,
    wazuh_agents,
    wazuh_agents_outdated,
    wazuh_alerts,
    wazuh_api,
    wazuh_cluster,
    wazuh_daemon_stats,
    wazuh_logs,
    wazuh_manager,
    wazuh_readiness,
    wazuh_ruleset,
    wazuh_sca,
    wazuh_syscheck,
    wazuh_tasks,
    wazuh_tls,
    wazuh_vulnerabilities,
)

PIGGYBACK = ("--piggyback-all-agents", "--piggyback-sca", "--piggyback-syscheck")
DAY = 86400.0


def results(output):
    return [r for r in output if isinstance(r, Result)]


def metrics(output):
    return {m.name: m.value for m in output if isinstance(m, Metric)}


def worst(output):
    return State.worst(*(r.state for r in results(output)))


def text(output):
    return "\n".join(r.details for r in results(output))


def summary(output):
    return ", ".join(r.summary for r in results(output) if r.summary)


@pytest.fixture
def section(run_agent):
    """Section data as the check gets it: agent output through the parse function."""

    def _get(major, name, host="", overrides=None):
        data = run_agent(major, *PIGGYBACK, overrides=overrides)[host, f"wazuh_{name}"]
        module = globals()[f"wazuh_{name}"]
        parse = getattr(module, f"agent_section_wazuh_{name}").parse_function
        return parse([[json.dumps(data)]])

    return _get


@pytest.mark.parametrize("module", [wazuh_agent, wazuh_api, wazuh_daemon_stats, wazuh_tls])
def test_parse(module):
    name = module.__name__.rsplit(".", 1)[1]
    parse = getattr(module, f"agent_section_{name}").parse_function
    assert parse([]) is None
    with pytest.raises(ValueError):  # a bug of the agent must not stay unnoticed
        parse([["{broken"]])


# ---------------------------------------------------------------- Wazuh API


@pytest.mark.parametrize("major", [4, 5])
def test_api_ok(section, major):
    out = list(wazuh_api.check_wazuh_api(section(major, "api")))
    assert worst(out) is State.OK
    assert f"Node: wazuh{major}-master" in text(out)


def test_api_reports_failed_endpoints(section):
    data = section(5, "api")
    data["errors"] = [
        {"endpoint": "/cluster/x/logs/summary", "error": "HTTP 403: Permission denied"},
        {"endpoint": "/agents", "error": "HTTP 500: Internal"},
    ]
    out = list(wazuh_api.check_wazuh_api(data))
    assert worst(out) is State.WARN
    assert "2 queries failed" in summary(out)
    assert "/cluster/x/logs/summary: HTTP 403: Permission denied" in text(out)
    assert "/agents: HTTP 500: Internal" in text(out)


# ---------------------------------------------------------------- Manager


@pytest.mark.parametrize("major", [4, 5])
def test_manager_ok(section, major):
    assert worst(wazuh_manager.check_wazuh_manager({}, section(major, "manager"))) is State.OK


@pytest.mark.parametrize("major", [4, 5])
def test_manager_required_process_stopped(section, major):
    data = section(major, "manager")
    data["processes"]["wazuh-remoted"] = "stopped"
    out = list(wazuh_manager.check_wazuh_manager({}, data))
    assert worst(out) is State.CRIT
    assert "wazuh-remoted (stopped)" in summary(out)


def test_manager_optional_process_stopped(section):
    data = section(5, "manager")
    data["processes"]["wazuh-authd"] = "stopped"
    out = list(wazuh_manager.check_wazuh_manager({}, data))
    assert worst(out) is State.OK
    assert "wazuh-authd" in text(out)


def test_manager_saved_4x_rule_after_upgrade(section):
    """A 0.0.5 rule lists processes that 5.0 no longer has."""
    params = {
        "required_processes": ["wazuh-analysisd", "wazuh-syscheckd", "wazuh-logcollector"],
    }
    out = list(wazuh_manager.check_wazuh_manager(params, section(5, "manager")))
    assert worst(out) is State.OK
    assert "wazuh-logcollector, wazuh-syscheckd" in text(out)

    data = section(4, "manager")
    del data["processes"]["wazuh-syscheckd"]
    out = list(wazuh_manager.check_wazuh_manager(params, data))
    assert worst(out) is State.CRIT
    assert "wazuh-syscheckd (not reported)" in summary(out)


def test_manager_rule_accepts_5x_names_and_reports_typos(section):
    check = wazuh_manager.check_wazuh_manager
    data = section(5, "manager")
    assert worst(check({"required_processes": ["wazuh-manager-remoted"]}, data)) is State.OK
    assert worst(check({"required_processes": ["wazuh-remotd"]}, data)) is State.CRIT


def test_manager_node_not_connected():
    data = {"major": 5, "processes": {}, "not_connected": "worker-1"}
    out = list(wazuh_manager.check_wazuh_manager({}, data))
    assert worst(out) is State.CRIT
    assert summary(out) == "Node worker-1 is not connected to the cluster"


# ---------------------------------------------------------------- Readiness


def test_readiness_not_ready(section):
    data = section(5, "readiness")
    out = list(wazuh_readiness.check_wazuh_readiness({"state_not_ready": 1}, data))
    assert worst(out) is State.WARN
    assert "Not ready: wazuh-analysisd, wazuh-modulesd" in summary(out)
    assert "ioc/url_full (failed)" in text(out)
    assert worst(wazuh_readiness.check_wazuh_readiness({"state_not_ready": 0}, data)) is State.OK


def test_readiness_all_ready():
    data = {"wazuh-db": {"running": True, "ready": True, "reason": "", "not_ready": []}}
    out = list(wazuh_readiness.check_wazuh_readiness({"state_not_ready": 1}, data))
    assert worst(out) is State.OK
    assert summary(out) == "All 1 daemons ready"


def test_readiness_unknown_reason_is_not_ok():
    """remoted sends a reason instead of 'ready' when its socket does not answer."""
    data = {
        "wazuh-remoted": {
            "running": True,
            "ready": None,
            "reason": "admin socket unreachable",
            "not_ready": [],
        }
    }
    out = list(wazuh_readiness.check_wazuh_readiness({"state_not_ready": 1}, data))
    assert worst(out) is State.WARN
    assert "admin socket unreachable" in text(out)


# ---------------------------------------------------------------- TLS


def tls(section, days, **bundle):
    data = section(5, "tls")
    data["listener"]["seconds_until_expiry"] = int(days * DAY)
    data["ca_bundle"].update(bundle)
    return data


@pytest.mark.parametrize(
    "days, expected",
    [(100, State.OK), (20, State.WARN), (3, State.CRIT), (-1, State.CRIT)],
)
def test_tls_remaining_validity(section, days, expected):
    params = wazuh_tls.check_plugin_wazuh_tls.check_default_parameters
    out = list(wazuh_tls.check_wazuh_tls(params, tls(section, days)))
    assert worst(out) is expected
    assert ("expired" in summary(out)) == (days < 0)


def test_tls_expiring_signing_ca(section):
    data = tls(section, 100)
    data["ca_bundle"]["certificates"][0]["seconds_until_expiry"] = int(3 * DAY)
    params = wazuh_tls.check_plugin_wazuh_tls.check_default_parameters
    assert worst(wazuh_tls.check_wazuh_tls(params, data)) is State.CRIT
    data["ca_bundle"]["certificates"][0]["signs_active_leaf"] = False
    assert worst(wazuh_tls.check_wazuh_tls(params, data)) is State.OK


@pytest.mark.parametrize("flag", ["chain_valid", "matches_active_leaf"])
def test_tls_broken_chain(section, flag):
    params = wazuh_tls.check_plugin_wazuh_tls.check_default_parameters
    assert worst(wazuh_tls.check_wazuh_tls(params, tls(section, 100, **{flag: False}))) is (
        State.CRIT
    )


@pytest.mark.parametrize(
    "bundle, expected",
    [
        ({"chain_valid": None, "matches_active_leaf": None}, "cannot be verified"),
        ({"last_read_failure": {"cause": "cannot be opened", "errno": 2}}, "cannot be opened"),
    ],
)
def test_tls_unusable_bundle_is_not_ok(section, bundle, expected):
    params = wazuh_tls.check_plugin_wazuh_tls.check_default_parameters
    out = list(wazuh_tls.check_wazuh_tls(params, tls(section, 100, **bundle)))
    assert worst(out) is State.WARN
    assert expected in summary(out)


def test_tls_not_available():
    data = {"node": "n", "available": False, "reason": "listener not started"}
    out = list(wazuh_tls.check_wazuh_tls({}, data))
    assert worst(out) is State.UNKNOWN
    assert "listener not started" in summary(out)


# ---------------------------------------------------------------- Cluster


def test_cluster(section):
    out = list(wazuh_cluster.check_wazuh_cluster({"sync_status": "warn"}, section(4, "cluster")))
    assert worst(out) is State.OK
    assert metrics(out) == {"wazuh_cluster_nodes": 2, "wazuh_cluster_active_agents": 3}

    out = list(wazuh_cluster.check_wazuh_cluster({"sync_status": "warn"}, section(5, "cluster")))
    assert worst(out) is State.OK
    assert metrics(out) == {"wazuh_cluster_nodes": 2}  # no invented agent count


def test_cluster_disabled_and_stopped():
    check = wazuh_cluster.check_wazuh_cluster
    base = {"node_name": "", "node_type": ""}
    assert worst(check({}, {"enabled": False, "running": False, **base})) is State.OK
    assert worst(check({}, {"enabled": True, "running": False, **base})) is State.CRIT


def test_cluster_too_few_nodes(section):
    out = wazuh_cluster.check_wazuh_cluster({"expected_nodes": 3}, section(5, "cluster"))
    assert worst(out) is State.WARN


def test_cluster_without_health_information(section):
    data = section(5, "cluster")
    del data["nodes"]
    assert worst(wazuh_cluster.check_wazuh_cluster({}, data)) is State.UNKNOWN
    data["nodes"] = []
    assert worst(wazuh_cluster.check_wazuh_cluster({}, data)) is State.UNKNOWN


@pytest.mark.parametrize(
    "setting, expected", [("warn", State.WARN), ("crit", State.CRIT), ("ignore", State.OK)]
)
def test_cluster_sync(section, setting, expected):
    data = section(5, "cluster")
    data["nodes"][1]["sync_integrity_free"] = False
    out = wazuh_cluster.check_wazuh_cluster({"sync_status": setting}, data)
    assert worst(out) is expected


# ---------------------------------------------------------------- Agents


@pytest.mark.parametrize("major, total", [(4, 5), (5, 4)])
def test_agents(section, major, total):
    params = wazuh_agents.check_plugin_wazuh_agents.check_default_parameters
    out = list(wazuh_agents.check_wazuh_agents(params, section(major, "agents")))
    assert worst(out) is State.WARN  # 1 disconnected, whatever its share is
    share = {"levels_disconnected_percent": ("fixed", (5.0, 10.0))}
    assert worst(wazuh_agents.check_wazuh_agents(share, section(major, "agents"))) is State.CRIT
    assert metrics(out)["wazuh_agents_total"] == total
    assert metrics(out)["wazuh_agents_disconnected"] == 1


def test_agents_none():
    params = wazuh_agents.check_plugin_wazuh_agents.check_default_parameters
    data = {"active": 0, "disconnected": 0, "never_connected": 0, "pending": 0, "total": 0}
    assert worst(wazuh_agents.check_wazuh_agents(params, data)) is State.OK


def test_agents_outdated(section):
    params = wazuh_agents_outdated.check_plugin_wazuh_agents_outdated.check_default_parameters
    check = wazuh_agents_outdated.check_wazuh_agents_outdated
    out = list(check(params, section(4, "agents_outdated")))
    assert worst(out) is State.WARN
    assert "old.example (Wazuh v4.14.11)" in text(out)
    assert worst(check(params, section(5, "agents_outdated"))) is State.OK


# ---------------------------------------------------------------- Daemons


@pytest.fixture
def store(monkeypatch):
    values = {}
    monkeypatch.setattr(wazuh_daemon_stats, "get_value_store", lambda: values)
    return values


def run_daemon(monkeypatch, item, data, now, params=None):
    monkeypatch.setattr(wazuh_daemon_stats.time, "time", lambda: now)
    return list(wazuh_daemon_stats.check_wazuh_daemon_stats(item, params or {}, data))


def daemon(counters=None, queues=None, uptime="2026-12-27T10:00:00+00:00"):
    return {
        "uptime": uptime,
        "timestamp": "2026-12-27T11:00:00+00:00",
        "counters": counters or {},
        "gauges": {},
        "queues": queues or {},
    }


@pytest.mark.parametrize("major", [4, 5])
def test_daemon_discovery(section, major):
    services = wazuh_daemon_stats.discover_wazuh_daemon_stats(section(major, "daemon_stats"))
    assert {s.item for s in services} == {"wazuh-remoted", "wazuh-analysisd", "wazuh-db"}


@pytest.mark.parametrize("major", [4, 5])
@pytest.mark.parametrize("item", ["wazuh-remoted", "wazuh-analysisd", "wazuh-db"])
def test_daemon_recorded(section, store, monkeypatch, major, item):
    data = section(major, "daemon_stats")
    first = run_daemon(monkeypatch, item, data, 1000.0)
    assert worst(first) is State.OK
    assert "wazuh_daemon_uptime" in metrics(first)
    second = run_daemon(monkeypatch, item, data, 1060.0)
    assert worst(second) is State.OK
    assert len(metrics(second)) > 1


def test_daemon_counters_become_rates(store, monkeypatch):
    name = "wazuh-analysisd"
    run_daemon(monkeypatch, name, {name: daemon({"events_received": 100})}, 1000.0)
    out = run_daemon(monkeypatch, name, {name: daemon({"events_received": 700})}, 1060.0)
    assert metrics(out)["wazuh_analysisd_events_received_rate"] == pytest.approx(10.0)


def test_daemon_restart_gives_no_negative_rate(store, monkeypatch):
    name = "wazuh-analysisd"
    run_daemon(monkeypatch, name, {name: daemon({"events_received": 700})}, 1000.0)
    out = run_daemon(monkeypatch, name, {name: daemon({"events_received": 5})}, 1060.0)
    assert worst(out) is State.OK
    assert "wazuh_analysisd_events_received_rate" not in metrics(out)
    out = run_daemon(monkeypatch, name, {name: daemon({"events_received": 65})}, 1120.0)
    assert metrics(out)["wazuh_analysisd_events_received_rate"] == pytest.approx(1.0)


def test_daemon_db_time_per_query(store, monkeypatch):
    def data(queries, ms):
        return {"wazuh-db": daemon({"queries": queries, "execution_ms": ms})}

    run_daemon(monkeypatch, "wazuh-db", data(100, 50), 1000.0)
    out = metrics(run_daemon(monkeypatch, "wazuh-db", data(300, 450), 1060.0))
    assert out["wazuh_db_time_per_query"] == pytest.approx(0.002)
    out = metrics(run_daemon(monkeypatch, "wazuh-db", data(300, 450), 1120.0))
    assert "wazuh_db_time_per_query" not in out  # no query, no average


@pytest.mark.parametrize("usage, expected", [(55, State.OK), (75, State.WARN), (95, State.CRIT)])
def test_daemon_fullest_queue_counts(store, monkeypatch, usage, expected):
    data = {"wazuh-analysisd": daemon(queues={"alerts": 1.0, "others": usage})}
    params = {"queue_usage_levels": ("fixed", (70.0, 90.0))}
    out = run_daemon(monkeypatch, "wazuh-analysisd", data, 1000.0, params)
    assert worst(out) is expected
    assert metrics(out)["wazuh_analysisd_queue_usage"] == usage
    assert "others" in text(out)


def test_daemon_uptime_uses_the_clock_of_the_manager(store, monkeypatch):
    out = run_daemon(monkeypatch, "wazuh-db", {"wazuh-db": daemon()}, 0.0)
    assert metrics(out)["wazuh_daemon_uptime"] == 3600


def test_daemon_missing(store, monkeypatch):
    assert run_daemon(monkeypatch, "wazuh-gone", {"wazuh-db": daemon()}, 0.0) == []


# ---------------------------------------------------------------- Logs, ruleset, tasks


@pytest.mark.parametrize("major", [4, 5])
def test_logs(section, major):
    params = {"error_levels": ("no_levels", None), "warning_levels": ("no_levels", None)}
    out = list(wazuh_logs.check_wazuh_logs(params, section(major, "logs")))
    assert worst(out) is State.OK
    assert set(metrics(out)) == {
        f"wazuh_log_{k}" for k in ("critical", "errors", "warnings", "info")
    }


def test_logs_warnings_alone_do_not_alert_by_default():
    """A healthy, idle Wazuh 5.0 logs hundreds of warnings."""
    params = wazuh_logs.check_plugin_wazuh_logs.check_default_parameters
    stats = {"all": 200, "critical": 0, "error": 0, "warning": 200, "info": 0}
    data = {"totals": stats, "components": {}}
    out = list(wazuh_logs.check_wazuh_logs(params, data))
    assert worst(out) is State.OK
    assert metrics(out)["wazuh_log_warnings"] == 200
    assert worst(wazuh_logs.check_wazuh_logs({"warning_levels": ("fixed", (10, 50))}, data)) is (
        State.CRIT
    )
    data["totals"] = {**stats, "error": 1}
    assert worst(wazuh_logs.check_wazuh_logs(params, data)) is State.WARN


def test_logs_critical():
    stats = {"all": 1, "critical": 1, "error": 0, "warning": 0, "info": 0}
    out = list(wazuh_logs.check_wazuh_logs({}, {"totals": stats, "components": {"x": stats}}))
    assert worst(out) is State.CRIT
    assert "x: 1 critical" in text(out)


def test_ruleset(section):
    data = section(4, "ruleset")
    assert worst(wazuh_ruleset.check_wazuh_ruleset({}, data)) is State.OK
    assert data["rules_total"] > 1000
    assert worst(wazuh_ruleset.check_wazuh_ruleset({"min_rules": 10**6}, data)) is State.WARN
    assert worst(wazuh_ruleset.check_wazuh_ruleset({"min_decoders": 10**6}, data)) is State.WARN


def test_tasks(section):
    params = {"failed_levels": ("fixed", (1, 5))}
    out = list(wazuh_tasks.check_wazuh_tasks(params, section(4, "tasks")))
    assert (worst(out), summary(out)) == (State.OK, "No tasks, Failed: 0")
    data = {"total": 4, "by_status": {"Done": 1, "Failed": 1, "Timeout": 1, "Cancelled": 1}}
    out = list(wazuh_tasks.check_wazuh_tasks(params, data))
    assert worst(out) is State.WARN
    assert metrics(out)["wazuh_tasks_failed"] == 2  # a timed out upgrade has failed, too
    assert "Cancelled: 1" in text(out)


# ---------------------------------------------------------------- Piggyback


NOW = 1798363560.0  # shortly after the 4.14 recording


@pytest.mark.parametrize("major", [4, 5])
def test_agent_active(section, monkeypatch, major):
    monkeypatch.setattr(wazuh_agent.time, "time", lambda: NOW)
    data = section(major, "agent", "web-1-example")
    params = wazuh_agent.check_plugin_wazuh_agent.check_default_parameters
    out = list(wazuh_agent.check_wazuh_agent(params, data))
    assert worst(out) is State.OK
    assert ("Manager:" in text(out)) == (major == 4)
    labels = {label.name for label in wazuh_agent.host_label_wazuh_agent(data)}
    assert {"wazuh/agent", "wazuh/os_name", "wazuh/group/default"} <= labels
    assert not any(label.startswith("cmk/") for label in labels)  # reserved for Checkmk


@pytest.mark.parametrize("setting, expected", [("warn", State.WARN), ("crit", State.CRIT)])
@pytest.mark.parametrize("major", [4, 5])
def test_agent_disconnected(section, major, setting, expected):
    data = section(major, "agent", "web-3-example")
    out = wazuh_agent.check_wazuh_agent({"disconnected_state": setting}, data)
    assert worst(out) is expected


@pytest.mark.parametrize("major", [4, 5])
def test_agent_never_connected(section, major):
    data = section(major, "agent", "never-1")
    assert worst(wazuh_agent.check_wazuh_agent({}, data)) is State.WARN


def test_agent_clock_skew(section, monkeypatch):
    monkeypatch.setattr(wazuh_agent.time, "time", lambda: 0.0)
    assert "0 seconds" in summary(
        wazuh_agent.check_wazuh_agent({}, section(5, "agent", "web-1-example"))
    )


def test_sca(section):
    data = section(4, "sca", "web-1-example")
    (service,) = wazuh_sca.discover_wazuh_sca(data)
    params = wazuh_sca.check_plugin_wazuh_sca.check_default_parameters
    out = list(wazuh_sca.check_wazuh_sca(service.item, params, data))
    assert worst(out) is State.OK  # a freshly installed system fails hundreds of checks
    for levels in (
        {"score_levels": ("fixed", (70.0, 50.0))},
        {"failed_levels": ("fixed", (1, 50))},
    ):
        assert worst(wazuh_sca.check_wazuh_sca(service.item, levels, data)) is State.WARN
    assert metrics(out)["wazuh_sca_score"] == 51
    assert summary(out).count("51") == 1
    assert list(wazuh_sca.check_wazuh_sca("gone", params, data)) == []


def test_sca_without_an_applicable_check():
    policy = {"policy_id": "p", "name": "P", "pass": 0, "fail": 0, "invalid": 7}
    data = {"policies": [{**policy, "total_checks": 7, "score": 0}]}
    params = wazuh_sca.check_plugin_wazuh_sca.check_default_parameters
    out = list(wazuh_sca.check_wazuh_sca("p", params, data))
    assert worst(out) is State.OK
    assert "wazuh_sca_score" not in metrics(out)


@pytest.mark.parametrize(
    "status, sync, params, expected",
    [
        ("active", "synced", {}, 0),
        ("active", "not synced", {}, 1),
        ("active", "not synced", {"state_not_synced": 0}, 0),
        ("active", "", {}, None),  # 5.0 does not report it
        ("disconnected", "not synced", {}, None),  # cannot fetch it
    ],
)
def test_agent_group_configuration(section, status, sync, params, expected):
    data = {**section(4, "agent", "web-1-example"), "status": status, "group_config_status": sync}
    out = results(wazuh_agent.check_wazuh_agent(params, data))
    states = [r.state for r in out if "not synchronized" in r.summary]
    assert states == ([State(expected)] if sync == "not synced" and expected is not None else [])


def vulnerabilities(params=None, **data):
    section = {"scanned": True, "counts": {}, "oldest_critical": None, "packages": [], **data}
    plugin = wazuh_vulnerabilities.check_plugin_wazuh_vulnerabilities
    params = {**plugin.check_default_parameters, **(params or {})}
    return list(wazuh_vulnerabilities.check_wazuh_vulnerabilities(params, section))


@pytest.mark.parametrize("days, expected", [(29, 0), (31, 1), (91, 2), (-1, 0)])
def test_vulnerabilities_age_alerts(monkeypatch, days, expected):
    monkeypatch.setattr(wazuh_vulnerabilities.time, "time", lambda: NOW)
    counts = {"critical": 2, "high": 90, "low": 1, "unrated": 3}
    out = vulnerabilities(
        counts=counts, oldest_critical=NOW - days * DAY, packages=[["openssl", 3]]
    )
    assert worst(out) is State(expected)
    assert metrics(out)["wazuh_vulnerabilities_high"] == 90
    assert metrics(out)["wazuh_vulnerabilities_medium"] == 0
    assert "openssl (3)" in text(out) and "Without severity: 3" in text(out)
    assert "openssl" not in summary(out)


def test_vulnerabilities_none_and_not_scanned():
    out = vulnerabilities()
    assert worst(out) is State.OK
    assert metrics(out)["wazuh_vulnerabilities_critical"] == 0
    assert "wazuh_vulnerabilities_oldest_critical" not in metrics(out)
    assert worst(vulnerabilities(scanned=False)) is State.UNKNOWN
    discover = wazuh_vulnerabilities.discover_wazuh_vulnerabilities
    assert [len(list(discover({"scanned": s}))) for s in (True, False)] == [1, 0]


def test_vulnerabilities_without_an_update():
    out = vulnerabilities(counts={"critical": 27}, critical_without_update=27)
    assert worst(out) is State.OK
    assert "Critical without an update: 27" in summary(out)
    assert metrics(out)["wazuh_vulnerabilities_critical"] == 27
    assert "without an update" not in text(vulnerabilities(counts={"critical": 1}))


def test_vulnerabilities_levels_for_numbers():
    levels = {"levels_critical": ("fixed", (1, 10)), "levels_high": ("fixed", (10, 50))}
    assert worst(vulnerabilities(levels, counts={"critical": 1})) is State.WARN
    assert worst(vulnerabilities(levels, counts={"high": 50})) is State.CRIT


@pytest.mark.parametrize("critical, high, expected", [(0, 99, 0), (1, 0, 1), (5, 0, 2)])
def test_alerts(critical, high, expected):
    data = {"critical": critical, "high": high, "rules": [["Rootkit found", 7]]}
    plugin = wazuh_alerts.check_plugin_wazuh_alerts
    assert len(list(wazuh_alerts.discover_wazuh_alerts(data))) == 1
    out = list(wazuh_alerts.check_wazuh_alerts(plugin.check_default_parameters, data))
    assert worst(out) is State(expected)
    assert metrics(out) == {"wazuh_alerts_critical": critical, "wazuh_alerts_high": high}
    assert "7x Rootkit found" in text(out)


@pytest.mark.parametrize("age, expected", [(3600, 0), (100000, 1), (200000, 2), (-60, 0)])
def test_syscheck(section, monkeypatch, age, expected):
    data = section(4, "syscheck", "web-1-example")
    end = wazuh_syscheck.parse_timestamp(data["end"])
    monkeypatch.setattr(wazuh_syscheck.time, "time", lambda: end + age)
    params = wazuh_syscheck.check_plugin_wazuh_syscheck.check_default_parameters
    out = list(wazuh_syscheck.check_wazuh_syscheck(params, data))
    assert worst(out) is State(expected)
    assert set(metrics(out)) == {"wazuh_syscheck_scan_age"}


@pytest.mark.parametrize("age, expected", [(600, 0), (100000, 1), (200000, 2)])
def test_syscheck_scan_in_progress(monkeypatch, age, expected):
    data = {"start": "2026-12-27T09:25:21+00:00", "end": None}
    start = wazuh_syscheck.parse_timestamp(data["start"])
    monkeypatch.setattr(wazuh_syscheck.time, "time", lambda: start + age)
    params = wazuh_syscheck.check_plugin_wazuh_syscheck.check_default_parameters
    out = list(wazuh_syscheck.check_wazuh_syscheck(params, data))
    assert worst(out) is State(expected)
    assert "Scan in progress for" in summary(out)


def test_syscheck_never():
    out = wazuh_syscheck.check_wazuh_syscheck({}, {"start": None, "end": None})
    assert worst(out) is State.WARN


# ---------------------------------------------------------------- Helpers


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-12-27T09:12:02Z", 1798362722.0),
        ("2026-12-27T09:12:02+00:00", 1798362722.0),
        ("2026-12-27T09:12:02.000Z", 1798362722.0),
        ("2026-12-27 09:12:02+00:00", 1798362722.0),
        ("n/a", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_timestamp(value, expected):
    assert wazuh_syscheck.parse_timestamp(value) == expected
