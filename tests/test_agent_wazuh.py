"""Special agent: recorded answers of Wazuh 4.14.12 and 5.0.0 to sections."""

import pytest
from conftest import load_fixture

COMMON = {"api", "manager", "daemon_stats", "logs", "cluster", "agents", "agents_outdated"}


def names(sections, host=""):
    return {name.removeprefix("wazuh_") for h, name in sections if h == host}


def test_sections_of_both_versions(run_agent):
    assert names(run_agent(4)) == COMMON | {"ruleset", "tasks"}
    assert names(run_agent(5)) == COMMON | {"readiness", "tls"}


@pytest.mark.parametrize("major, version", [(4, "4.14.12"), (5, "5.0.0")])
def test_api_section(run_agent, major, version):
    api = run_agent(major)["", "wazuh_api"]
    assert api["api_version"] == version
    assert api["manager_version"] == f"v{version}"
    assert api["node"] == f"wazuh{major}-master"
    assert api["errors"] == []


@pytest.mark.parametrize("major", [4, 5])
def test_process_names_do_not_depend_on_the_version(run_agent, major):
    manager = run_agent(major)["", "wazuh_manager"]
    assert manager["major"] == major
    for name in ("analysisd", "remoted", "modulesd", "db", "clusterd"):
        assert manager["processes"][f"wazuh-{name}"] == "running"


@pytest.mark.parametrize("major", [4, 5])
def test_cluster_section(run_agent, major):
    cluster = run_agent(major)["", "wazuh_cluster"]
    assert (cluster["enabled"], cluster["running"]) == (True, True)
    assert cluster["node_type"] == "master"
    assert [n["type"] for n in cluster["nodes"]] == ["master", "worker"]
    # 5.0 does not report the agents per node; a 0 would be wrong
    assert all(("n_active_agents" in n) == (major == 4) for n in cluster["nodes"])


def test_cluster_disabled_in_4x(run_agent):
    sections = run_agent(
        4, overrides={"/cluster/status": {"data": {"enabled": "no", "running": "no"}, "error": 0}}
    )
    assert sections["", "wazuh_cluster"]["enabled"] is False
    assert "/cluster/local/info" not in run_agent.requests
    assert sections["", "wazuh_api"]["errors"] == []


def test_agents_summary(run_agent):
    for major in (4, 5):
        agents = run_agent(major)["", "wazuh_agents"]
        assert agents["disconnected"] == 1
        assert agents["never_connected"] == 1
        assert agents["total"] == sum(v for k, v in agents.items() if k != "total")


def test_daemon_stats_have_one_format(run_agent):
    for major in (4, 5):
        stats = run_agent(major)["", "wazuh_daemon_stats"]
        assert set(stats) == {"wazuh-remoted", "wazuh-analysisd", "wazuh-db"}
        assert {"events_received", "events_processed", "events_dropped"} <= set(
            stats["wazuh-analysisd"]["counters"]
        )
        assert set(stats["wazuh-db"]["counters"]) == {"queries", "execution_ms"}
        assert ({"received"} if major == 4 else {"HTTPS requests", "HTTPS connections"}) == set(
            stats["wazuh-remoted"]["queues"]
        )


@pytest.mark.parametrize("major, path", [(4, "/manager"), (5, "/cluster/wazuh5-master")])
def test_remoted_queue_is_a_share_of_its_size(run_agent, major, path):
    body = load_fixture(major, "manager_daemons" if major == 4 else "master_daemons")
    remoted = next(i for i in body["data"]["affected_items"] if "remoted" in i["name"])
    remoted["metrics"]["queues"]["received"] = {"size": 2000, "usage": 500}
    remoted["metrics"]["bytes"]["received"] = 1  # 5.0: the channel is in use
    overrides = {f"{path}/daemons/stats": body}
    stats = run_agent(major, overrides=overrides)["", "wazuh_daemon_stats"]
    assert stats["wazuh-remoted"]["queues"]["received"] == 25.0

    remoted["metrics"]["queues"]["received"] = {"size": 0, "usage": 500}  # unlimited
    stats = run_agent(major, overrides=overrides)["", "wazuh_daemon_stats"]
    assert "received" not in stats["wazuh-remoted"]["queues"]


def test_analysisd_4x_queue_usage_is_a_fraction_and_drops_are_nested(run_agent):
    body = load_fixture(4, "manager_daemons")
    metrics = next(i for i in body["data"]["affected_items"] if "analysisd" in i["name"])["metrics"]
    metrics["queues"]["others"]["usage"] = 0.55
    dropped = metrics["events"]["received_breakdown"]["dropped_breakdown"]
    dropped["agent"] = 3
    dropped["modules_breakdown"]["logcollector_breakdown"]["others"] = 7
    stats = run_agent(4, overrides={"/manager/daemons/stats": body})["", "wazuh_daemon_stats"]
    assert stats["wazuh-analysisd"]["queues"]["others"] == pytest.approx(55.0)
    assert stats["wazuh-analysisd"]["counters"]["events_dropped"] == 10


def test_readiness_names_what_is_missing(run_agent):
    data = run_agent(5)["", "wazuh_readiness"]
    assert data["wazuh-db"]["ready"] is True
    assert data["wazuh-analysisd"]["ready"] is False
    assert "ioc/url_full (failed)" in data["wazuh-analysisd"]["not_ready"]
    assert not any("geo" in name for name in data["wazuh-analysisd"]["not_ready"])


def test_disabled_content_is_not_missing(agent):
    status = {
        "wazuh-manager-analysisd": {
            "running": True,
            "ready": True,
            "spaces": {"custom": {"available": False, "enabled": False, "status": "ready"}},
        },
        "ready": True,
    }
    assert agent.readiness(status)["wazuh-analysisd"]["not_ready"] == []


@pytest.mark.parametrize("major, base", [(4, "/manager"), (5, "/cluster/wazuh5-master")])
def test_failed_endpoint_is_reported_and_keeps_the_others(agent, run_agent, major, base):
    path = f"{base}/logs/summary"
    sections = run_agent(major, overrides={path: agent.WazuhError("HTTP 403: Permission denied")})
    assert "logs" not in names(sections)
    assert {"manager", "daemon_stats", "agents"} <= names(sections)
    assert sections["", "wazuh_api"]["errors"] == [
        {"endpoint": path, "error": "HTTP 403: Permission denied"}
    ]


def test_unexpected_answer_is_reported(run_agent):
    sections = run_agent(5, overrides={"/agents/summary/status": {"data": {"new": 1}}})
    (error,) = sections["", "wazuh_api"]["errors"]
    assert error["endpoint"] == "/agents/summary/status"
    assert "unexpected answer" in error["error"]


@pytest.mark.parametrize("version", ["3.13.0", "6.0.0", ""])
def test_unsupported_version_stops(run_agent, version):
    assert run_agent(5, overrides={"/": {"data": {"api_version": version}}}) == {}
    assert run_agent.code == 1
    assert "not supported" in run_agent.stderr


def test_login_failure_stops_with_message(agent, run_agent):
    error = agent.WazuhError("Login failed: HTTP 401: Invalid credentials")
    assert run_agent(5, overrides={"/": error}) == {}
    assert run_agent.code == 1
    assert run_agent.stderr == "Login failed: HTTP 401: Invalid credentials\n"


@pytest.mark.parametrize("major", [4, 5])
def test_node_option_reports_only_that_node(run_agent, major):
    sections = run_agent(major, "--node", f"wazuh{major}-worker", "--piggyback-all-agents")
    expected = {"api", "manager", "daemon_stats", "logs"}
    assert set(sections) == {
        ("", f"wazuh_{name}") for name in expected | ({"readiness", "tls"} if major == 5 else set())
    }
    assert sections["", "wazuh_api"]["node"] == f"wazuh{major}-worker"


def test_piggyback_only_non_active_agents(run_agent):
    for major in (4, 5):
        sections = run_agent(major, "--piggyback-agents")
        hosts = {host for host, _name in sections if host}
        assert hosts == {"web-3-example", "never-1"}


def test_piggyback_with_sca_and_syscheck(run_agent):
    options = ("--piggyback-all-agents", "--piggyback-sca", "--piggyback-syscheck")
    sections = run_agent(4, *options)
    assert names(sections, "web-1-example") == {"agent", "sca", "syscheck"}
    assert names(sections, "web-3-example") == {"agent"}  # disconnected
    assert "wazuh4-master" not in {host for host, _name in sections}  # agent 000

    # 5.0 has neither endpoint, the options must do no harm
    sections = run_agent(5, *options)
    assert names(sections, "web-1-example") == {"agent"}
    assert sections["", "wazuh_api"]["errors"] == []


def test_rate_limit_stops_only_the_details(agent, run_agent):
    limit = agent.RateLimited("HTTP 429: request limit of the Wazuh API reached")
    sections = run_agent(
        4,
        "--piggyback-all-agents",
        "--piggyback-sca",
        "--piggyback-syscheck",
        overrides={"/sca/003": limit},
    )
    assert names(sections, "web-1-example") == {"agent", "sca", "syscheck"}
    assert names(sections, "web-2-example") == {"agent"}
    assert names(sections, "old-example") == {"agent"}
    assert not any("/004" in path for path in run_agent.requests)
    (error,) = sections["", "wazuh_api"]["errors"]
    assert "remaining agents" in error["error"]


@pytest.mark.parametrize(
    "name, expected",
    [("Web_Server.01", "web-server-01"), ("--a__b--", "a-b"), ("x" * 70, "x" * 63)],
)
def test_sanitize_hostname(agent, name, expected):
    assert agent.sanitize_hostname(name) == expected


def test_agents_never_share_a_piggyback_host(agent):
    agents = [
        {"id": "007", "name": "web.01"},
        {"id": "003", "name": "web-01"},
        {"id": "010", "name": "x" * 64},
        {"id": "011", "name": "x" * 65},
        {"id": "012", "name": "???"},
    ]
    result = agent.piggyback_names(agents)
    assert result["003"] == "web-01"
    assert result["007"] == "web-01-007"
    assert result["012"] == "wazuh-agent-012"
    assert len(set(result.values())) == len(agents)
    assert all(len(name) <= 63 for name in result.values())


@pytest.mark.parametrize("major", [4, 5])
@pytest.mark.parametrize(
    "policies, allowed",
    [
        ({"rbac_mode": "white"}, False),
        ({"rbac_mode": "white", "agent:read": {"agent:id:*": "deny"}}, False),
        ({"rbac_mode": "white", "agent:read": {"agent:id:*": "allow"}}, True),
        ({"rbac_mode": "black"}, True),
    ],
)
def test_no_agents_is_told_apart_from_no_permission(run_agent, major, policies, allowed):
    """Without agent:read, the API answers with zeros instead of an error."""
    zeros = {"active": 0, "disconnected": 0, "never_connected": 0, "pending": 0, "total": 0}
    empty = {"data": {"affected_items": [], "total_affected_items": 0, "failed_items": []}}
    sections = run_agent(
        major,
        "--piggyback-all-agents",
        overrides={
            "/agents/summary/status": {"data": {"connection": zeros}},
            "/agents/outdated": empty,
            "/agents": empty,
            "/security/users/me/policies": {"data": policies},
        },
    )
    assert ({"agents", "agents_outdated"} <= names(sections)) == allowed
    errors = sections["", "wazuh_api"]["errors"]
    assert len(errors) == (0 if allowed else 1)
    if not allowed:
        assert "agent:read" in errors[0]["error"]
        assert "/agents" not in run_agent.requests


def _nodes(*names_):
    items = [{"name": name} for name in names_]
    return {"data": {"affected_items": items, "total_affected_items": len(items)}}


@pytest.mark.parametrize("major", [4, 5])
def test_disconnected_node_is_told_apart_from_other_errors(agent, run_agent, major):
    worker = f"wazuh{major}-worker"
    gone = agent.WazuhError("Node does not exist")
    overrides = {
        f"/cluster/{worker}/{path}": gone
        for path in ("info", "status", "daemons/stats", "logs/summary", "daemons/remoted/tls")
    }
    overrides["/cluster/nodes"] = _nodes(f"wazuh{major}-master")
    sections = run_agent(major, "--node", worker, overrides=overrides)
    assert sections["", "wazuh_manager"] == {
        "major": major,
        "processes": {},
        "not_connected": worker,
    }

    overrides["/cluster/nodes"] = _nodes(f"wazuh{major}-master", worker)
    assert "manager" not in names(run_agent(major, "--node", worker, overrides=overrides))
    overrides["/cluster/nodes"] = agent.WazuhError("HTTP 403")
    assert "manager" not in names(run_agent(major, "--node", worker, overrides=overrides))


def test_remoted_5x_reports_the_https_listener(run_agent):
    path = "/cluster/wazuh5-master/daemons/stats"
    body = load_fixture(5, "master_daemons")
    metrics = next(i for i in body["data"]["affected_items"] if "remoted" in i["name"])["metrics"]
    metrics["http_server"]["backpressure"] = {
        "available_bytes": 25,
        "inflight_bytes": 75,
        "connections_open": 64,
        "connections_max": 256,
        "rejected_total": 9,
    }
    metrics["http_server"]["downstream"]["deferred"]["rejected_total"] = 1
    remoted = run_agent(5, overrides={path: body})["", "wazuh_daemon_stats"]["wazuh-remoted"]
    assert remoted["queues"] == {"HTTPS requests": 75.0, "HTTPS connections": 25.0}
    assert remoted["counters"]["http_overload_rejections"] == 10
    # The legacy channel is off: its zeros would look like a measurement
    assert "bytes_received" not in remoted["counters"]
    assert remoted["gauges"] == {}

    metrics["queues"]["received"] = {"size": 200, "usage": 20}
    metrics["bytes"] = {"received": 5, "sent": 6}
    remoted = run_agent(5, overrides={path: body})["", "wazuh_daemon_stats"]["wazuh-remoted"]
    assert remoted["queues"]["received"] == 10.0
    assert remoted["counters"]["bytes_received"] == 5
    assert "tcp_sessions" in remoted["gauges"]


@pytest.mark.parametrize("major, base", [(4, "/manager"), (5, "/cluster/wazuh5-master")])
def test_partly_failed_answers_are_reported(run_agent, major, base):
    path = f"{base}/daemons/stats"
    body = load_fixture(major, "manager_daemons" if major == 4 else "master_daemons")
    body["data"]["affected_items"] = body["data"]["affected_items"][:1]
    body["data"]["failed_items"] = [{"error": {"code": 1121, "message": "Socket"}, "id": ["x"]}]
    sections = run_agent(major, overrides={path: body})
    assert len(sections["", "wazuh_daemon_stats"]) == 1
    assert sections["", "wazuh_api"]["errors"] == [
        {"endpoint": path, "error": "partly failed: Socket (x)"}
    ]


@pytest.mark.parametrize("base", ["web", "a" * 63])
def test_piggyback_names_stay_unique_when_the_suffix_is_taken(agent, base):
    agents = [
        {"id": "001", "name": base},
        {"id": "002", "name": f"{base[:59]}-003"},
        {"id": "003", "name": base.upper()},
    ]
    names_ = set(agent.piggyback_names(agents).values())
    assert len(names_) == 3
    assert all(len(name) <= 63 for name in names_)


def test_timeout_stops_the_queries_per_agent(agent, run_agent):
    """Many timeouts in a row would exceed the time limit of Checkmk and lose everything."""
    overrides = {"/sca/001": agent.NoAnswer("Timeout after 30s")}
    sections = run_agent(4, "--piggyback-all-agents", "--piggyback-sca", overrides=overrides)
    assert not [p for p in run_agent.requests if p.startswith("/sca/") and p != "/sca/001"]
    assert ("web-2-example", "wazuh_agent") in sections
    assert "no more details" in sections["", "wazuh_api"]["errors"][0]["error"]


@pytest.mark.parametrize("major", [4, 5])
@pytest.mark.parametrize("change", [{"os": "x"}, {"os": -5}])
def test_unexpected_agent_does_not_move_sections_to_its_host(run_agent, major, change):
    """An error inside a piggyback block left it open: 'Wazuh API' went to the agent's host."""
    answer = load_fixture(major, "agents")
    answer["data"]["affected_items"][-1].update(change)
    sections = run_agent(
        major, "--piggyback-agents", "--piggyback-all-agents", overrides={"/agents": answer}
    )
    assert ("", "wazuh_api") in sections
    assert sections["", "wazuh_api"]["errors"][0]["endpoint"] == "/agents"
    assert ("web-1-example", "wazuh_agent") in sections


@pytest.mark.parametrize("path", ["/sca/001", "/syscheck/001/last_scan"])
@pytest.mark.parametrize("items", ["x", ["x"], [None]])
def test_unexpected_details_are_reported(run_agent, path, items):
    options = ("--piggyback-all-agents", "--piggyback-sca", "--piggyback-syscheck")
    sections = run_agent(4, *options, overrides={path: {"data": {"affected_items": items}}})
    assert len(sections["", "wazuh_api"]["errors"]) == 1
    assert names(sections, "web-2-example") == {"agent", "sca", "syscheck"}


def test_agent_listed_twice_while_paging_is_written_once(run_agent):
    answer = load_fixture(5, "agents")
    items = answer["data"]["affected_items"]
    items.append(items[0])
    answer["data"]["total_affected_items"] = len(items)
    run_agent(5, "--piggyback-all-agents", overrides={"/agents": answer})
    assert run_agent.stdout.count("<<<wazuh_agent:") == len(items) - 1


@pytest.mark.parametrize("major, path", [(5, "/cluster/local/info"), (4, "/manager/info")])
def test_unexpected_info_is_reported(run_agent, major, path):
    sections = run_agent(major, overrides={path: {"data": {"affected_items": ["x"]}}})
    assert sections["", "wazuh_api"]["errors"][0]["endpoint"] == path


def test_unexpected_root_answer_stops_with_message(run_agent):
    assert run_agent(4, overrides={"/": {"data": ["x"]}}) == {}
    assert run_agent.code == 1 and "unexpected answer" in run_agent.stderr
