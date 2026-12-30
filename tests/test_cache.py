"""Special agent: data that is not queried in every run."""

import json
import re

import pytest
from conftest import INDEXER_OPTIONS, load_fixture

DETAILS = ("--piggyback-all-agents", "--piggyback-sca", "--piggyback-syscheck")
WITH_INDEXER = ("--piggyback-all-agents", *INDEXER_OPTIONS)
VULNERABILITIES = "wazuh-states-vulnerabilities*"
PACKAGES = "wazuh-states-inventory-packages*"
ALERTS = "wazuh-findings-v5-*"
SCA = "wazuh-states-sca*"
START = 1_800_000_000


@pytest.fixture
def clock(agent, monkeypatch, tmp_path):
    """Storage of Checkmk and a clock to set: clock(seconds since the first run)."""
    monkeypatch.setenv("SERVER_SIDE_PROGRAM_STORAGE_PATH", str(tmp_path))

    def _set(seconds):
        monkeypatch.setattr(agent.time, "time", lambda: START + seconds)

    _set(0)
    return _set


def details(run_agent):
    return [p for p in run_agent.requests if p.startswith(("/sca/", "/syscheck/"))]


def indices(run_agent):
    return [index for index, _query, _aggs in run_agent.searches]


def headers(run_agent, section):
    return re.findall(rf"^<<<wazuh_{section}(?::(cached\(\d+,\d+\)))?:sep", run_agent.stdout, re.M)


def many_agents(number):
    answer = load_fixture(4, "agents")
    item = answer["data"]["affected_items"][1]
    answer["data"]["affected_items"] = [
        {**item, "id": f"{i:03}", "name": f"a{i}", "status": "active"} for i in range(1, number + 1)
    ]
    answer["data"]["total_affected_items"] = number
    return {"/agents": answer}


def test_details_are_queried_once_per_interval(run_agent, clock):
    first = run_agent(4, *DETAILS)
    assert details(run_agent)
    assert set(headers(run_agent, "sca")) == {""}

    clock(3540)
    second = run_agent(4, *DETAILS)
    assert details(run_agent) == []
    assert not {"/rules", "/decoders", "/agents/outdated"} & set(run_agent.requests)
    assert {"/agents", "/manager/status", "/tasks/status"} <= set(run_agent.requests)
    assert second == first
    for section in ("sca", "syscheck", "ruleset", "agents_outdated"):
        assert set(headers(run_agent, section)) == {f"cached({START},3660)"}
    assert set(headers(run_agent, "agent")) == {""}

    clock(3600)
    run_agent(4, *DETAILS)
    assert details(run_agent) and "/rules" in run_agent.requests
    assert set(headers(run_agent, "sca")) == {""}


def test_indexer_intervals(run_agent, clock):
    first = run_agent(5, *WITH_INDEXER)
    assert {VULNERABILITIES, SCA, ALERTS} <= set(indices(run_agent))
    clock(60)
    assert run_agent(5, *WITH_INDEXER) == first
    assert indices(run_agent) == [ALERTS]
    assert f"cached({START},960)" in headers(run_agent, "vulnerabilities")
    assert set(headers(run_agent, "alerts")) == {""}
    assert not any(path.endswith("/remoted/tls") for path in run_agent.requests)
    clock(900)
    run_agent(5, *WITH_INDEXER)
    assert VULNERABILITIES in indices(run_agent) and SCA not in indices(run_agent)


def test_intervals_can_be_set_and_switched_off(run_agent, clock):
    off = ("--vulnerabilities-interval=0", "--scans-interval=0")
    for seconds in (0, 60):
        clock(seconds)
        run_agent(5, *WITH_INDEXER, *off)
        assert {VULNERABILITIES, SCA} <= set(indices(run_agent))
        run_agent(4, *DETAILS, *off)
        assert details(run_agent) and "cached(" not in run_agent.stdout
    run_agent(4, *DETAILS, "--scans-interval=120")
    clock(170)
    run_agent(4, *DETAILS, "--scans-interval=120")
    assert details(run_agent) == []
    clock(180)
    run_agent(4, *DETAILS, "--scans-interval=120")
    assert details(run_agent)


def test_queries_per_run_are_limited_oldest_first(agent, run_agent, clock):
    overrides = many_agents(120)
    seen = []
    for run in range(3):
        clock(60 * run)
        sections = run_agent(4, *DETAILS, overrides=overrides)
        assert len(details(run_agent)) == (100, 100, 40)[run]
        seen += details(run_agent)
    assert len(set(seen)) == 240
    assert {("a1", "wazuh_sca"), ("a120", "wazuh_syscheck")} <= set(sections)
    clock(3600)  # only those of the first run are due
    run_agent(4, *DETAILS, overrides=overrides)
    assert details(run_agent) == seen[:100]


def test_no_limit_without_cache(run_agent, clock):
    run_agent(4, *DETAILS, "--scans-interval=0", overrides=many_agents(120))
    assert len(details(run_agent)) == 240


def test_no_limit_without_storage(run_agent):
    """Called by hand, not by Checkmk."""
    run_agent(4, *DETAILS, overrides=many_agents(120))
    assert len(details(run_agent)) == 240


def test_failed_agents_do_not_block_the_others(agent, run_agent, clock):
    overrides = many_agents(200)
    broken = {f"/sca/{i:03}": agent.WazuhError("no database") for i in range(1, 121)}
    for run in range(5):
        clock(60 * run)
        sections = run_agent(
            4,
            "--piggyback-all-agents",
            "--piggyback-sca",
            overrides={**overrides, **broken},
        )
        if run > 2:  # reported in every run, otherwise the service Wazuh API would flap
            assert sections["", "wazuh_api"]["errors"]
    assert len([key for key in sections if key[1] == "wazuh_sca"]) == 80


def test_failed_query_keeps_the_last_data_and_is_repeated(agent, run_agent, clock):
    first = run_agent(5, *WITH_INDEXER)
    failure = {VULNERABILITIES: agent.WazuhError("HTTP 403: no permissions")}
    for seconds in (900, 960):
        clock(seconds)
        sections = run_agent(5, *WITH_INDEXER, overrides=failure)
        key = ("web-1-example", "wazuh_vulnerabilities")
        assert sections[key] == first[key]
        assert f"cached({START},960)" in headers(run_agent, "vulnerabilities")
        (error,) = sections["", "wazuh_api"]["errors"]
        assert error["endpoint"] == "indexer, vulnerabilities"
    clock(1020)
    assert run_agent(5, *WITH_INDEXER)["", "wazuh_api"]["errors"] == []
    assert VULNERABILITIES in indices(run_agent)


def test_failed_section_keeps_the_last_data(agent, run_agent, clock):
    first = run_agent(5)
    clock(3600)
    path = "/agents/outdated"
    sections = run_agent(5, overrides={path: agent.WazuhError("HTTP 500")})
    assert sections["", "wazuh_agents_outdated"] == first["", "wazuh_agents_outdated"]
    assert headers(run_agent, "agents_outdated") == [f"cached({START},3660)"]
    assert [e["endpoint"] for e in sections["", "wazuh_api"]["errors"]] == [path]


def test_partly_failed_answer_is_repeated(run_agent, clock):
    """Otherwise the service Wazuh API would be WARN once per hour for a minute."""
    body = load_fixture(5, "outdated")
    body["data"]["affected_items"] = [{"id": "001", "name": "a", "version": "v4"}]
    body["data"]["failed_items"] = [{"error": {"message": "broken"}, "id": ["002"]}]
    for seconds in (0, 60):
        clock(seconds)
        sections = run_agent(5, overrides={"/agents/outdated": body})
        assert len(sections["", "wazuh_api"]["errors"]) == 1


def test_new_agent_is_queried_at_once_and_alone(run_agent, clock):
    agents = load_fixture(5, "agents")
    new = {**agents["data"]["affected_items"][0], "id": "099", "name": "new"}
    run_agent(5, *WITH_INDEXER)
    clock(60)
    agents["data"]["affected_items"].append({**new, "status": "active"})
    agents["data"]["total_affected_items"] += 1
    sections = run_agent(5, *WITH_INDEXER, overrides={"/agents": agents})
    asked = {
        index: query["filter"][0]["terms"]["wazuh.agent.name"]
        for index, query, _aggs in run_agent.searches
    }
    assert asked[VULNERABILITIES] == asked[SCA] == ["new"]
    assert ("web-1-example", "wazuh_vulnerabilities") in sections


@pytest.mark.parametrize("seconds, expected", [(240, False), (300, True)])
def test_missing_scan_is_asked_again_soon(run_agent, clock, seconds, expected):
    nothing = {"data": {"affected_items": [{"start": None, "end": None}]}}
    options = ("--piggyback-all-agents", "--piggyback-syscheck")
    run_agent(4, *options, overrides={"/syscheck/001/last_scan": nothing})
    clock(seconds)
    run_agent(4, *options)
    assert details(run_agent) == (["/syscheck/001/last_scan"] if expected else [])


def test_host_without_scan_does_not_refresh_all(run_agent, clock):
    run_agent(5, *WITH_INDEXER)
    clock(300)
    run_agent(5, *WITH_INDEXER)
    for index, query, _aggs in run_agent.searches:
        if index in (VULNERABILITIES, SCA):
            assert "web_1.example" not in query["filter"][0]["terms"]["wazuh.agent.name"]


def test_other_version_user_or_node_does_not_use_the_data(run_agent, clock):
    run_agent(5)
    updated = load_fixture(5, "info")
    updated["data"]["api_version"] = "5.0.1"
    run_agent(5, overrides={"/": updated})
    assert "/agents/outdated" in run_agent.requests
    run_agent(5, "--username=other", overrides={"/": updated})
    assert "/agents/outdated" in run_agent.requests
    run_agent(5, "--username=other", "--node=wazuh5-worker", overrides={"/": updated})
    assert any(path.endswith("/remoted/tls") for path in run_agent.requests)
    run_agent(5, "--username=other", overrides={"/": updated})  # a node has its own data
    assert "/agents/outdated" not in run_agent.requests


@pytest.mark.parametrize(
    "content", ["", "x", "[]", "{}", '{"fingerprint": null}', '{"entries": {"sca": [1]}}']
)
def test_damaged_storage_is_ignored(run_agent, clock, tmp_path, content):
    run_agent(4, *DETAILS)
    (file,) = [path for path in tmp_path.rglob("*") if path.is_file()]
    saved = json.loads(file.read_text())
    if content.startswith('{"entries'):
        content = json.dumps({**saved, **json.loads(content)})
    file.write_text(content)
    sections = run_agent(4, *DETAILS)
    assert details(run_agent) and sections["", "wazuh_api"]["errors"] == []


def test_storage_that_cannot_be_written_is_reported(run_agent, clock, tmp_path, monkeypatch):
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("SERVER_SIDE_PROGRAM_STORAGE_PATH", str(tmp_path / "file"))
    sections = run_agent(4, *DETAILS)
    assert ("web-1-example", "wazuh_sca") in sections
    (error,) = sections["", "wazuh_api"]["errors"]
    assert "stor" in error["error"]


def test_removed_agents_are_forgotten_and_no_secret_is_stored(run_agent, clock, tmp_path):
    run_agent(4, *DETAILS, "--username=monitoring")
    (file,) = [path for path in tmp_path.rglob("*") if path.is_file()]
    assert "web_2.example" in file.read_text()
    assert "password" not in file.read_text() and "token" not in file.read_text()
    agents = load_fixture(4, "agents")
    items = [a for a in agents["data"]["affected_items"] if a["name"] != "web_2.example"]
    agents["data"].update(affected_items=items, total_affected_items=len(items))
    clock(3600)
    run_agent(4, *DETAILS, "--username=monitoring", overrides={"/agents": agents})
    assert "web_2.example" not in file.read_text()


def test_failed_agent_list_does_not_lose_the_data(agent, run_agent, clock):
    run_agent(4, *DETAILS)
    clock(60)
    run_agent(4, *DETAILS, overrides={"/agents": agent.WazuhError("HTTP 500")})
    clock(120)
    run_agent(4, *DETAILS)
    assert details(run_agent) == []
