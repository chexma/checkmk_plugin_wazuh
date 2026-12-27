#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: Wazuh cluster"""

from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json

SYNC_STATES = {"ignore": State.OK, "warn": State.WARN, "crit": State.CRIT}


def discover_wazuh_cluster(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_cluster(params: Mapping[str, Any], section: Section) -> CheckResult:
    if not section["enabled"]:
        yield Result(state=State.OK, summary="Cluster disabled (single-node mode)")
        return
    if not section["running"]:
        yield Result(state=State.CRIT, summary="Cluster enabled but not running")
        return

    yield Result(state=State.OK, summary="Cluster running")
    if section["node_name"]:
        yield Result(
            state=State.OK,
            summary=f"This node: {section['node_name']} ({section['node_type']})",
        )
    nodes = section.get("nodes")
    if nodes is None:
        yield Result(
            state=State.UNKNOWN,
            summary="No information about the nodes, see the service Wazuh API",
        )
        return

    expected = params.get("expected_nodes")
    if expected is not None and len(nodes) < expected:
        yield Result(state=State.WARN, summary=f"Only {len(nodes)} of {expected} nodes connected")
    else:
        yield Result(state=State.OK, summary=f"{len(nodes)} node(s) connected")
    yield Metric("wazuh_cluster_nodes", len(nodes))

    if nodes and all("n_active_agents" in node for node in nodes):  # not in Wazuh 5.0
        yield Metric("wazuh_cluster_active_agents", sum(node["n_active_agents"] for node in nodes))

    syncing = [
        f"{node['name']}: {what} sync in progress"
        for node in nodes
        for what, key in (
            ("integrity", "sync_integrity_free"),
            ("extra-valid", "sync_extravalid_free"),
        )
        if not node[key]
    ]
    setting = params.get("sync_status", "warn")
    if syncing and setting != "ignore":
        yield Result(state=SYNC_STATES[setting], summary=", ".join(syncing))

    for node in nodes:
        agents = f", active agents: {node['n_active_agents']}" if "n_active_agents" in node else ""
        yield Result(
            state=State.OK,
            notice=f"Node {node['name']}: {node['type']}, version {node['version']}, "
            f"address {node['ip']}{agents}",
        )


agent_section_wazuh_cluster = AgentSection(name="wazuh_cluster", parse_function=parse_json)

check_plugin_wazuh_cluster = CheckPlugin(
    name="wazuh_cluster",
    service_name="Wazuh Cluster",
    discovery_function=discover_wazuh_cluster,
    check_function=check_wazuh_cluster,
    check_default_parameters={"sync_status": "warn"},
    check_ruleset_name="wazuh_cluster",
)
