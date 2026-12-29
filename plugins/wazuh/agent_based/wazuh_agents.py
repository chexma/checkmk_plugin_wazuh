#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: number of Wazuh agents per connection state"""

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
    check_levels,
    render,
)
from cmk_addons.plugins.wazuh.lib import Section, count, parse_json


def discover_wazuh_agents(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_agents(params: Mapping[str, Any], section: Section) -> CheckResult:
    total, active = section["total"], section["active"]
    disconnected = section["disconnected"]
    yield Result(state=State.OK, summary=f"Total: {total}, Active: {active}")
    yield Metric("wazuh_agents_total", total)
    yield Metric("wazuh_agents_active", active)

    yield from check_levels(
        disconnected,
        levels_upper=params.get("levels_disconnected"),
        metric_name="wazuh_agents_disconnected",
        label="Disconnected",
        render_func=count,
    )
    yield from check_levels(
        100.0 * disconnected / total if total else 0.0,
        levels_upper=params.get("levels_disconnected_percent"),
        metric_name="wazuh_agents_disconnected_pct",
        label="Disconnected share",
        render_func=render.percent,
    )
    yield from check_levels(
        section["never_connected"],
        levels_upper=params.get("levels_never_connected"),
        metric_name="wazuh_agents_never_connected",
        label="Never connected",
        render_func=count,
    )
    yield from check_levels(
        section["pending"],
        levels_upper=params.get("levels_pending"),
        metric_name="wazuh_agents_pending",
        label="Pending",
        render_func=count,
    )


agent_section_wazuh_agents = AgentSection(name="wazuh_agents", parse_function=parse_json)

check_plugin_wazuh_agents = CheckPlugin(
    name="wazuh_agents",
    service_name="Wazuh Agents",
    discovery_function=discover_wazuh_agents,
    check_function=check_wazuh_agents,
    check_default_parameters={
        "levels_disconnected": ("fixed", (1, 5)),
        # With up to 10 agents, a single one would be 10 % or more
        "levels_disconnected_percent": ("no_levels", None),
        "levels_never_connected": ("fixed", (5, 10)),
        "levels_pending": ("fixed", (10, 20)),
    },
    check_ruleset_name="wazuh_agents",
)
