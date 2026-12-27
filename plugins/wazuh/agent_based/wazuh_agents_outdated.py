#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: Wazuh agents that are older than their manager"""

from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Result,
    Service,
    State,
    check_levels,
)
from cmk_addons.plugins.wazuh.lib import Section, count, parse_json


def discover_wazuh_agents_outdated(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_agents_outdated(params: Mapping[str, Any], section: Section) -> CheckResult:
    total, agents = section["total"], section["agents"]
    yield from check_levels(
        total,
        levels_upper=params.get("outdated_levels"),
        metric_name="wazuh_agents_outdated",
        label="Outdated agents",
        render_func=count,
    )
    for agent in agents:
        yield Result(state=State.OK, notice=f"{agent['name']} ({agent['version']})")
    if total > len(agents):
        yield Result(state=State.OK, notice=f"... and {total - len(agents)} more")


agent_section_wazuh_agents_outdated = AgentSection(
    name="wazuh_agents_outdated", parse_function=parse_json
)

check_plugin_wazuh_agents_outdated = CheckPlugin(
    name="wazuh_agents_outdated",
    service_name="Wazuh Agents Outdated",
    discovery_function=discover_wazuh_agents_outdated,
    check_function=check_wazuh_agents_outdated,
    check_default_parameters={"outdated_levels": ("fixed", (1, 5))},
    check_ruleset_name="wazuh_agents_outdated",
)
