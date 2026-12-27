#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: readiness of a Wazuh 5.0 node"""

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
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json


def discover_wazuh_readiness(section: Section) -> DiscoveryResult:
    if section:
        yield Service()


def check_wazuh_readiness(params: Mapping[str, Any], section: Section) -> CheckResult:
    # A stopped daemon is a matter for the service 'Wazuh Manager'
    running = {name: daemon for name, daemon in section.items() if daemon["running"]}
    waiting = sorted(name for name, daemon in running.items() if daemon["ready"] is not True)
    if waiting:
        yield Result(
            state=State(params.get("state_not_ready", 1)),
            summary=f"Not ready: {', '.join(waiting)}",
        )
    else:
        yield Result(state=State.OK, summary=f"All {len(running)} daemons ready")

    for name, daemon in sorted(section.items()):
        if not daemon["running"]:
            text = "not running"
        elif daemon["ready"] is True:
            text = "ready"
        else:
            text = daemon["reason"] or "not ready"
        if daemon["not_ready"]:
            text += f", not available: {', '.join(daemon['not_ready'])}"
        yield Result(state=State.OK, notice=f"{name}: {text}")


agent_section_wazuh_readiness = AgentSection(name="wazuh_readiness", parse_function=parse_json)

check_plugin_wazuh_readiness = CheckPlugin(
    name="wazuh_readiness",
    service_name="Wazuh Node Readiness",
    discovery_function=discover_wazuh_readiness,
    check_function=check_wazuh_readiness,
    check_default_parameters={"state_not_ready": 1},
    check_ruleset_name="wazuh_readiness",
)
