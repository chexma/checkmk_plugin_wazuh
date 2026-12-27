#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: processes of the Wazuh manager"""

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

# Processes that must run unless the rule names others. In 5.0, authd only
# enrolls new agents and can be switched off. apid answers the query itself.
REQUIRED = {
    4: (
        "wazuh-analysisd",
        "wazuh-remoted",
        "wazuh-syscheckd",
        "wazuh-logcollector",
        "wazuh-modulesd",
        "wazuh-db",
        "wazuh-execd",
    ),
    5: (
        "wazuh-analysisd",
        "wazuh-remoted",
        "wazuh-modulesd",
        "wazuh-db",
        "wazuh-clusterd",
    ),
}

# Processes of the 4.x manager that 5.0 does not have. Rules written for 4.x
# may still name them.
REMOVED_IN_5 = {
    "wazuh-agentlessd",
    "wazuh-csyslogd",
    "wazuh-dbd",
    "wazuh-execd",
    "wazuh-integratord",
    "wazuh-logcollector",
    "wazuh-maild",
    "wazuh-monitord",
    "wazuh-reportd",
    "wazuh-syscheckd",
}


def discover_wazuh_manager(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_manager(params: Mapping[str, Any], section: Section) -> CheckResult:
    if node := section.get("not_connected"):
        yield Result(state=State.CRIT, summary=f"Node {node} is not connected to the cluster")
        return

    processes = section["processes"]
    major = section["major"]
    required = {
        name.replace("wazuh-manager-", "wazuh-")
        for name in params.get("required_processes", REQUIRED[major])
    }
    removed = required & REMOVED_IN_5 - set(processes) if major >= 5 else set()
    failed = {
        name: processes.get(name, "not reported")
        for name in sorted(required - removed)
        if processes.get(name) != "running"
    }
    running = sum(1 for state in processes.values() if state == "running")

    yield Result(state=State.OK, summary=f"{running} processes running")
    if failed:
        yield Result(
            state=State.CRIT,
            summary="Required but not running: "
            + ", ".join(f"{name} ({state})" for name, state in failed.items()),
        )
    if removed:
        yield Result(
            state=State.OK,
            notice=f"Required by the rule, but not part of Wazuh {major}: "
            + ", ".join(sorted(removed)),
        )
    for name, state in sorted(processes.items()):
        yield Result(
            state=State.OK,
            notice=f"{name}: {state}{' (required)' if name in required else ''}",
        )


agent_section_wazuh_manager = AgentSection(name="wazuh_manager", parse_function=parse_json)

check_plugin_wazuh_manager = CheckPlugin(
    name="wazuh_manager",
    service_name="Wazuh Manager",
    discovery_function=discover_wazuh_manager,
    check_function=check_wazuh_manager,
    check_default_parameters={},
    check_ruleset_name="wazuh_manager",
)
