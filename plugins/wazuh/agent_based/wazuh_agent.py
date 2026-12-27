#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: a single Wazuh agent (piggyback)"""

import time
from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    HostLabel,
    HostLabelGenerator,
    Result,
    Service,
    State,
    check_levels,
    render,
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json, parse_timestamp

DISCONNECTED_STATES = {"warn": State.WARN, "crit": State.CRIT}
STATES = {"active": State.OK, "pending": State.WARN, "never_connected": State.WARN}


def host_label_wazuh_agent(section: Section) -> HostLabelGenerator:
    """Host labels of a Wazuh agent

    Labels:
        cmk/wazuh_agent: "yes" for every host with a Wazuh agent
        cmk/os_platform: platform as reported by the agent, e.g. "ubuntu"
        cmk/os_name: name of the operating system, e.g. "Ubuntu"
        wazuh/group/<group>: "yes" for every group of the agent
    """
    yield HostLabel("cmk/wazuh_agent", "yes")
    if section["os_platform"]:
        yield HostLabel("cmk/os_platform", section["os_platform"])
    if section["os_name"]:
        yield HostLabel("cmk/os_name", section["os_name"])
    for group in section["group"]:
        yield HostLabel(f"wazuh/group/{group}", "yes")


def discover_wazuh_agent(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_agent(params: Mapping[str, Any], section: Section) -> CheckResult:
    status = section["status"]
    if status == "disconnected":
        state = DISCONNECTED_STATES[params.get("disconnected_state", "warn")]
    else:
        state = STATES.get(status, State.UNKNOWN)
    yield Result(state=state, summary=f"Status: {status or 'unknown'}")
    if section["version"]:
        yield Result(state=State.OK, summary=f"Version: {section['version']}")

    if (keepalive := parse_timestamp(section["last_keepalive"])) is not None:
        yield from check_levels(
            # Clamp: the clock of the manager may run ahead of the Checkmk server's
            max(0.0, time.time() - keepalive),
            levels_upper=params.get("levels_keepalive_age"),
            label="Last keepalive",
            render_func=render.timespan,
        )

    # Only 4.x reports it. An agent that is away cannot fetch its configuration.
    if status == "active" and section.get("group_config_status") == "not synced":
        yield Result(
            state=State(params.get("state_not_synced", 1)),
            summary="Group configuration not synchronized",
        )

    system = f"{section['os_name']} {section['os_version']}".strip()
    if section["os_platform"]:
        system = f"{system} ({section['os_platform']})".strip()
    for label, value in (
        ("ID", section["id"]),
        ("IP", section["ip"]),
        ("Manager", section["manager"]),
        ("Node", section["node_name"]),
        ("OS", system),
        ("Groups", ", ".join(section["group"])),
        ("Registered", section["date_add"]),
    ):
        if value:
            yield Result(state=State.OK, notice=f"{label}: {value}")


agent_section_wazuh_agent = AgentSection(
    name="wazuh_agent",
    parse_function=parse_json,
    host_label_function=host_label_wazuh_agent,
)

check_plugin_wazuh_agent = CheckPlugin(
    name="wazuh_agent",
    service_name="Wazuh Agent",
    discovery_function=discover_wazuh_agent,
    check_function=check_wazuh_agent,
    check_default_parameters={
        "disconnected_state": "warn",
        "levels_keepalive_age": ("fixed", (3600.0, 86400.0)),
        "state_not_synced": 1,
    },
    check_ruleset_name="wazuh_agent",
)
