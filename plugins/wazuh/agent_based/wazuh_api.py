#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: Wazuh API"""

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


def discover_wazuh_api(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_api(section: Section) -> CheckResult:
    yield Result(
        state=State.OK,
        summary=f"API {section['api_version']}, Manager {section['manager_version'] or 'unknown'}",
    )
    yield Result(state=State.OK, summary=f"Host: {section['hostname']}")

    if errors := section["errors"]:
        yield Result(
            state=State.WARN,
            summary=f"{len(errors)} queries failed" if len(errors) > 1 else "1 query failed",
            details="Failed queries (the services that need them get no data):\n"
            + "\n".join(f"{e['endpoint']}: {e['error']}" for e in errors),
        )

    for label, key in (
        ("Node", "node"),
        ("Manager type", "manager_type"),
        ("Installation path", "manager_path"),
        ("Time zone", "manager_tz_name"),
        ("API time", "timestamp"),
    ):
        if section[key]:
            yield Result(state=State.OK, notice=f"{label}: {section[key]}")


agent_section_wazuh_api = AgentSection(name="wazuh_api", parse_function=parse_json)

check_plugin_wazuh_api = CheckPlugin(
    name="wazuh_api",
    service_name="Wazuh API",
    discovery_function=discover_wazuh_api,
    check_function=check_wazuh_api,
)
