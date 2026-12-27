#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: severe alerts of a host (piggyback, from the Wazuh indexer)"""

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


def discover_wazuh_alerts(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_alerts(params: Mapping[str, Any], section: Section) -> CheckResult:
    yield Result(state=State.OK, summary="Last hour")
    for severity in ("critical", "high"):
        yield from check_levels(
            section[severity],
            levels_upper=params.get(f"levels_{severity}"),
            metric_name=f"wazuh_alerts_{severity}",
            label=severity.capitalize(),
            render_func=count,
        )
    for title, number in section["rules"]:
        yield Result(state=State.OK, notice=f"{number}x {title}")


agent_section_wazuh_alerts = AgentSection(name="wazuh_alerts", parse_function=parse_json)

check_plugin_wazuh_alerts = CheckPlugin(
    name="wazuh_alerts",
    service_name="Wazuh Alerts",
    discovery_function=discover_wazuh_alerts,
    check_function=check_wazuh_alerts,
    check_default_parameters={
        "levels_critical": ("fixed", (1, 5)),
        "levels_high": ("no_levels", None),
    },
    check_ruleset_name="wazuh_alerts",
)
