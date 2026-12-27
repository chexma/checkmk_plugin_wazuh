#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: Wazuh tasks, i.e. remote upgrades of agents (4.x)"""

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
)
from cmk_addons.plugins.wazuh.lib import Section, count, parse_json


def discover_wazuh_tasks(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_tasks(params: Mapping[str, Any], section: Section) -> CheckResult:
    total, by_status = section["total"], section["by_status"]
    yield Result(state=State.OK, summary=f"Tasks: {total}" if total else "No tasks")
    yield Metric("wazuh_tasks_total", total)
    yield from check_levels(
        by_status.get("Failed", 0) + by_status.get("Timeout", 0),
        levels_upper=params.get("failed_levels"),
        metric_name="wazuh_tasks_failed",
        label="Failed",
        render_func=count,
    )
    for status, metric in (
        ("In progress", "wazuh_tasks_in_progress"),
        ("Pending", "wazuh_tasks_pending"),
        ("Done", "wazuh_tasks_done"),
    ):
        yield Metric(metric, by_status.get(status, 0))
    for status, number in sorted(by_status.items()):
        yield Result(state=State.OK, notice=f"{status}: {number}")


agent_section_wazuh_tasks = AgentSection(name="wazuh_tasks", parse_function=parse_json)

check_plugin_wazuh_tasks = CheckPlugin(
    name="wazuh_tasks",
    service_name="Wazuh Tasks",
    discovery_function=discover_wazuh_tasks,
    check_function=check_wazuh_tasks,
    check_default_parameters={"failed_levels": ("fixed", (1, 5))},
    check_ruleset_name="wazuh_tasks",
)
