#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: summary of the latest entries in the Wazuh manager log"""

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

PROBLEMS = ("critical", "error", "warning")


def discover_wazuh_logs(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_logs(params: Mapping[str, Any], section: Section) -> CheckResult:
    totals = section["totals"]
    yield Result(
        state=State.CRIT if totals["critical"] else State.OK,
        summary=f"Critical: {totals['critical']}",
    )
    yield Metric("wazuh_log_critical", totals["critical"])
    yield from check_levels(
        totals["error"],
        levels_upper=params.get("error_levels"),
        metric_name="wazuh_log_errors",
        label="Errors",
        render_func=count,
    )
    yield from check_levels(
        totals["warning"],
        levels_upper=params.get("warning_levels"),
        metric_name="wazuh_log_warnings",
        label="Warnings",
        render_func=count,
    )
    yield Metric("wazuh_log_info", totals["info"])

    for name, stats in sorted(section["components"].items()):
        if problems := [f"{stats[level]} {level}" for level in PROBLEMS if stats.get(level)]:
            yield Result(state=State.OK, notice=f"{name}: {', '.join(problems)}")


agent_section_wazuh_logs = AgentSection(name="wazuh_logs", parse_function=parse_json)

check_plugin_wazuh_logs = CheckPlugin(
    name="wazuh_logs",
    service_name="Wazuh Logs",
    discovery_function=discover_wazuh_logs,
    check_function=check_wazuh_logs,
    check_default_parameters={
        "error_levels": ("fixed", (1, 10)),
        "warning_levels": ("no_levels", None),  # normal operation logs many warnings
    },
    check_ruleset_name="wazuh_logs",
)
