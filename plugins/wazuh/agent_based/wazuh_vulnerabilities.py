#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: open vulnerabilities of a host (piggyback, from the Wazuh indexer)"""

import time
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

DAY = 86400.0


def discover_wazuh_vulnerabilities(section: Section) -> DiscoveryResult:
    if section["scanned"]:
        yield Service()


def check_wazuh_vulnerabilities(params: Mapping[str, Any], section: Section) -> CheckResult:
    if not section["scanned"]:
        yield Result(
            state=State.UNKNOWN,
            summary="Not scanned: Wazuh has no vulnerabilities and no usable package list",
        )
        return

    counts = section["counts"]
    for severity in ("critical", "high"):
        yield from check_levels(
            counts.get(severity, 0),
            levels_upper=params.get(f"levels_{severity}"),
            metric_name=f"wazuh_vulnerabilities_{severity}",
            label=severity.capitalize(),
            render_func=count,
        )
    for severity in ("medium", "low"):
        number = counts.get(severity, 0)
        yield Result(state=State.OK, summary=f"{severity.capitalize()}: {number}")
        yield Metric(f"wazuh_vulnerabilities_{severity}", number)
    if unrated := counts.get("unrated"):
        yield Result(state=State.OK, notice=f"Without severity: {unrated}")

    if number := section.get("critical_without_update"):
        yield Result(state=State.OK, summary=f"Critical without an update: {number}")
    # Those without an update are left out, nobody could do anything about an alert
    if (oldest := section.get("oldest_critical")) is not None:
        yield from check_levels(
            max(0.0, time.time() - oldest),
            levels_upper=params.get("levels_age_critical"),
            metric_name="wazuh_vulnerabilities_oldest_critical",
            label="Oldest critical one open for",
            render_func=render.timespan,
        )
    if packages := section["packages"]:
        yield Result(
            state=State.OK,
            notice="Packages with the most critical and high ones: "
            + ", ".join(f"{name} ({number})" for name, number in packages),
        )


agent_section_wazuh_vulnerabilities = AgentSection(
    name="wazuh_vulnerabilities", parse_function=parse_json
)

check_plugin_wazuh_vulnerabilities = CheckPlugin(
    name="wazuh_vulnerabilities",
    service_name="Wazuh Vulnerabilities",
    discovery_function=discover_wazuh_vulnerabilities,
    check_function=check_wazuh_vulnerabilities,
    check_default_parameters={
        # Nearly every host has open ones, only those nobody takes care of alert
        "levels_critical": ("no_levels", None),
        "levels_high": ("no_levels", None),
        "levels_age_critical": ("fixed", (30 * DAY, 90 * DAY)),
    },
    check_ruleset_name="wazuh_vulnerabilities",
)
