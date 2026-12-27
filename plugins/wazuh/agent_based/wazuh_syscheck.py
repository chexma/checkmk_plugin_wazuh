#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: last file integrity scan of an agent (piggyback, 4.x)"""

import time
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
    render,
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json, parse_timestamp


def discover_wazuh_syscheck(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_syscheck(params: Mapping[str, Any], section: Section) -> CheckResult:
    start, end = section.get("start"), section.get("end")
    if (finished := parse_timestamp(end)) is not None:
        yield from check_levels(
            # Clamp: the clock of the manager may run ahead of the Checkmk server's
            max(0.0, time.time() - finished),
            levels_upper=params.get("scan_age_levels"),
            metric_name="wazuh_syscheck_scan_age",
            label="Time since last scan",
            render_func=render.timespan,
        )
        yield Result(state=State.OK, notice=f"Last scan: {start} to {end}")
    elif (started := parse_timestamp(start)) is not None:
        yield from check_levels(
            max(0.0, time.time() - started),
            levels_upper=params.get("scan_age_levels"),
            label="Scan in progress for",
            render_func=render.timespan,
        )
    else:
        yield Result(state=State.WARN, summary="No scan completed yet")


agent_section_wazuh_syscheck = AgentSection(name="wazuh_syscheck", parse_function=parse_json)

check_plugin_wazuh_syscheck = CheckPlugin(
    name="wazuh_syscheck",
    service_name="Wazuh Syscheck",
    discovery_function=discover_wazuh_syscheck,
    check_function=check_wazuh_syscheck,
    check_default_parameters={"scan_age_levels": ("fixed", (86400.0, 172800.0))},
    check_ruleset_name="wazuh_syscheck",
)
