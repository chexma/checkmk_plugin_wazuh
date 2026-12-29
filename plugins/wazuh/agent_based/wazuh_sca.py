#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: Security Configuration Assessment of an agent (piggyback)"""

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


def discover_wazuh_sca(section: Section) -> DiscoveryResult:
    for policy in section["policies"]:
        yield Service(item=policy["policy_id"])


def check_wazuh_sca(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    policy = next((p for p in section["policies"] if p["policy_id"] == item), None)
    if policy is None:
        return

    if policy["pass"] + policy["fail"]:
        yield from check_levels(
            policy["score"],
            levels_lower=params.get("score_levels"),
            metric_name="wazuh_sca_score",
            label="Score",
            render_func=render.percent,
        )
    else:  # the score is 0 then, but says nothing
        yield Result(state=State.OK, summary="No check was applicable")
    yield from check_levels(
        policy["fail"],
        levels_upper=params.get("failed_levels"),
        metric_name="wazuh_sca_failed",
        label="Failed",
        render_func=count,
    )
    yield Metric("wazuh_sca_passed", policy["pass"])
    yield Metric("wazuh_sca_invalid", policy["invalid"])
    yield Metric("wazuh_sca_total", policy["total_checks"])
    yield Result(state=State.OK, notice=f"Policy: {policy.get('name') or item}")
    yield Result(
        state=State.OK,
        notice=f"Checks: {policy['pass']} passed, {policy['fail']} failed, "
        f"{policy['invalid']} not applicable, {policy['total_checks']} in total",
    )
    if policy.get("end_scan"):
        yield Result(state=State.OK, notice=f"Last scan: {policy['end_scan']}")


agent_section_wazuh_sca = AgentSection(name="wazuh_sca", parse_function=parse_json)

check_plugin_wazuh_sca = CheckPlugin(
    name="wazuh_sca",
    service_name="Wazuh SCA %s",
    discovery_function=discover_wazuh_sca,
    check_function=check_wazuh_sca,
    # A freshly installed system fails hundreds of checks of a CIS benchmark
    check_default_parameters={
        "score_levels": ("no_levels", None),
        "failed_levels": ("no_levels", None),
    },
    check_ruleset_name="wazuh_sca",
)
