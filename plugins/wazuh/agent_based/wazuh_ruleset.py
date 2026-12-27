#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: size of the Wazuh ruleset (4.x)"""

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
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json


def discover_wazuh_ruleset(section: Section) -> DiscoveryResult:
    yield Service()


def check_wazuh_ruleset(params: Mapping[str, Any], section: Section) -> CheckResult:
    for label, kind in (("Rules", "rules"), ("Decoders", "decoders")):
        total, minimum = section[f"{kind}_total"], params.get(f"min_{kind}")
        too_few = minimum is not None and total < minimum
        yield Result(
            state=State.WARN if too_few else State.OK,
            summary=f"{label}: {total}" + (f" (expected at least {minimum})" if too_few else ""),
        )
        yield Metric(f"wazuh_{kind}_total", total)


agent_section_wazuh_ruleset = AgentSection(name="wazuh_ruleset", parse_function=parse_json)

check_plugin_wazuh_ruleset = CheckPlugin(
    name="wazuh_ruleset",
    service_name="Wazuh Ruleset",
    discovery_function=discover_wazuh_ruleset,
    check_function=check_wazuh_ruleset,
    check_default_parameters={},
    check_ruleset_name="wazuh_ruleset",
)
