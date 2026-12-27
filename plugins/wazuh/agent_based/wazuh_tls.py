#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: certificate that a Wazuh 5.0 node presents to its agents"""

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
from cmk_addons.plugins.wazuh.lib import Section, parse_json


def discover_wazuh_tls(section: Section) -> DiscoveryResult:
    yield Service()


def _check_validity(
    label: str, certificate: Mapping[str, Any], params: Mapping[str, Any], metric: str | None
) -> CheckResult:
    remaining = certificate["seconds_until_expiry"]
    if remaining <= 0:
        yield Result(state=State.CRIT, summary=f"{label} expired {render.timespan(-remaining)} ago")
        return
    yield from check_levels(
        remaining,
        levels_lower=params.get("levels_remaining"),
        metric_name=metric,
        label=f"{label} valid for",
        render_func=render.timespan,
    )


def check_wazuh_tls(params: Mapping[str, Any], section: Section) -> CheckResult:
    if not section.get("available"):
        yield Result(
            state=State.UNKNOWN,
            summary=f"No certificate information: {section.get('reason') or 'unknown reason'}",
        )
        return

    listener, bundle = section["listener"], section["ca_bundle"]
    yield from _check_validity("Certificate", listener, params, "wazuh_tls_remaining_validity")
    for ca in bundle.get("certificates") or []:
        if ca.get("signs_active_leaf"):
            yield from _check_validity("Signing CA", ca, params, None)
    if failure := bundle.get("last_read_failure"):
        yield Result(
            state=State.WARN,
            summary=f"CA bundle for the agents cannot be read: {failure.get('cause')}",
        )
    if bundle.get("chain_valid") is False:
        reason = bundle.get("chain_error")
        yield Result(
            state=State.CRIT,
            summary="Certificate chain is not valid" + (f": {reason}" if reason else ""),
        )
    if bundle.get("matches_active_leaf") is False:
        yield Result(
            state=State.CRIT, summary="CA bundle for the agents does not match the certificate"
        )
    if bundle.get("chain_valid") is None or bundle.get("matches_active_leaf") is None:
        yield Result(
            state=State.WARN,
            summary="Certificate chain cannot be verified, there is no CA bundle for the agents",
        )

    for label, value in (
        ("Subject", listener.get("subject")),
        ("Issuer", listener.get("issuer")),
        ("Alternative names", ", ".join(listener.get("sans") or [])),
        ("Valid until", listener.get("not_after")),
        ("File", listener.get("path")),
    ):
        if value:
            yield Result(state=State.OK, notice=f"{label}: {value}")


agent_section_wazuh_tls = AgentSection(name="wazuh_tls", parse_function=parse_json)

check_plugin_wazuh_tls = CheckPlugin(
    name="wazuh_tls",
    service_name="Wazuh Agent TLS Certificate",
    discovery_function=discover_wazuh_tls,
    check_function=check_wazuh_tls,
    check_default_parameters={"levels_remaining": ("fixed", (30 * 86400.0, 7 * 86400.0))},
    check_ruleset_name="wazuh_tls",
)
