#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check plugin: statistics of the Wazuh daemons"""

import time
from collections.abc import Callable, Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    GetRateError,
    Metric,
    Result,
    Service,
    State,
    check_levels,
    get_rate,
    get_value_store,
    render,
)
from cmk_addons.plugins.wazuh.lib import Section, parse_json, parse_timestamp


def _per_second(value: float) -> str:
    return f"{value:.2f}/s"


# Counters since the start of the daemon -> metric, label, unit
RATES: Mapping[str, tuple[str, str, Callable[[float], str]]] = {
    "bytes_received": ("wazuh_remoted_bytes_received_rate", "Received", render.iobandwidth),
    "bytes_sent": ("wazuh_remoted_bytes_sent_rate", "Sent", render.iobandwidth),
    "http_requests": ("wazuh_remoted_http_requests_rate", "HTTPS requests", _per_second),
    "http_auth_rejections": (
        "wazuh_remoted_http_auth_rejections_rate",
        "Rejected logins",
        _per_second,
    ),
    "http_overload_rejections": (
        "wazuh_remoted_http_overload_rejections_rate",
        "Rejected for overload",
        _per_second,
    ),
    "events_received": ("wazuh_analysisd_events_received_rate", "Events received", _per_second),
    "events_processed": ("wazuh_analysisd_events_processed_rate", "Events processed", _per_second),
    "events_dropped": ("wazuh_analysisd_events_dropped_rate", "Events dropped", _per_second),
    "alerts_written": ("wazuh_analysisd_alerts_written_rate", "Alerts written", _per_second),
    "queries": ("wazuh_db_queries_rate", "Queries", _per_second),
}


def discover_wazuh_daemon_stats(section: Section) -> DiscoveryResult:
    for name in section:
        yield Service(item=name)


def check_wazuh_daemon_stats(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    if not (daemon := section.get(item)):
        return

    started, now = parse_timestamp(daemon["uptime"]), parse_timestamp(daemon["timestamp"])
    if started is not None and now is not None:  # both from the clock of the manager
        uptime = max(0.0, now - started)
        yield Result(state=State.OK, summary=f"Uptime: {render.timespan(uptime)}")
        yield Metric("wazuh_daemon_uptime", uptime)

    if (sessions := daemon["gauges"].get("tcp_sessions")) is not None:
        yield Result(state=State.OK, summary=f"TCP sessions: {sessions}")
        yield Metric("wazuh_remoted_tcp_sessions", sessions)

    rates = {}
    store = get_value_store()
    for name, value in daemon["counters"].items():
        try:
            rates[name] = get_rate(store, name, time.time(), value, raise_overflow=True)
        except GetRateError:  # first check, or the daemon has restarted
            continue
    for name, (metric, label, render_func) in RATES.items():
        if name in rates:
            yield Result(state=State.OK, summary=f"{label}: {render_func(rates[name])}")
            yield Metric(metric, rates[name])
    if rates.get("queries") and "execution_ms" in rates:
        average = rates["execution_ms"] / rates["queries"] / 1000.0
        yield Result(state=State.OK, notice=f"Time per query: {render.timespan(average)}")
        yield Metric("wazuh_db_time_per_query", average)

    if queues := daemon["queues"]:
        fullest = max(queues, key=lambda name: queues[name])
        yield from check_levels(
            queues[fullest],
            levels_upper=params.get("queue_usage_levels"),
            metric_name=f"{item.replace('-', '_')}_queue_usage",
            label="Queue usage",
            render_func=render.percent,
        )
        if len(queues) > 1:
            yield Result(
                state=State.OK,
                notice="Queues: "
                + ", ".join(f"{name}: {render.percent(v)}" for name, v in sorted(queues.items())),
            )


agent_section_wazuh_daemon_stats = AgentSection(
    name="wazuh_daemon_stats", parse_function=parse_json
)

check_plugin_wazuh_daemon_stats = CheckPlugin(
    name="wazuh_daemon_stats",
    service_name="Wazuh Daemon %s",
    discovery_function=discover_wazuh_daemon_stats,
    check_function=check_wazuh_daemon_stats,
    check_default_parameters={"queue_usage_levels": ("fixed", (70.0, 90.0))},
    check_ruleset_name="wazuh_daemon_stats",
)
