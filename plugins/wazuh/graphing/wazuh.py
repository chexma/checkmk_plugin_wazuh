#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Metrics, graphs and perfometers for Wazuh"""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Bidirectional, Graph, MinimalRange
from cmk.graphing.v1.metrics import (
    Color,
    DecimalNotation,
    IECNotation,
    Metric,
    StrictPrecision,
    TimeNotation,
    Unit,
)
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer, Stacked

UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
UNIT_PERCENT = Unit(DecimalNotation("%"))
UNIT_PER_SECOND = Unit(DecimalNotation("/s"))
UNIT_BYTES_PER_SECOND = Unit(IECNotation("B/s"))
UNIT_TIME = Unit(TimeNotation())

# Agents

metric_wazuh_agents_total = Metric(
    name="wazuh_agents_total",
    title=Title("Agents"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_agents_active = Metric(
    name="wazuh_agents_active",
    title=Title("Active agents"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)
metric_wazuh_agents_disconnected = Metric(
    name="wazuh_agents_disconnected",
    title=Title("Disconnected agents"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_wazuh_agents_disconnected_pct = Metric(
    name="wazuh_agents_disconnected_pct",
    title=Title("Share of disconnected agents"),
    unit=UNIT_PERCENT,
    color=Color.ORANGE,
)
metric_wazuh_agents_never_connected = Metric(
    name="wazuh_agents_never_connected",
    title=Title("Never connected agents"),
    unit=UNIT_COUNT,
    color=Color.PURPLE,
)
metric_wazuh_agents_pending = Metric(
    name="wazuh_agents_pending",
    title=Title("Pending agents"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_wazuh_agents_outdated = Metric(
    name="wazuh_agents_outdated",
    title=Title("Outdated agents"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)

# Cluster

metric_wazuh_cluster_nodes = Metric(
    name="wazuh_cluster_nodes",
    title=Title("Cluster nodes"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_cluster_active_agents = Metric(
    name="wazuh_cluster_active_agents",
    title=Title("Active agents in the cluster"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)
metric_wazuh_tls_remaining_validity = Metric(
    name="wazuh_tls_remaining_validity",
    title=Title("Remaining validity of the agent TLS certificate"),
    unit=UNIT_TIME,
    color=Color.BLUE,
)

# Daemons

metric_wazuh_daemon_uptime = Metric(
    name="wazuh_daemon_uptime",
    title=Title("Uptime"),
    unit=UNIT_TIME,
    color=Color.BLUE,
)
metric_wazuh_remoted_tcp_sessions = Metric(
    name="wazuh_remoted_tcp_sessions",
    title=Title("TCP sessions"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_remoted_bytes_received_rate = Metric(
    name="wazuh_remoted_bytes_received_rate",
    title=Title("Received from agents"),
    unit=UNIT_BYTES_PER_SECOND,
    color=Color.GREEN,
)
metric_wazuh_remoted_bytes_sent_rate = Metric(
    name="wazuh_remoted_bytes_sent_rate",
    title=Title("Sent to agents"),
    unit=UNIT_BYTES_PER_SECOND,
    color=Color.BLUE,
)
metric_wazuh_remoted_http_requests_rate = Metric(
    name="wazuh_remoted_http_requests_rate",
    title=Title("HTTPS requests of agents"),
    unit=UNIT_PER_SECOND,
    color=Color.CYAN,
)
metric_wazuh_remoted_http_auth_rejections_rate = Metric(
    name="wazuh_remoted_http_auth_rejections_rate",
    title=Title("Rejected agent logins"),
    unit=UNIT_PER_SECOND,
    color=Color.RED,
)
metric_wazuh_remoted_http_overload_rejections_rate = Metric(
    name="wazuh_remoted_http_overload_rejections_rate",
    title=Title("Agent requests rejected for overload"),
    unit=UNIT_PER_SECOND,
    color=Color.ORANGE,
)
metric_wazuh_remoted_queue_usage = Metric(
    name="wazuh_remoted_queue_usage",
    title=Title("Queue usage of remoted"),
    unit=UNIT_PERCENT,
    color=Color.ORANGE,
)
metric_wazuh_analysisd_events_received_rate = Metric(
    name="wazuh_analysisd_events_received_rate",
    title=Title("Events received"),
    unit=UNIT_PER_SECOND,
    color=Color.GREEN,
)
metric_wazuh_analysisd_events_processed_rate = Metric(
    name="wazuh_analysisd_events_processed_rate",
    title=Title("Events processed"),
    unit=UNIT_PER_SECOND,
    color=Color.BLUE,
)
metric_wazuh_analysisd_events_dropped_rate = Metric(
    name="wazuh_analysisd_events_dropped_rate",
    title=Title("Events dropped"),
    unit=UNIT_PER_SECOND,
    color=Color.RED,
)
metric_wazuh_analysisd_alerts_written_rate = Metric(
    name="wazuh_analysisd_alerts_written_rate",
    title=Title("Alerts written"),
    unit=UNIT_PER_SECOND,
    color=Color.ORANGE,
)
metric_wazuh_analysisd_queue_usage = Metric(
    name="wazuh_analysisd_queue_usage",
    title=Title("Queue usage of analysisd"),
    unit=UNIT_PERCENT,
    color=Color.ORANGE,
)
metric_wazuh_db_queries_rate = Metric(
    name="wazuh_db_queries_rate",
    title=Title("Database queries"),
    unit=UNIT_PER_SECOND,
    color=Color.BLUE,
)
metric_wazuh_db_time_per_query = Metric(
    name="wazuh_db_time_per_query",
    title=Title("Time per database query"),
    unit=UNIT_TIME,
    color=Color.GREEN,
)

# Logs

metric_wazuh_log_critical = Metric(
    name="wazuh_log_critical",
    title=Title("Critical log entries"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_wazuh_log_errors = Metric(
    name="wazuh_log_errors",
    title=Title("Error log entries"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_wazuh_log_warnings = Metric(
    name="wazuh_log_warnings",
    title=Title("Warning log entries"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_wazuh_log_info = Metric(
    name="wazuh_log_info",
    title=Title("Info log entries"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)

# Ruleset and tasks (4.x)

metric_wazuh_rules_total = Metric(
    name="wazuh_rules_total",
    title=Title("Rules"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_decoders_total = Metric(
    name="wazuh_decoders_total",
    title=Title("Decoders"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)
metric_wazuh_tasks_total = Metric(
    name="wazuh_tasks_total",
    title=Title("Tasks"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_tasks_in_progress = Metric(
    name="wazuh_tasks_in_progress",
    title=Title("Tasks in progress"),
    unit=UNIT_COUNT,
    color=Color.CYAN,
)
metric_wazuh_tasks_done = Metric(
    name="wazuh_tasks_done",
    title=Title("Finished tasks"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)
metric_wazuh_tasks_pending = Metric(
    name="wazuh_tasks_pending",
    title=Title("Pending tasks"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_wazuh_tasks_failed = Metric(
    name="wazuh_tasks_failed",
    title=Title("Failed tasks"),
    unit=UNIT_COUNT,
    color=Color.RED,
)

# SCA and syscheck (4.x)

metric_wazuh_sca_score = Metric(
    name="wazuh_sca_score",
    title=Title("SCA score"),
    unit=UNIT_PERCENT,
    color=Color.GREEN,
)
metric_wazuh_sca_passed = Metric(
    name="wazuh_sca_passed",
    title=Title("Passed SCA checks"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)
metric_wazuh_sca_failed = Metric(
    name="wazuh_sca_failed",
    title=Title("Failed SCA checks"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_wazuh_sca_invalid = Metric(
    name="wazuh_sca_invalid",
    title=Title("Not applicable SCA checks"),
    unit=UNIT_COUNT,
    color=Color.GRAY,
)
metric_wazuh_sca_total = Metric(
    name="wazuh_sca_total",
    title=Title("SCA checks"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)
metric_wazuh_syscheck_scan_age = Metric(
    name="wazuh_syscheck_scan_age",
    title=Title("Time since last syscheck scan"),
    unit=UNIT_TIME,
    color=Color.BLUE,
)

# Graphs

graph_wazuh_agents_status = Graph(
    name="wazuh_agents_status",
    title=Title("Wazuh agents"),
    compound_lines=[
        "wazuh_agents_active",
        "wazuh_agents_disconnected",
        "wazuh_agents_never_connected",
        "wazuh_agents_pending",
    ],
    simple_lines=["wazuh_agents_total"],
    minimal_range=MinimalRange(0, 10),
)
graph_wazuh_analysisd_events = Graph(
    name="wazuh_analysisd_events",
    title=Title("Wazuh events"),
    simple_lines=[
        "wazuh_analysisd_events_received_rate",
        "wazuh_analysisd_events_processed_rate",
        "wazuh_analysisd_events_dropped_rate",
    ],
)
graph_wazuh_remoted_bytes = Bidirectional(
    name="wazuh_remoted_bytes",
    title=Title("Wazuh agent traffic"),
    lower=Graph(
        name="wazuh_remoted_bytes_received",
        title=Title("Received from agents"),
        compound_lines=["wazuh_remoted_bytes_received_rate"],
    ),
    upper=Graph(
        name="wazuh_remoted_bytes_sent",
        title=Title("Sent to agents"),
        compound_lines=["wazuh_remoted_bytes_sent_rate"],
    ),
)
graph_wazuh_remoted_http = Graph(
    name="wazuh_remoted_http",
    title=Title("Wazuh agent HTTPS requests"),
    simple_lines=[
        "wazuh_remoted_http_requests_rate",
        "wazuh_remoted_http_auth_rejections_rate",
        "wazuh_remoted_http_overload_rejections_rate",
    ],
)
graph_wazuh_logs = Graph(
    name="wazuh_logs",
    title=Title("Wazuh log entries"),
    compound_lines=["wazuh_log_critical", "wazuh_log_errors", "wazuh_log_warnings"],
    simple_lines=["wazuh_log_info"],
    minimal_range=MinimalRange(0, 10),
)
graph_wazuh_ruleset = Graph(
    name="wazuh_ruleset",
    title=Title("Wazuh ruleset"),
    simple_lines=["wazuh_rules_total", "wazuh_decoders_total"],
    minimal_range=MinimalRange(0, 100),
)
graph_wazuh_tasks = Graph(
    name="wazuh_tasks",
    title=Title("Wazuh tasks"),
    compound_lines=[
        "wazuh_tasks_in_progress",
        "wazuh_tasks_pending",
        "wazuh_tasks_done",
        "wazuh_tasks_failed",
    ],
    simple_lines=["wazuh_tasks_total"],
    minimal_range=MinimalRange(0, 10),
)
graph_wazuh_sca = Graph(
    name="wazuh_sca",
    title=Title("Wazuh SCA results"),
    compound_lines=["wazuh_sca_passed", "wazuh_sca_failed", "wazuh_sca_invalid"],
    simple_lines=["wazuh_sca_total"],
    minimal_range=MinimalRange(0, 50),
)

# Vulnerabilities and alerts of a host

metric_wazuh_vulnerabilities_critical = Metric(
    name="wazuh_vulnerabilities_critical",
    title=Title("Vulnerabilities, critical"),
    unit=UNIT_COUNT,
    color=Color.DARK_RED,
)
metric_wazuh_vulnerabilities_high = Metric(
    name="wazuh_vulnerabilities_high",
    title=Title("Vulnerabilities, high"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
metric_wazuh_vulnerabilities_medium = Metric(
    name="wazuh_vulnerabilities_medium",
    title=Title("Vulnerabilities, medium"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)
metric_wazuh_vulnerabilities_low = Metric(
    name="wazuh_vulnerabilities_low",
    title=Title("Vulnerabilities, low"),
    unit=UNIT_COUNT,
    color=Color.YELLOW,
)
metric_wazuh_vulnerabilities_oldest_critical = Metric(
    name="wazuh_vulnerabilities_oldest_critical",
    title=Title("Age of the oldest critical vulnerability"),
    unit=UNIT_TIME,
    color=Color.PURPLE,
)
metric_wazuh_alerts_critical = Metric(
    name="wazuh_alerts_critical",
    title=Title("Alerts per hour, critical"),
    unit=UNIT_COUNT,
    color=Color.DARK_RED,
)
metric_wazuh_alerts_high = Metric(
    name="wazuh_alerts_high",
    title=Title("Alerts per hour, high"),
    unit=UNIT_COUNT,
    color=Color.RED,
)
graph_wazuh_vulnerabilities = Graph(
    name="wazuh_vulnerabilities",
    title=Title("Wazuh open vulnerabilities"),
    compound_lines=[
        "wazuh_vulnerabilities_critical",
        "wazuh_vulnerabilities_high",
        "wazuh_vulnerabilities_medium",
        "wazuh_vulnerabilities_low",
    ],
    minimal_range=MinimalRange(0, 10),
)
# Among thousands of others, the critical ones are hardly visible in the graph above
graph_wazuh_vulnerabilities_critical = Graph(
    name="wazuh_vulnerabilities_critical",
    title=Title("Wazuh open critical vulnerabilities"),
    compound_lines=["wazuh_vulnerabilities_critical"],
    minimal_range=MinimalRange(0, 10),
)
graph_wazuh_alerts = Graph(
    name="wazuh_alerts",
    title=Title("Wazuh severe alerts"),
    compound_lines=["wazuh_alerts_critical", "wazuh_alerts_high"],
    minimal_range=MinimalRange(0, 10),
)

# Perfometers

perfometer_wazuh_agents = Perfometer(
    name="wazuh_agents",
    focus_range=FocusRange(Closed(0), Closed("wazuh_agents_total")),
    segments=["wazuh_agents_active"],
)
perfometer_wazuh_agents_outdated = Perfometer(
    name="wazuh_agents_outdated",
    focus_range=FocusRange(Closed(0), Open(20)),
    segments=["wazuh_agents_outdated"],
)
perfometer_wazuh_sca = Perfometer(
    name="wazuh_sca",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["wazuh_sca_score"],
)
perfometer_wazuh_analysisd_queue_usage = Perfometer(
    name="wazuh_analysisd_queue_usage",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["wazuh_analysisd_queue_usage"],
)
perfometer_wazuh_remoted_queue_usage = Perfometer(
    name="wazuh_remoted_queue_usage",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["wazuh_remoted_queue_usage"],
)
perfometer_wazuh_db_queries = Perfometer(
    name="wazuh_db_queries",
    focus_range=FocusRange(Closed(0), Open(1000)),
    segments=["wazuh_db_queries_rate"],
)
perfometer_wazuh_tls = Perfometer(
    name="wazuh_tls",
    focus_range=FocusRange(Closed(0), Open(365 * 86400)),
    segments=["wazuh_tls_remaining_validity"],
)
# A Windows server some months behind has about 80 critical and 1700 high ones
perfometer_wazuh_vulnerabilities = Stacked(
    name="wazuh_vulnerabilities",
    lower=Perfometer(
        name="wazuh_vulnerabilities_high",
        focus_range=FocusRange(Closed(0), Open(2000)),
        segments=["wazuh_vulnerabilities_high"],
    ),
    upper=Perfometer(
        name="wazuh_vulnerabilities_critical",
        focus_range=FocusRange(Closed(0), Open(100)),
        segments=["wazuh_vulnerabilities_critical"],
    ),
)
perfometer_wazuh_alerts = Perfometer(
    name="wazuh_alerts",
    focus_range=FocusRange(Closed(0), Open(20)),
    segments=["wazuh_alerts_critical", "wazuh_alerts_high"],
)
