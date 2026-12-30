#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Check Parameter Rulesets for Wazuh"""

from typing import Any

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Float,
    Integer,
    LevelDirection,
    List,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
    validators,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)


def _levels_to_float(value: object) -> Any:
    """Versions up to 0.0.5 stored time spans as whole seconds."""
    match value:
        case ("fixed", (warn, crit)):
            return ("fixed", (float(warn), float(crit)))
    return value


_TIME_SPAN = TimeSpan(
    displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR, TimeMagnitude.MINUTE]
)

# ============================================================================
# Wazuh Agents Summary
# ============================================================================


def _wazuh_agents_form():
    return Dictionary(
        title=Title("Wazuh Agents Thresholds"),
        help_text=Help(
            "Configure thresholds for monitoring Wazuh agent statistics. "
            "You can set warning and critical levels for disconnected, "
            "never connected, and pending agents."
        ),
        elements={
            "levels_disconnected": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Disconnected agents"),
                    help_text=Help("Number of disconnected agents"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 5)),
                ),
            ),
            "levels_disconnected_percent": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Disconnected agents (percentage)"),
                    help_text=Help("Percentage of disconnected agents"),
                    form_spec_template=Float(unit_symbol="%"),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(5.0, 10.0)),
                ),
            ),
            "levels_never_connected": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Never connected agents"),
                    help_text=Help("Number of agents that have never connected"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(5, 10)),
                ),
            ),
            "levels_pending": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Pending agents"),
                    help_text=Help("Number of agents pending registration"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(10, 20)),
                ),
            ),
        },
    )


rule_spec_wazuh_agents = CheckParameters(
    name="wazuh_agents",
    title=Title("Wazuh Agents"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_agents_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Manager
# ============================================================================


def _wazuh_manager_form():
    return Dictionary(
        title=Title("Wazuh Manager Settings"),
        help_text=Help(
            "Configure which Wazuh Manager processes are required to be running. "
            "By default, these are analysisd, remoted, modulesd and db, on Wazuh 4.x also "
            "syscheckd, logcollector and execd, on Wazuh 5.0 also clusterd."
        ),
        elements={
            "required_processes": DictElement(
                required=False,
                parameter_form=List(
                    title=Title("Required processes"),
                    help_text=Help(
                        "List of Wazuh processes that must be running. "
                        "If any of these is stopped or missing, the check will go CRITICAL. "
                        "Use the names shown in the service, e.g. <tt>wazuh-remoted</tt>. "
                        "Processes that Wazuh 5.0 no longer has are ignored there."
                    ),
                    element_template=String(
                        title=Title("Process name"),
                        custom_validate=(validators.LengthInRange(min_value=1),),
                    ),
                ),
            ),
        },
    )


rule_spec_wazuh_manager = CheckParameters(
    name="wazuh_manager",
    title=Title("Wazuh Manager"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_manager_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Cluster
# ============================================================================


def _wazuh_cluster_form():
    return Dictionary(
        title=Title("Wazuh Cluster Settings"),
        help_text=Help("Configure thresholds for Wazuh cluster monitoring."),
        elements={
            "expected_nodes": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Expected number of cluster nodes"),
                    help_text=Help(
                        "The expected number of nodes in the cluster. "
                        "If fewer nodes are available, the check will alert."
                    ),
                ),
            ),
            "sync_status": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Sync status check"),
                    help_text=Help("How to handle sync status issues"),
                    elements=[
                        SingleChoiceElement(name="warn", title=Title("WARN on sync issues")),
                        SingleChoiceElement(name="crit", title=Title("CRIT on sync issues")),
                        SingleChoiceElement(name="ignore", title=Title("Ignore sync issues")),
                    ],
                    prefill=DefaultValue("warn"),
                ),
            ),
        },
    )


rule_spec_wazuh_cluster = CheckParameters(
    name="wazuh_cluster",
    title=Title("Wazuh Cluster"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_cluster_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Agent (individual, piggyback)
# ============================================================================


def _wazuh_agent_form():
    return Dictionary(
        title=Title("Wazuh Agent Settings"),
        help_text=Help("Configure thresholds for individual Wazuh agent monitoring."),
        elements={
            "disconnected_state": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("State when agent is disconnected"),
                    elements=[
                        SingleChoiceElement(name="warn", title=Title("WARN")),
                        SingleChoiceElement(name="crit", title=Title("CRIT")),
                    ],
                    prefill=DefaultValue("warn"),
                ),
            ),
            "levels_keepalive_age": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Last keepalive age"),
                    help_text=Help(
                        "Time since the last keepalive signal. "
                        "Alert if the agent hasn't reported in too long."
                    ),
                    form_spec_template=_TIME_SPAN,
                    migrate=_levels_to_float,
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(3600.0, 86400.0)),
                ),
            ),
            "state_not_synced": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when the group configuration is not synchronized"),
                    help_text=Help("Only for active agents. Only Wazuh 4.x reports this."),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
        },
    )


rule_spec_wazuh_agent = CheckParameters(
    name="wazuh_agent",
    title=Title("Wazuh Agent (Individual)"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_agent_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Daemon Statistics
# ============================================================================


def _wazuh_daemon_stats_form():
    return Dictionary(
        title=Title("Wazuh Daemon Statistics Settings"),
        help_text=Help("Configure thresholds for Wazuh daemon statistics monitoring."),
        elements={
            "queue_usage_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Queue usage"),
                    help_text=Help("Usage of the fullest queue of the daemon"),
                    form_spec_template=Float(unit_symbol="%"),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(70.0, 90.0)),
                ),
            ),
        },
    )


rule_spec_wazuh_daemon_stats = CheckParameters(
    name="wazuh_daemon_stats",
    title=Title("Wazuh Daemon Statistics"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_daemon_stats_form,
    condition=HostAndItemCondition(item_title=Title("Daemon")),
)


# ============================================================================
# Wazuh Logs
# ============================================================================


def _wazuh_logs_form():
    return Dictionary(
        title=Title("Wazuh Logs Settings"),
        help_text=Help("Configure thresholds for Wazuh log monitoring."),
        elements={
            "error_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Error log entries"),
                    help_text=Help("Number of errors among the latest 2000 log entries"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 10)),
                ),
            ),
            "warning_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Warning log entries"),
                    help_text=Help(
                        "Number of warnings among the latest 2000 log entries. By default, "
                        "warnings do not alert: Wazuh logs many of them in normal operation."
                    ),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(10, 50)),
                ),
            ),
        },
    )


rule_spec_wazuh_logs = CheckParameters(
    name="wazuh_logs",
    title=Title("Wazuh Logs"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_logs_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Ruleset
# ============================================================================


def _wazuh_ruleset_form():
    return Dictionary(
        title=Title("Wazuh Ruleset Settings"),
        help_text=Help("Configure thresholds for Wazuh ruleset monitoring."),
        elements={
            "min_rules": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Minimum number of rules"),
                    help_text=Help("Alert if the number of active rules falls below this value."),
                ),
            ),
            "min_decoders": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Minimum number of decoders"),
                    help_text=Help(
                        "Alert if the number of active decoders falls below this value."
                    ),
                ),
            ),
        },
    )


rule_spec_wazuh_ruleset = CheckParameters(
    name="wazuh_ruleset",
    title=Title("Wazuh Ruleset"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_ruleset_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Agents Outdated
# ============================================================================


def _wazuh_agents_outdated_form():
    return Dictionary(
        title=Title("Wazuh Outdated Agents Settings"),
        help_text=Help("Configure thresholds for Wazuh outdated agents monitoring."),
        elements={
            "outdated_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Outdated agents"),
                    help_text=Help("Number of agents running outdated versions"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 5)),
                ),
            ),
        },
    )


rule_spec_wazuh_agents_outdated = CheckParameters(
    name="wazuh_agents_outdated",
    title=Title("Wazuh Outdated Agents"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_agents_outdated_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Tasks
# ============================================================================


def _wazuh_tasks_form():
    return Dictionary(
        title=Title("Wazuh Tasks Settings"),
        help_text=Help("Configure thresholds for Wazuh task monitoring."),
        elements={
            "failed_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Failed tasks"),
                    help_text=Help("Number of failed and timed out tasks"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 5)),
                ),
            ),
        },
    )


rule_spec_wazuh_tasks = CheckParameters(
    name="wazuh_tasks",
    title=Title("Wazuh Tasks"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_tasks_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh SCA (Security Configuration Assessment)
# ============================================================================


def _wazuh_sca_form():
    return Dictionary(
        title=Title("Wazuh SCA Settings"),
        help_text=Help(
            "Configure thresholds for Wazuh Security Configuration Assessment monitoring."
        ),
        elements={
            "score_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("SCA Score"),
                    help_text=Help("Alert if the SCA score falls below these thresholds"),
                    form_spec_template=Float(unit_symbol="%"),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue(value=(70.0, 50.0)),
                ),
            ),
            "failed_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Failed checks"),
                    help_text=Help("Number of failed SCA checks"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(10, 25)),
                ),
            ),
        },
    )


rule_spec_wazuh_sca = CheckParameters(
    name="wazuh_sca",
    title=Title("Wazuh SCA"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_sca_form,
    condition=HostAndItemCondition(item_title=Title("Policy ID")),
)


# ============================================================================
# Wazuh Syscheck
# ============================================================================


def _wazuh_syscheck_form():
    return Dictionary(
        title=Title("Wazuh Syscheck Settings"),
        help_text=Help("Configure thresholds for Wazuh Syscheck (File Integrity Monitoring)."),
        elements={
            "scan_age_levels": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Scan age"),
                    help_text=Help("Alert if the last syscheck scan is older than this."),
                    form_spec_template=_TIME_SPAN,
                    migrate=_levels_to_float,
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(86400.0, 172800.0)),
                ),
            ),
        },
    )


rule_spec_wazuh_syscheck = CheckParameters(
    name="wazuh_syscheck",
    title=Title("Wazuh Syscheck"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_syscheck_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Node Readiness (5.0)
# ============================================================================


def _wazuh_readiness_form():
    return Dictionary(
        title=Title("Wazuh Node Readiness Settings"),
        elements={
            "state_not_ready": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when a daemon is not ready"),
                    help_text=Help(
                        "A daemon can run without being ready, for example while the indexer is "
                        "unreachable or threat intelligence content is still being downloaded."
                    ),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
        },
    )


rule_spec_wazuh_readiness = CheckParameters(
    name="wazuh_readiness",
    title=Title("Wazuh Node Readiness"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_readiness_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Agent TLS Certificate (5.0)
# ============================================================================


def _wazuh_tls_form():
    return Dictionary(
        title=Title("Wazuh Agent TLS Certificate Settings"),
        elements={
            "levels_remaining": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Remaining validity"),
                    help_text=Help(
                        "Applies to the certificate that the node presents to its agents and to "
                        "the CA that signed it. Agents lose their connection when it expires."
                    ),
                    form_spec_template=TimeSpan(
                        displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR]
                    ),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue(value=(30 * 86400.0, 7 * 86400.0)),
                ),
            ),
        },
    )


rule_spec_wazuh_tls = CheckParameters(
    name="wazuh_tls",
    title=Title("Wazuh Agent TLS Certificate"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_tls_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Vulnerabilities
# ============================================================================


def _wazuh_vulnerabilities_form():
    return Dictionary(
        title=Title("Wazuh Vulnerabilities Settings"),
        help_text=Help(
            "Open vulnerabilities in the packages of a host, from the Wazuh indexer. By default, "
            "only the age of the oldest critical one alerts: nearly every host has open ones."
        ),
        elements={
            "levels_age_critical": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Age of the oldest critical vulnerability"),
                    help_text=Help(
                        "Time since Wazuh detected it. It starts again when the package is updated "
                        "to a version that is still vulnerable. Vulnerabilities that affect all "
                        "versions of a package are left out, there is no update for them."
                    ),
                    form_spec_template=TimeSpan(
                        displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR]
                    ),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(30 * 86400.0, 90 * 86400.0)),
                ),
            ),
            "levels_critical": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Critical vulnerabilities"),
                    help_text=Help("Number of open critical vulnerabilities"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 10)),
                ),
            ),
            "levels_high": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("High vulnerabilities"),
                    help_text=Help("Number of open vulnerabilities with severity high"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(10, 50)),
                ),
            ),
        },
    )


rule_spec_wazuh_vulnerabilities = CheckParameters(
    name="wazuh_vulnerabilities",
    title=Title("Wazuh Vulnerabilities"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_vulnerabilities_form,
    condition=HostCondition(),
)


# ============================================================================
# Wazuh Alerts
# ============================================================================


def _wazuh_alerts_form():
    return Dictionary(
        title=Title("Wazuh Alerts Settings"),
        help_text=Help(
            "Severe alerts of a host within the last hour, from the Wazuh indexer. Wazuh 4.x: "
            "rule level 15 and higher is critical, 12 to 14 is high. Wazuh 5.0: findings with "
            "these levels."
        ),
        elements={
            "levels_critical": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Critical alerts"),
                    help_text=Help("Number of critical alerts within the last hour"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(1, 5)),
                ),
            ),
            "levels_high": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("High alerts"),
                    help_text=Help("Number of alerts with severity high within the last hour"),
                    form_spec_template=Integer(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue(value=(10, 50)),
                ),
            ),
        },
    )


rule_spec_wazuh_alerts = CheckParameters(
    name="wazuh_alerts",
    title=Title("Wazuh Alerts"),
    topic=Topic.APPLICATIONS,
    parameter_form=_wazuh_alerts_form,
    condition=HostCondition(),
)
