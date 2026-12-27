#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Ruleset for Wazuh Special Agent"""

from cmk.rulesets.v1 import Help, Message, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    String,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic

_ADDRESS = (
    validators.MatchRegex(
        r"[^\s/]+\Z",
        Message("Enter only the host name or IP address, without https://"),
    ),
)


def _indexer():
    return Dictionary(
        title=Title("Wazuh indexer: vulnerabilities and alerts per host"),
        help_text=Help(
            "The server API does not have these data, they are in the Wazuh indexer. They go to "
            "the hosts of the agents: <i>Include active agents in piggyback</i> must be switched "
            "on. The user needs only read access to a few indices, see the README of the plugin."
        ),
        elements={
            "address": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Indexer address"),
                    help_text=Help("Host name or IP address. The default is that of the API."),
                    custom_validate=_ADDRESS,
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Indexer port"),
                    prefill=DefaultValue(9200),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "username": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("Indexer username"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("Indexer password"),
                    migrate=migrate_to_password,
                ),
            ),
            "data": DictElement(
                required=True,
                parameter_form=MultipleChoice(
                    title=Title("Data"),
                    elements=[
                        MultipleChoiceElement(
                            name="vulnerabilities", title=Title("Open vulnerabilities")
                        ),
                        MultipleChoiceElement(
                            name="alerts", title=Title("Severe alerts of the last hour")
                        ),
                        MultipleChoiceElement(
                            name="sca", title=Title("SCA results (Wazuh 5.0 only)")
                        ),
                    ],
                    prefill=DefaultValue(("vulnerabilities", "alerts", "sca")),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "no_cert_check": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Disable SSL certificate verification of the indexer"),
                    help_text=Help("Not recommended for production environments."),
                    prefill=DefaultValue(False),
                ),
            ),
        },
    )


def _formspec():
    return Dictionary(
        title=Title("Wazuh SIEM/XDR Monitoring"),
        help_text=Help(
            "Monitors Wazuh 4.14 and 5.0 via the server API (default port 55000). "
            "The version is detected automatically. The API user needs read access: "
            "assign the built-in role <tt>readonly</tt>, on Wazuh 4.14 also a role with the "
            "policy <tt>task_status_task</tt>."
        ),
        elements={
            "address": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("API address"),
                    help_text=Help(
                        "Host name or IP address of the Wazuh API. The default is the IP address "
                        "of the host. Set this if the TLS certificate of the API is only valid "
                        "for a host name, or to query a worker node through the master."
                    ),
                    custom_validate=_ADDRESS,
                ),
            ),
            "node": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Cluster node"),
                    help_text=Help(
                        "Name of the cluster node this host stands for. The default is the node "
                        "that answers the query. Workers of Wazuh 5.0 have no API of their own: "
                        "create a host per worker, set the API address to the master and enter "
                        "the name of the worker here. With this option, the host gets only the "
                        "services of the node, not those of the whole cluster, and no piggyback "
                        "data is created."
                    ),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("API Port"),
                    help_text=Help("Wazuh API port (default: 55000)"),
                    prefill=DefaultValue(55000),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "username": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("API Username"),
                    help_text=Help("Username for Wazuh API authentication"),
                    prefill=DefaultValue("wazuh"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("API Password"),
                    help_text=Help("Password for Wazuh API authentication"),
                    migrate=migrate_to_password,
                ),
            ),
            "no_cert_check": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Disable SSL certificate verification"),
                    help_text=Help(
                        "Skip SSL certificate validation. "
                        "Not recommended for production environments."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Connection timeout (seconds)"),
                    help_text=Help("Time limit for every single query"),
                    prefill=DefaultValue(30),
                    custom_validate=(validators.NumberInRange(min_value=1),),
                ),
            ),
            "piggyback_agents": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Create piggyback data for disconnected agents"),
                    help_text=Help(
                        "Generate piggyback host data for agents that are not active "
                        "(disconnected, never connected, pending). "
                        "This creates separate hosts in CheckMK for these agents. "
                        "The data ends as soon as an agent is active again. To monitor hosts "
                        "permanently, also include the active agents."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "piggyback_all_agents": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Include active agents in piggyback"),
                    help_text=Help(
                        "Also create piggyback data for active agents. "
                        "Warning: This can create many hosts in large environments!"
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "piggyback_sca": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Collect SCA data for piggyback agents (Wazuh 4.x only)"),
                    help_text=Help(
                        "Fetch Security Configuration Assessment (SCA) results "
                        "for each agent and include in piggyback data. "
                        "Creates per-policy services on piggyback hosts. "
                        "Only active agents have this data, so this needs the option "
                        "<i>Include active agents in piggyback</i>. "
                        "This takes one query per active agent. The API allows "
                        "300 queries per minute by default; raise "
                        "<tt>max_request_per_minute</tt> in Wazuh for more than about 140 agents."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "piggyback_syscheck": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Collect Syscheck data for piggyback agents (Wazuh 4.x only)"),
                    help_text=Help(
                        "Fetch File Integrity Monitoring (Syscheck) scan status "
                        "for each agent and include in piggyback data. "
                        "Only active agents have this data, so this needs the option "
                        "<i>Include active agents in piggyback</i>. "
                        "This takes one query per active agent. The API allows "
                        "300 queries per minute by default; raise "
                        "<tt>max_request_per_minute</tt> in Wazuh for more than about 140 agents."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "indexer": DictElement(required=False, parameter_form=_indexer()),
        },
    )


rule_spec_wazuh = SpecialAgent(
    name="wazuh",
    title=Title("Wazuh SIEM/XDR"),
    topic=Topic.APPLICATIONS,
    parameter_form=_formspec,
)
