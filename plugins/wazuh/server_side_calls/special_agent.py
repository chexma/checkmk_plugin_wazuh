#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Command line of the Wazuh special agent"""

from collections.abc import Iterator, Mapping
from typing import Any

from cmk.server_side_calls.v1 import (
    HostConfig,
    SpecialAgentCommand,
    SpecialAgentConfig,
    noop_parser,
)

VALUES = ("port", "username", "node", "timeout")
INTERVALS = ("vulnerabilities_interval", "scans_interval")
FLAGS = (
    "no_cert_check",
    "piggyback_agents",
    "piggyback_all_agents",
    "piggyback_sca",
    "piggyback_syscheck",
)


def _address(params: Mapping[str, Any], host_config: HostConfig) -> str:
    if address := params.get("address"):
        return address
    try:
        return host_config.primary_ip_config.address
    except ValueError:  # host without IP address
        return host_config.name


def _agent_arguments(
    params: Mapping[str, Any], host_config: HostConfig
) -> Iterator[SpecialAgentCommand]:
    # The password travels as a reference into the password store, so it does
    # not show up in the process list. "--name=value" also takes a leading dash.
    args = [f"--hostname={_address(params, host_config)}", "--password-id", params["password"]]
    args += [f"--{name}={params[name]}" for name in VALUES if name in params]
    args += [f"--{name.replace('_', '-')}" for name in FLAGS if params.get(name)]
    args += [
        f"--{name.replace('_', '-')}={int(params[name])}" for name in INTERVALS if name in params
    ]
    if indexer := params.get("indexer"):
        args += ["--indexer-password-id", indexer["password"]]
        args += [
            f"--indexer-{name}={indexer[name]}"
            for name in ("address", "port", "username")
            if name in indexer
        ]
        args += [f"--indexer-data={kind}" for kind in indexer["data"]]
        if indexer.get("no_cert_check"):
            args.append("--indexer-no-cert-check")
    yield SpecialAgentCommand(command_arguments=args)


special_agent_wazuh = SpecialAgentConfig(
    name="wazuh",
    parameter_parser=noop_parser,
    commands_function=_agent_arguments,
)
