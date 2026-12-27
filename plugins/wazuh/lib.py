#!/usr/bin/env python3
# Copyright (C) 2024 CheckMK GmbH - License: GNU General Public License v2
"""Helpers shared by the Wazuh check plugins."""

import json
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from cmk.agent_based.v2 import StringTable

Section = Mapping[str, Any]


def parse_json(string_table: StringTable) -> Section | None:
    """Every Wazuh section is one line of JSON."""
    try:
        return json.loads(string_table[0][0])
    except (IndexError, json.JSONDecodeError):
        return None


def parse_timestamp(value: str | None) -> float | None:
    """ISO 8601 to Unix time; None for the 'n/a' and empty values of the API."""
    try:
        return datetime.fromisoformat(value or "").timestamp()
    except ValueError:
        return None


def count(value: float) -> str:
    return str(int(value))
