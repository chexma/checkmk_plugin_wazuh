import copy
import importlib.machinery
import importlib.util
import json
import re
from pathlib import Path

import pytest

AGENT_PATH = Path(__file__).parent.parent / "plugins/wazuh/libexec/agent_wazuh"
FIXTURES = Path(__file__).parent / "fixtures"

# Recorded with tests/integration/record.sh from a master (001-004) and a worker
PATHS = {
    "/": "info",
    "/cluster/status": "cluster_status",
    "/cluster/local/info": "local_info",
    "/cluster/healthcheck": "healthcheck",
    "/agents/summary/status": "agents_summary",
    "/agents": "agents",
    "/agents/outdated": "outdated",
    "/rules": "rules",
    "/decoders": "decoders",
    "/tasks/status": "tasks",
}
SUFFIXES = {
    "info": "info",
    "status": "status",
    "daemons/stats": "daemons",
    "logs/summary": "logs",
    "daemons/remoted/tls": "tls",
    "configuration": "configuration",
}
# Recorded with tests/integration/record_indexer.py. Vulnerabilities and alerts were
# found by Wazuh itself, on an agent with old packages and with suspicious log lines.
# 'critical_with_update' was added by hand from the recorded values of the critical ones
INDEXER_FILES = {
    "wazuh-states-vulnerabilities*": "wazuh-states-vulnerabilities",
    "wazuh-states-inventory-packages*": "wazuh-states-inventory-packages",
    "wazuh-states-sca*": "wazuh-states-sca",
    "wazuh-findings-v5-*": "wazuh-findings-v5",
    "wazuh-alerts-4.x-*": "wazuh-alerts-4.x",
}
INDEXER_OPTIONS = (
    "--indexer-username=checkmk",
    "--indexer-password=y",
    "--indexer-data=vulnerabilities",
    "--indexer-data=alerts",
    "--indexer-data=sca",
)


@pytest.fixture(autouse=True)
def _no_storage(monkeypatch):
    """The shell of a site user has the storage of the site, tests must not use it."""
    monkeypatch.delenv("SERVER_SIDE_PROGRAM_STORAGE_PATH", raising=False)


@pytest.fixture(scope="session")
def agent():
    """The special agent script, imported as a module (it has no .py extension)."""
    loader = importlib.machinery.SourceFileLoader("agent_wazuh", str(AGENT_PATH))
    spec = importlib.util.spec_from_loader("agent_wazuh", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def load_fixture(major, name):
    return json.loads((FIXTURES / f"v{major}" / f"{name}.json").read_text())


def fixture_name(path):
    if path in PATHS:
        return PATHS[path]
    if match := re.fullmatch(r"/manager/(.+)", path):
        return f"manager_{SUFFIXES[match[1]]}"
    if match := re.fullmatch(r"/cluster/wazuh\d-(master|worker)/(.+)", path):
        return f"{match[1]}_{SUFFIXES[match[2]]}"
    if re.fullmatch(r"/sca/\d+", path):
        return "sca_001"
    if re.fullmatch(r"/syscheck/\d+/last_scan", path):
        return "syscheck_001"
    raise AssertionError(f"no recorded answer for {path}")


def parse_agent_output(text):
    """Split agent output into {(piggyback_host, section): string_table}.

    The main host is ''. All Wazuh sections use sep(0), so each line is one cell.
    """
    sections = {}
    host = ""
    current = None
    for line in text.splitlines():
        if line.startswith("<<<<") and line.endswith(">>>>"):
            host = line[4:-4]
            current = None
        elif line.startswith("<<<") and line.endswith(">>>"):
            name = line[3:-3].split(":")[0]
            current = sections.setdefault((host, name), [])
        elif current is not None:
            current.append([line])
    return sections


@pytest.fixture
def run_agent(agent, monkeypatch, capsys):
    """Run main() against the recorded answers of one Wazuh major version.

    overrides: {path or index: answer dict or WazuhError to raise}
    Returns {(host, section): data}; the requested paths are in run_agent.requests,
    the queries of the indexer as (index, query, aggs) in run_agent.searches.
    """

    def _run(major, *options, overrides=None):
        _run.requests = []
        _run.searches = []

        def get(_self, path, params=None):
            _run.requests.append(path)
            answer = (overrides or {}).get(path)
            if isinstance(answer, Exception):
                raise answer
            return copy.deepcopy(answer) if answer else load_fixture(major, fixture_name(path))

        def search(_self, index, query, aggs):
            _run.searches.append((index, query, aggs))
            answer = (overrides or {}).get(index)
            if isinstance(answer, Exception):
                raise answer
            answer = answer or load_fixture(major, INDEXER_FILES[index])
            return copy.deepcopy(answer["aggregations"])

        monkeypatch.setattr(agent.WazuhClient, "get", get)
        monkeypatch.setattr(agent.IndexerClient, "search", search)
        code = agent.main(["--hostname", "wazuh", "--password", "x", *options])
        captured = capsys.readouterr()
        _run.stdout, _run.stderr = captured.out, captured.err
        _run.code = code
        return {
            key: json.loads(table[0][0]) for key, table in parse_agent_output(captured.out).items()
        }

    return _run
