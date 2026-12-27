"""Special agent: API client (login, errors, paging)."""

import json
import re

import pytest
import requests


def response(status, body):
    resp = requests.Response()
    resp.status_code = status
    resp._content = json.dumps(body).encode()
    return resp


class FakeSession:
    """Answers requests from a function (method, path, params) -> (status, body)."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []
        self.bodies = []
        self.login_answers = []  # [(status, body)], default: success

    def request(self, method, url, params=None, auth=None, timeout=None, verify=None, json=None):
        path = re.split(r":(?:55000|9200)", url, maxsplit=1)[1]
        self.bodies.append(json)
        self.calls.append((method, path, params))
        if path == "/security/user/authenticate":
            if self.login_answers:
                return response(*self.login_answers.pop(0))
            return response(200, {"data": {"token": f"token{len(self.calls)}"}})
        return response(*self.handler(method, path, params))

    @property
    def logins(self):
        return sum(1 for _m, path, _p in self.calls if path == "/security/user/authenticate")


@pytest.fixture
def make_client(agent):
    def _make(handler, address="wazuh"):
        client = agent.WazuhClient(
            address, 55000, "monitoring", agent.Secret("s3cret-Pw"), True, 30
        )
        client.session = FakeSession(handler)
        return client

    return _make


def test_get_logs_in_once(make_client):
    client = make_client(lambda *_: (200, {"data": {"ok": 1}}))
    client.get("/a")
    client.get("/b")
    assert client.session.logins == 1


def test_expired_token_logs_in_again_once(agent, make_client):
    answers = iter([(401, {"detail": "Invalid token"}), (200, {"data": {}})])
    client = make_client(lambda *_: next(answers))
    assert client.get("/a") == {"data": {}}
    assert client.session.logins == 2

    client = make_client(lambda *_: (401, {"detail": "Invalid token"}))
    with pytest.raises(agent.WazuhError, match="Invalid token"):
        client.get("/a")
    assert client.session.logins == 2


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (403, {"title": "Permission Denied", "detail": "Permission denied"}, "HTTP 403.*denied"),
        (404, {"title": "Not Found", "detail": "404: Not Found"}, "HTTP 404"),
        (500, {"title": "Internal Error"}, "HTTP 500: Internal Error"),
    ],
)
def test_http_errors_carry_the_api_message(agent, make_client, status, body, expected):
    client = make_client(lambda *_: (status, body))
    with pytest.raises(agent.WazuhError, match=expected) as error:
        client.get("/a")
    assert "s3cret-Pw" not in str(error.value)


def test_rate_limit_is_its_own_error(agent, make_client):
    client = make_client(lambda *_: (429, {"detail": "Maximum number of requests"}))
    with pytest.raises(agent.RateLimited):
        client.get("/a")


def test_connection_error_is_readable(agent, make_client):
    client = make_client(None)

    def refuse(*_args, **_kwargs):
        raise requests.ConnectionError("refused")

    client.session.request = refuse
    with pytest.raises(agent.WazuhError, match="Cannot connect to https://wazuh:55000"):
        client.get("/a")


def test_items_raises_when_everything_failed(agent, make_client):
    """Wazuh answers HTTP 200 with failed_items when the user lacks permissions."""
    body = {
        "data": {
            "affected_items": [],
            "total_affected_items": 0,
            "failed_items": [
                {"error": {"code": 4000, "message": "Permission denied"}, "id": ["x"]}
            ],
        },
        "error": 1,
    }
    client = make_client(lambda *_: (200, body))
    with pytest.raises(agent.WazuhError, match="Permission denied"):
        client.items("/a")


def test_items_empty_list_is_no_error(make_client):
    body = {"data": {"affected_items": [], "total_affected_items": 0, "failed_items": []}}
    assert make_client(lambda *_: (200, body)).items("/a") == []


def test_paged_reads_all_agents(make_client):
    agents = [{"id": f"{i:04}"} for i in range(1201)]

    def handler(_method, _path, params):
        page = agents[params["offset"] : params["offset"] + params["limit"]]
        return 200, {"data": {"affected_items": page, "total_affected_items": len(agents)}}

    client = make_client(handler)
    assert client.paged("/agents") == agents
    assert len(client.session.calls) == 1 + 3  # login + three pages


def test_ipv6_address_gets_brackets(agent):
    client = agent.WazuhClient("fe80::1", 55000, "u", agent.Secret("p"), True, 30)
    assert client.base_url == "https://[fe80::1]:55000"


@pytest.mark.parametrize("verify, expected", [(False, False), (True, "/site/ca.crt")])
def test_cert_check_option_wins_over_the_environment(agent, monkeypatch, verify, expected):
    """A Checkmk site sets REQUESTS_CA_BUNDLE, which overrides Session.verify."""
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/site/ca.crt")
    seen = []

    class Adapter(requests.adapters.BaseAdapter):
        def send(self, request, verify=None, **_kwargs):
            seen.append(verify)
            answer = response(200, {"data": {"token": "t"}})
            answer.request, answer.url = request, request.url
            return answer

        def close(self):
            pass

    client = agent.WazuhClient("wazuh", 55000, "monitoring", agent.Secret("s3cret-Pw"), verify, 30)
    client.session.mount("https://", Adapter())
    client.get("/")
    assert seen == [expected, expected]


@pytest.mark.parametrize("address", ["a..b", "a" * 80, "https://wazuh", "wazuh/api"])
def test_unusable_address_is_no_crash(agent, address):
    client = agent.WazuhClient(address, 55000, "monitoring", agent.Secret("s3cret-Pw"), True, 1)
    client.session.trust_env = False
    client.session.mount("https://wazuh/", requests.adapters.HTTPAdapter(max_retries=0))
    with pytest.raises(agent.WazuhError, match="Login failed"):
        client.get("/")


def test_password_the_api_cannot_accept_is_no_crash(agent):
    """The API decodes the login as Latin-1, there is no way to send a euro sign."""
    client = agent.WazuhClient("wazuh", 55000, "monitoring", agent.Secret("Preis1€-Pw"), True, 1)
    with pytest.raises(agent.WazuhError, match="characters") as error:
        client.get("/")
    assert "€" not in str(error.value) and "20ac" not in str(error.value)


@pytest.mark.parametrize(
    "body",
    [
        {"data": ["x"]},
        {"data": "x"},
        {"data": {"affected_items": "x"}},
        {"data": {"affected_items": ["x"]}},
        {"data": {"affected_items": [None]}},
        {"data": {"affected_items": [], "failed_items": [{"error": "boom", "id": 5}]}},
    ],
)
def test_wrong_structure_is_a_readable_error(agent, make_client, body):
    with pytest.raises(agent.WazuhError):
        make_client(lambda *_: (200, body)).items("/a")


def test_login_answer_with_wrong_structure(agent, make_client):
    client = make_client(None)
    client.session.request = lambda *_a, **_k: response(200, {"data": ["x"]})
    with pytest.raises(agent.WazuhError, match="Login failed: the API sent no token"):
        client.get("/a")


def test_hanging_api_does_not_use_up_the_time_limit_of_checkmk(agent, make_client):
    """Ten timeouts of 30 seconds each: Checkmk stops the agent after 60 seconds."""
    client = make_client(None)
    client._logged_in = True
    timeouts = []

    def hang(*_args, timeout, **_kwargs):
        timeouts.append(timeout)
        raise requests.ReadTimeout

    client.session.request = hang
    for _ in range(10):
        with pytest.raises(agent.NoAnswer):
            client.get("/a")
    assert timeouts == [30, agent.TIMEOUT_AFTER_TIMEOUT]
    assert sum(timeouts) < 50


def test_one_slow_query_does_not_stop_the_others(agent, make_client):
    client = make_client(lambda *_: (200, {"data": {}}))
    client.get("/a")
    answer = client.session.request

    def slow(*_args, **_kwargs):
        raise requests.ReadTimeout

    client.session.request = slow
    with pytest.raises(agent.NoAnswer):
        client.get("/slow")
    client.session.request = answer
    assert client.get("/b") == client.get("/c") == {"data": {}}


@pytest.fixture
def make_indexer(agent):
    def _make(handler):
        client = agent.IndexerClient(
            "indexer", 9200, "checkmk", agent.Secret("s3cret-Pw"), True, 30
        )
        client.session = FakeSession(handler)
        return client

    return _make


def test_indexer_search_needs_no_login(make_indexer):
    answer = {"_shards": {"total": 1, "failed": 0}, "aggregations": {"agents": {"buckets": []}}}
    client = make_indexer(lambda *_: (200, answer))
    assert client.search("wazuh-x*", {"filter": []}, {"agents": {}}) == answer["aggregations"]
    ((method, path, params),) = client.session.calls
    assert (method, path) == ("POST", "/wazuh-x*/_search")
    assert params["ignore_unavailable"] == "true"
    assert client.session.bodies[0]["size"] == 0  # only aggregations, no documents


@pytest.mark.parametrize(
    "status, body, expected",
    [
        (200, {"_shards": {"total": 0, "failed": 0}}, "does not exist"),
        (200, {"_shards": {"total": 2, "failed": 1}, "aggregations": {}}, "incomplete"),
        (200, {"_shards": {"total": 2, "failed": 0}, "timed_out": True}, "incomplete"),
        (
            403,
            {"error": {"reason": "no permissions for [x]"}, "status": 403},
            "403: no permissions",
        ),
        (401, {}, "HTTP 401"),
        (200, {}, "not a JSON object"),
    ],
)
def test_indexer_errors(agent, make_indexer, status, body, expected):
    client = make_indexer(lambda *_: (status, body))
    with pytest.raises(agent.WazuhError, match=expected) as error:
        client.search("wazuh-x*", {}, {})
    assert "s3cret-Pw" not in str(error.value)


def test_indexer_short_of_memory_is_asked_again(agent, make_indexer, monkeypatch):
    pauses = []
    monkeypatch.setattr(agent.time, "sleep", pauses.append)
    refused = (429, {"error": {"type": "circuit_breaking_exception", "reason": ""}})
    answers = iter([refused, (200, {"_shards": {"total": 1}, "aggregations": {"a": 1}})])
    client = make_indexer(lambda *_: next(answers))
    assert client.search("wazuh-x*", {}, {}) == {"a": 1}
    assert pauses == [1]

    client = make_indexer(lambda *_: refused)
    with pytest.raises(agent.WazuhError, match="short of memory") as error:
        client.search("wazuh-x*", {}, {})
    assert not isinstance(error.value, agent.RateLimited)
    assert len(client.session.calls) == 3


def test_timeouts_of_api_and_indexer_add_up(agent, make_client):
    def hang(*_args, **_kwargs):
        raise requests.exceptions.ReadTimeout("x")

    timeouts = agent.Timeouts()
    clients = [
        cls("x", 1, "u", agent.Secret("p"), True, 30, timeouts)
        for cls in (agent.IndexerClient, agent.WazuhClient, agent.IndexerClient)
    ]
    messages = []
    for client in clients:
        client.session.request = hang
        with pytest.raises(agent.NoAnswer) as error:
            client._send("GET", "/")
        messages.append(str(error.value))
    assert ["30s" in messages[0], "5s" in messages[1], "not queried" in messages[2]] == [True] * 3


def test_indexer_login_is_not_repeated(agent, make_indexer):
    client = make_indexer(lambda *_: (401, {}))
    for expected in ("HTTP 401", "refused the login"):
        with pytest.raises(agent.LoginRefused, match=expected):
            client.search("wazuh-x*", {}, {})
    assert len(client.session.calls) == 1


def test_no_secret_in_crash_reports(agent, make_client, monkeypatch):
    """Checkmk writes the local variables of a crash into the report."""
    seen = []

    def crash(self, *_args, **kwargs):
        seen.append(repr((kwargs, vars(self))))
        raise RuntimeError("bug")

    client = agent.WazuhClient("wazuh", 55000, "monitoring", agent.Secret("s3cret-Pw"), True, 30)
    client._token = agent.BearerAuth(agent.Secret("t0ken"))
    monkeypatch.setattr(requests.Session, "request", crash)
    for call in (client.login, lambda: client.get("/a")):
        with pytest.raises(RuntimeError) as error:
            call()
        seen += [repr(entry.locals) for entry in error.traceback]
    assert not any("s3cret-Pw" in text or "t0ken" in text for text in seen)


def test_refused_login_is_not_repeated(agent, make_client):
    """The token expires and the password was changed: do not lock the user."""
    client = make_client(lambda *_: (401, {"detail": "Invalid token"}))
    client.session.login_answers = [(200, {"data": {"token": "t"}})] + [(401, {})] * 3
    for _ in range(3):
        with pytest.raises(agent.LoginRefused):
            client.get("/a")
    assert client.session.logins == 2


def test_time_budget_of_the_run(agent, make_client, monkeypatch):
    """Slow answers without a single timeout must not use up the limit of Checkmk."""
    now = [1000.0]
    monkeypatch.setattr(agent.time, "monotonic", lambda: now[0])
    seen = []

    def handler(*_):
        now[0] += 20
        return 200, {"data": {"ok": 1}}

    client = make_client(handler)
    request = client.session.request
    client.session.request = lambda *a, **kw: seen.append(kw["timeout"]) or request(*a, **kw)
    client.get("/a")
    client.get("/b")
    client.get("/c")  # only the rest of the budget is left
    assert seen[-1] == pytest.approx(agent.MAX_RUNTIME - 40)
    with pytest.raises(agent.NoAnswer, match="time limit"):
        client.get("/d")
    assert len(seen) == 1 + 3  # login and three queries
