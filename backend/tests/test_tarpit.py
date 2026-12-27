import asyncio
import json
import time
from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient

import app.tarpit as tarpit_module
from aegis_schemas import RequestInfo, TarpitTranscript, TrapType
from app.main import create_app
from app.tarpit import cached_reply
from conftest import TEST_SETTINGS
from trap_requests import TRAP_REQUESTS

HONEY_KEY = "nvp_live_4f9c2b7e8a1d6035c2e9"
LLM_SETTINGS = replace(
    TEST_SETTINGS,
    tarpit_llm_enabled=True,
    tarpit_llm_url="http://llm.test/v1/chat/completions",
    tarpit_llm_api_key="secret",
    tarpit_llm_model="local-model",
)


def info(method="GET", path="/", query="", body=""):
    return RequestInfo(method=method, path=path, query=query, body_excerpt=body)


def test_cache_fits_the_request():
    assert cached_reply(info(path="/api/v1/admin/users")).body.count("@") == 2
    assert HONEY_KEY in cached_reply(info(path="/x/.ENV")).body
    assert HONEY_KEY in cached_reply(info(path="/download"), TrapType.BREADCRUMB_FILE).body

    accounts = json.loads(cached_reply(info(path="/api/accounts")).body)
    assert accounts["accounts"][0]["balance"]
    account = json.loads(cached_reply(info(path="/api/accounts/ACC-1")).body)
    assert account["account_id"] == "ACC-1"
    assert account["entries"]

    paid = json.loads(cached_reply(info("POST", "/api/payments", body='{"amount": 10}')).body)
    assert (paid["status"], paid["amount"]) == ("processing", 10)
    assert json.loads(cached_reply(info(path="/api/payments")).body)["payments"]
    assert json.loads(cached_reply(info(path="/whatever")).body)["status"] == "ok"


@pytest.mark.parametrize("body", ["", "not json", "[]", '{"amount": NaN}', '{"amount": "x"}', "[" * 2048])
def test_hostile_payment_body_still_gets_valid_json(body):
    reply = cached_reply(info("POST", "/api/payments", body=body))
    assert json.loads(reply.body)["amount"] > 0


def test_same_request_gets_the_same_answer():
    request = info("POST", "/api/transfers", body='{"amount": 7}')
    assert cached_reply(request) == cached_reply(request)


def test_turns_and_traps_accumulate_in_one_transcript(client, app):
    for name in ("breadcrumb_file", "api_key", "canary_record"):
        client.request(**TRAP_REQUESTS[name])
    served = client.get("/proxy/api/accounts")

    [listed] = client.get("/api/tarpit/transcripts").json()
    transcript = TarpitTranscript.model_validate(listed)
    assert transcript.event_id == app.state.recent_events[0].id
    assert transcript.ended_at is None
    assert [turn.role for turn in transcript.turns] == ["attacker", "tarpit"] * 4
    assert [turn.source for turn in transcript.turns] == [None, "cache"] * 4
    assert transcript.turns[-2].content == "GET /api/accounts"
    assert transcript.turns[-1].content == served.text
    times = [turn.at for turn in transcript.turns]
    assert times == sorted(times)
    assert client.get(f"/api/tarpit/transcripts/{transcript.fingerprint_id}").json() == listed
    assert client.get("/api/tarpit/transcripts/fp_unknown").status_code == 404


def test_turn_limit_drops_the_oldest(client, monkeypatch):
    monkeypatch.setattr(tarpit_module, "MAX_TURNS", 4)
    client.request(**TRAP_REQUESTS["breadcrumb_file"])
    for name in "abc":
        client.get(f"/proxy/{name}")
    [transcript] = client.get("/api/tarpit/transcripts").json()
    assert [turn["content"] for turn in transcript["turns"]][::2] == ["GET /b", "GET /c"]


def test_transcript_limit_drops_the_oldest(client, monkeypatch):
    monkeypatch.setattr(tarpit_module, "MAX_TRANSCRIPTS", 2)
    url = TRAP_REQUESTS["decoy_endpoint"]["url"]
    for agent in ("one", "two", "three"):
        client.get(url, headers={"User-Agent": agent})
    fingerprints = [
        event["attacker"]["fingerprint_id"] for event in client.get("/api/events").json()
    ]
    transcripts = client.get("/api/tarpit/transcripts").json()
    assert [transcript["fingerprint_id"] for transcript in transcripts] == fingerprints[:2]


def llm_run(answer, requests=("decoy_endpoint",)):
    """Trip traps with an LLM behind `answer`. Returns (last response, last tarpit turn)."""
    app = create_app(
        LLM_SETTINGS,
        upstream_transport=httpx.MockTransport(lambda request: httpx.Response(500)),
        llm_transport=httpx.MockTransport(answer),
    )
    with TestClient(app) as client:
        for name in requests:
            response = client.request(**TRAP_REQUESTS[name])
        [transcript] = client.get("/api/tarpit/transcripts").json()
    return response, transcript["turns"][-1]


def completion(content):
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


@pytest.mark.parametrize("content", ['{"users": ["llm"]}', '```json\n{"users": ["llm"]}\n```'])
def test_llm_answer_is_used(content):
    seen = []

    def answer(request):
        seen.append(request)
        return completion(content)

    response, turn = llm_run(answer)
    assert response.json() == {"users": ["llm"]}
    assert (turn["source"], turn["content"]) == ("llm", '{"users": ["llm"]}')
    assert str(seen[0].url) == LLM_SETTINGS.tarpit_llm_url
    assert seen[0].headers["authorization"] == "Bearer secret"
    assert json.loads(seen[0].content)["model"] == "local-model"


def raises(error):
    def answer(request):
        raise error

    return answer


@pytest.mark.parametrize(
    "answer",
    [
        raises(httpx.ConnectError("offline")),
        raises(httpx.ReadTimeout("slow")),
        lambda request: httpx.Response(500),
        lambda request: httpx.Response(200, text="not json"),
        lambda request: httpx.Response(200, json={"choices": []}),
        lambda request: completion(None),
        lambda request: completion("Sorry, I cannot help."),
        lambda request: completion(json.dumps("x" * 20_000)),
    ],
)
def test_llm_failure_falls_back_to_cache(answer):
    response, turn = llm_run(answer)
    assert response.status_code == 200
    assert response.json()["users"][0]["id"] == 1001
    assert turn["source"] == "cache"


def test_llm_has_a_total_time_limit(monkeypatch):
    assert tarpit_module.LLM_TIMEOUT_SECONDS == 2.5
    monkeypatch.setattr(tarpit_module, "LLM_TIMEOUT_SECONDS", 0.05)

    async def slow(request):
        await asyncio.sleep(5)

    started = time.monotonic()
    _, turn = llm_run(slow)
    assert turn["source"] == "cache"
    assert time.monotonic() - started < 2


def test_env_file_keeps_the_honey_key_when_llm_is_on():
    response, turn = llm_run(lambda request: completion("DB=1"), ["breadcrumb_file"])
    assert HONEY_KEY in response.text
    assert turn["source"] == "cache"


@pytest.mark.parametrize("amount", ["true", "false"])
def test_boolean_amount_uses_the_fallback(amount):
    reply = cached_reply(info("POST", "/api/payments", body=f'{{"amount": {amount}}}'))
    assert json.loads(reply.body)["amount"] == 2500


@pytest.mark.parametrize(
    "content",
    [
        "null", "[]", "1", "{}", '{"error": "no"}', '{"status": "ok"}', '{"users": "none"}',
        '{"users": [], "extra": 1}', '{"users": [], "total": NaN}', '{"users": [], "total": 1e999}',
        '{"users": [], "total": true}', '{"users": [{"id": Infinity}]}',
    ],
)
def test_llm_answer_with_the_wrong_shape_falls_back_to_cache(content):
    response, turn = llm_run(lambda request: completion(content))
    assert response.json()["users"][0]["id"] == 1001
    assert turn["source"] == "cache"


def test_llm_never_sees_masked_values():
    prompts = []

    def answer(request):
        prompts.append(request.content.decode())
        return completion("no")

    app = create_app(
        LLM_SETTINGS,
        upstream_transport=httpx.MockTransport(lambda request: httpx.Response(500)),
        llm_transport=httpx.MockTransport(answer),
    )
    with TestClient(app) as client:
        client.request(**TRAP_REQUESTS["decoy_endpoint"])
        client.post("/proxy/login?token=hunter2", json={"password": "hunter3", "user": "eve"})
    assert "eve" in prompts[-1]
    assert "hunter" not in "".join(prompts)
