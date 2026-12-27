import json
import time

import pytest

from app.sanitize import sanitize_body, sanitize_query

KEY = "nvp_live_4f9c2b7e8a1d6035c2e9"


def body(text):
    return sanitize_body(text.encode(), [KEY])


@pytest.mark.parametrize(
    "name",
    [
        "password", "newPassword", "PASSCODE", "client_secret", "access_token", "Authorization",
        "cvv", "cvv2", "pin", "cardPin", "card_number", "cardNumber", "card-number",
    ],
)
def test_sensitive_names_are_masked(name):
    assert json.loads(body(json.dumps({name: "s3cret", "ok": 1}))) == {name: "[REDACTED]", "ok": 1}
    assert sanitize_query(f"{name}=s3cret&ok=1", [KEY]) == f"{name}=[REDACTED]&ok=1"


@pytest.mark.parametrize(
    "text",
    [
        '{"shipping":  1, "spinner": "x", "opinion": [1,2]}',
        "shipping=1&note=a+b%20c&empty=",
        "plain text",
        "",
        "{broken",
    ],
)
def test_harmless_text_is_unchanged(text):
    assert body(text) == text
    assert sanitize_query(text, [KEY]) == text


@pytest.mark.parametrize(
    "text",
    [
        '{"a": [{"password": "s3cret"}]}',
        '{"password": {"value": ["s3cret"]}}',
        '{"pin": 53297}',
        '{"pass\\u0077ord": "s3cret"}',
        '{"password": "s3cret", "password": "s3cret2"}',
        '{"password": "s3cret',
        '{"data": {"password": "s3cret", "x": ',
        '{"password": "a\\"s3cret", ',
        '{"payload": "{\\"password\\": \\"s3cret\\"}"}',
        "user=a&password=s3cret&b=1",
        "user=a&pass%77ord=s3cret",
        "Authorization: Bearer s3cret\nHost: x",
        "<user><password>s3cret</password></user>",
        '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\ns3cret\r\n--b--',
        '{"password": "s3cret", "pad": "' + "x" * 50_000 + '"}',
    ],
)
def test_secrets_are_masked_in_every_format(text):
    masked = body(text)
    assert "s3cret" not in masked and "53297" not in masked
    assert "[REDACTED]" in masked


def test_encoded_query_name_is_masked():
    assert "s3cret" not in sanitize_query("a=1&pass%77ord=s3cret", [KEY])


def test_honey_token_survives_masking():
    assert json.loads(body(json.dumps({"token": KEY})))["token"] == KEY
    assert json.loads(body(json.dumps({"token": f"Bearer {KEY}"})))["token"] == f"[REDACTED] {KEY}"
    assert sanitize_query(f"token={KEY}&pin=1", [KEY]) == f"token={KEY}&pin=[REDACTED]"


def test_excerpt_is_bounded():
    assert body("x" * 5000) == "x" * 2048
    assert len(body(json.dumps({"password": "a", "b": "x" * 5000}))) == 2048


@pytest.mark.parametrize("unit", ['"', '\\"', "a", "a=", "a:", "<a", '{"a":', "[", " ", 'name="'])
def test_hostile_text_is_fast(unit):
    started = time.perf_counter()
    body(unit * (1024 * 1024 // len(unit)))
    assert time.perf_counter() - started < 0.2


@pytest.mark.parametrize("name", ["api_key", "apiKey", "apikey", "X-API-Key"])
def test_real_api_keys_are_masked_but_honey_keys_are_not(name):
    real = "nvp_live_00000000000000000000"
    assert json.loads(body(json.dumps({name: real}))) == {name: "[REDACTED]"}
    assert sanitize_query(f"{name}={real}", [KEY]) == f"{name}=[REDACTED]"
    assert json.loads(body(json.dumps({name: KEY}))) == {name: KEY}
    assert sanitize_query(f"{name}={KEY}", [KEY]) == f"{name}={KEY}"


@pytest.mark.parametrize("filler", ["\u20b9", "\U0001f600", "\ud800"])  # the last is not valid text
@pytest.mark.parametrize("secret", [{}, {"password": "s3cret"}])
def test_excerpt_limit_counts_bytes(filler, secret):
    text = json.dumps(secret | {"note": filler * 3000}, ensure_ascii=filler == "\ud800")
    excerpt = body(text)
    assert 2040 < len(excerpt.encode("utf-8")) <= 2048
    assert "\ufffd" not in excerpt
