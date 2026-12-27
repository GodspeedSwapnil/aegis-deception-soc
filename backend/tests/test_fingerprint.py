import re

import pytest

from aegis_schemas import TrapType
from app.fingerprint import assess, identify

HEADERS = [("Host", "x"), ("User-Agent", "curl/8"), ("Accept", "*/*")]


def test_same_input_gives_same_identity():
    attacker = identify("10.0.0.1", HEADERS)
    assert attacker == identify("10.0.0.1", HEADERS)
    assert re.fullmatch(r"fp_[0-9a-f]{16}", attacker.fingerprint_id)
    assert (attacker.ip, attacker.user_agent) == ("10.0.0.1", "curl/8")


@pytest.mark.parametrize(
    "ip, headers",
    [
        ("10.0.0.2", HEADERS),
        ("10.0.0.1", [("Host", "x"), ("User-Agent", "sqlmap"), ("Accept", "*/*")]),
        ("10.0.0.1", HEADERS[::-1]),
        ("10.0.0.1", HEADERS + [("X-Scanner", "1")]),
    ],
)
def test_identity_changes(ip, headers):
    assert identify(ip, headers).fingerprint_id != identify("10.0.0.1", HEADERS).fingerprint_id


@pytest.mark.parametrize(
    "name", ["Authorization", "X-API-Key", "Cookie", "Content-Type", "Content-Length"]
)
def test_per_request_headers_do_not_change_identity(name):
    assert identify("10.0.0.1", HEADERS + [(name, "v")]) == identify("10.0.0.1", HEADERS)


def test_missing_user_agent():
    assert identify("10.0.0.1", []).user_agent == ""


@pytest.mark.parametrize(
    "trap_type, expected",
    [
        (TrapType.DECOY_ENDPOINT, (85, ["T1595.003", "T1190"])),
        (TrapType.BREADCRUMB_FILE, (90, ["T1083", "T1552.001"])),
        (TrapType.API_KEY, (95, ["T1078", "T1552"])),
        (TrapType.CANARY_RECORD, (98, ["T1213"])),
    ],
)
def test_assess(trap_type, expected):
    assert assess(trap_type) == expected


def fingerprint(*extra):
    return identify("10.0.0.1", [*HEADERS, *extra]).fingerprint_id


@pytest.mark.parametrize(
    "session",
    [
        lambda value: ("Cookie", f"theme=dark; novapay_session={value}"),
        lambda value: ("X-Session-Id", value),
    ],
)
def test_sessions_are_told_apart(session):
    assert fingerprint(session("alice")) == fingerprint(session("alice"))
    assert len({fingerprint(), fingerprint(session("alice")), fingerprint(session("bob"))}) == 3
    assert "alice" not in identify("10.0.0.1", [*HEADERS, session("alice")]).model_dump_json()


def test_without_a_session_the_fingerprint_is_unchanged():
    assert fingerprint() == "fp_ded2b7b0a319ac1c"
    assert fingerprint(("Cookie", "theme=dark; novapay_session=")) == fingerprint()
