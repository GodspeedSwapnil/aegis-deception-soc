"""Masks secrets in the copy of a request that is stored, streamed or sent to an LLM.

Trap matching and forwarding use the original request.
"""

import json
import re
from collections.abc import Sequence
from urllib.parse import unquote_plus

MASK = "[REDACTED]"
EXCERPT_BYTES = 2048
SCAN_CHARS = 8 * 1024  # more than an excerpt, so a cut cannot split a name from its value
JSON_BYTES = 32 * 1024

# Matched against whole words, because "pin" is also part of "shipping".
SENSITIVE_WORDS = {"pin", "pwd", "cvc"}
# Matched anywhere in the name, ignoring case and separators.
SENSITIVE_PARTS = (
    "password", "passwd", "passcode", "secret", "token", "authorization", "apikey", "cvv",
    "cardnumber",
)

WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")

# (name, value) patterns. The value is matched directly after the name.
JSON_FIELD = (
    re.compile(r'"([^"\\]*)\\*"\s*:\s*'),
    re.compile(r'\\+"[^"\\]*(?:\\+")?|"(?:[^"\\]|\\.)*(?:"|\\?\Z)|[\[{][^\]}]*[\]}]?|[^\s,}\]]+', re.S),
)
TEXT_FIELDS = (
    (re.compile(r"(?<![\w.\-\[\]%+])([\w.\-\[\]%+]+)="), re.compile(r"[^&\s\"'<>]+")),  # form
    (re.compile(r"^[ \t]*([\w-]+)[ \t]*:[ \t]*", re.M), re.compile(r"[^\r\n]+")),  # header line
    (re.compile(r"<([\w:.-]+)[^<>]*>"), re.compile(r"[^<]+")),  # XML
    (  # multipart; the limits keep hostile text from costing quadratic time
        re.compile(
            r'\bname="([^"\r\n]{0,200})"[^\r\n]{0,200}\r?\n(?:[^\r\n]{1,200}\r?\n){0,5}\r?\n'
        ),
        re.compile(r".+?(?=\r?\n--|\Z)", re.S),
    ),
)


def _is_sensitive(name: str) -> bool:
    name = unquote_plus(name)
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(part in compact for part in SENSITIVE_PARTS) or any(
        word.lower() in SENSITIVE_WORDS for word in WORD.findall(name)
    )


def _mask(value: str, honey_values: Sequence[str]) -> str:
    """Hide the value, but keep any honey token in it: that is the evidence."""
    decoded = unquote_plus(value)
    kept = [honey for honey in honey_values if honey in value or honey in decoded]
    if value in kept:
        return value
    return " ".join([MASK, *kept])


def sanitize_query(query: str, honey_values: Sequence[str]) -> str:
    fields = []
    for field in query.split("&"):
        name, separator, value = field.partition("=")
        if value and _is_sensitive(name):
            value = _mask(value, honey_values)
        fields.append(name + separator + value)
    return "&".join(fields)


def sanitize_body(body: bytes, honey_values: Sequence[str]) -> str:
    """Masked excerpt of at most EXCERPT_BYTES. Text with nothing to mask is only cut."""
    text = _mask_json(body, honey_values)
    if text is None:
        text = body[:SCAN_CHARS].decode("utf-8", errors="replace")
    text = _mask_fields(text[:SCAN_CHARS], *JSON_FIELD, honey_values, quoted=True)
    for name, value in TEXT_FIELDS:
        text = _mask_fields(text, name, value, honey_values)
    # "replace": JSON escapes can hold lone surrogates, which UTF-8 cannot encode.
    # "ignore": drops a character that the limit cuts in half.
    return text.encode("utf-8", errors="replace")[:EXCERPT_BYTES].decode("utf-8", errors="ignore")


def _mask_json(body: bytes, honey_values: Sequence[str]) -> str | None:
    """Exact masking for a complete JSON body. None if it is not one, or needs no change."""
    if len(body) > JSON_BYTES or body.lstrip()[:1] not in (b"{", b"["):
        return None
    changed = False

    def mask_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal changed
        result = {}
        for name, value in pairs:
            if _is_sensitive(name):
                changed = True
                value = _mask(value if isinstance(value, str) else json.dumps(value), honey_values)
            result[name] = value
        return result

    try:
        data = json.loads(body, object_pairs_hook=mask_object)
        return json.dumps(data, ensure_ascii=False) if changed else None
    except (ValueError, RecursionError):
        return None


def _mask_fields(
    text: str,
    name_pattern: re.Pattern[str],
    value_pattern: re.Pattern[str],
    honey_values: Sequence[str],
    quoted: bool = False,
) -> str:
    parts, position = [], 0
    while name := name_pattern.search(text, position):
        end = name.end()
        parts.append(text[position:end])
        if _is_sensitive(name[1]) and (value := value_pattern.match(text, end)):
            raw, quote = value[0], ""
            if quoted:
                opening = re.match(r'\\*"', raw)
                quote = opening[0] if opening else '"'
                raw = raw.removeprefix(quote).removesuffix(quote)
            parts.append(quote + _mask(raw, honey_values) + quote)
            end = value.end()
        position = end
    return "".join(parts) + text[position:]
