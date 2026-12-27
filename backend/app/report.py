"""Renders an incident dossier as a self-contained Markdown or HTML file.

Dossier text can come from the attacker. HTML output escapes every value. Markdown output puts
every free-text value in a code span, where links, images and HTML have no effect.
"""

import re
from datetime import datetime
from html import escape
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .forensics import IncidentDossier

ML_NOTE = (
    "The profile comes from an offline model trained on synthetic sessions. Confidence is the fit "
    "to those profiles, not measured accuracy. The anomaly score is the share of reference "
    "sessions that are more typical than this one."
)
INCOMPLETE_NOTE = "A memory limit was reached. Older evidence may be missing from this report."

CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font: 14px/1.5 system-ui, "Segoe UI", sans-serif; color: #17202a; background: #fff;
  max-width: 900px; margin: 2rem auto; padding: 0 1rem; }
header { border-bottom: 3px solid #17202a; margin-bottom: 1.5rem; }
h1 { font-size: 1.6rem; margin: 0; }
h2 { font-size: 1.1rem; margin: 1.8rem 0 .5rem; border-bottom: 1px solid #c5ccd3; }
table { width: 100%; border-collapse: collapse; }
th, td { border: 1px solid #c5ccd3; padding: 6px 8px; text-align: left; vertical-align: top;
  overflow-wrap: break-word; }
th { background: #eef1f4; }
.facts th { width: 13rem; }
.facts td { overflow-wrap: anywhere; }
.time { width: 1%; white-space: nowrap; }
pre { font: 12px/1.4 ui-monospace, Consolas, monospace; white-space: pre-wrap;
  overflow-wrap: anywhere; margin: .3rem 0 0; }
.trap_hit td:first-child { border-left: 4px solid #b3261e; }
.containment td:first-child { border-left: 4px solid #1f5fa8; }
.warning { border: 1px solid #b3261e; padding: .5rem .75rem; }
.note { color: #55606b; font-size: .85rem; }
@media print {
  body { max-width: none; margin: 0; padding: 0; font-size: 11px; }
  tr { break-inside: avoid; }
  h2 { break-after: avoid; }
  th, td { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
"""


def _time(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC" if value else "none"


def _facts(dossier: "IncidentDossier") -> list[tuple[str, str]]:
    containment, metrics = dossier.containment, dossier.metrics
    unknown = "unknown (no trap hit recorded)"
    return [
        ("Fingerprint", dossier.fingerprint_id),
        ("Attacker IP", unknown if dossier.attacker_ip is None else dossier.attacker_ip),
        ("User-Agent", unknown if dossier.user_agent is None else dossier.user_agent),
        ("First seen", _time(dossier.first_seen)),
        ("Last seen", _time(dossier.last_seen)),
        ("Containment", containment.mode),
        ("Set by", containment.set_by or "no active policy"),
        ("Reason", containment.reason or "none"),
        ("Expires", _time(containment.expires_at)),
        ("Trap hits", str(metrics.trap_hits)),
        ("Trap types", ", ".join(metrics.trap_types) or "none"),
        ("Peak threat score", f"{metrics.peak_threat_score} / 100"),
        ("Tarpit turns", str(metrics.tarpit_turns)),
        ("Tarpit dwell time", f"{metrics.tarpit_dwell_seconds:.1f} s"),
        ("Tarpit transcript", metrics.transcript_status or "none"),
    ]


def _code(text: str) -> str:
    """Code span whose fence is longer than any run of backticks inside it."""
    text = text.replace("\n", "\\n").replace("\t", " ").strip()
    if not text:
        return "(empty)"
    fence = "`" * (max(map(len, re.findall("`+", text)), default=0) + 1)
    return f"{fence} {text} {fence}"


def render_markdown(dossier: "IncidentDossier") -> str:
    behavior = dossier.behavior
    lines = ["# Aegis Incident Report", "", f"Generated: {_time(dossier.generated_at)}", ""]
    if not dossier.evidence_complete:
        lines += [f"**Warning:** {INCOMPLETE_NOTE}", ""]
    lines += ["## Summary", ""]
    lines += [f"- **{label}:** {_code(value)}" for label, value in _facts(dossier)]
    lines += [
        "",
        "## Behavioral profile",
        "",
        f"- **Archetype:** {behavior.archetype}",
        f"- **Confidence:** {behavior.confidence:.0%}",
        f"- **Anomaly score:** {behavior.anomaly_score:.2f}",
        "- **Top signals:**",
        *(f"  - {signal}" for signal in behavior.top_signals),
        "",
        ML_NOTE,
        "",
        "## MITRE ATT&CK",
        "",
        *(
            f"- **{t.id} {t.name}** ({t.tactic}): {t.explanation}"
            for t in dossier.mitre_techniques
        ),
    ]
    if not dossier.mitre_techniques:
        lines.append("No techniques recorded.")
    lines += ["", "## Kill-chain timeline", ""]
    if dossier.timeline_omitted:
        lines += [f"{dossier.timeline_omitted} older entries are not shown.", ""]
    for entry in dossier.timeline:
        score = f" (score {entry.threat_score})" if entry.threat_score is not None else ""
        lines.append(f"- **{_time(entry.at)}** {entry.summary}{score}")
        if entry.excerpt:
            lines.append(f"  - {_code(entry.excerpt)}")
    lines += ["", "## Recommended actions", ""]
    lines += [f"{number}. {step}" for number, step in enumerate(dossier.recommended_actions, 1)]
    return "\n".join(lines) + "\n"


def _row(*cells: str) -> str:
    return "<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in cells) + "</tr>"


def render_html(dossier: "IncidentDossier") -> str:
    behavior = dossier.behavior
    warning = (
        "" if dossier.evidence_complete else f'<p class="warning">{escape(INCOMPLETE_NOTE)}</p>'
    )
    facts = "".join(
        f"<tr><th>{escape(label)}</th><td>{escape(value)}</td></tr>"
        for label, value in _facts(dossier)
    )
    signals = "".join(f"<li>{escape(signal)}</li>" for signal in behavior.top_signals)
    techniques = "".join(
        _row(t.id, t.tactic, t.name, t.explanation) for t in dossier.mitre_techniques
    ) or '<tr><td colspan="4">No techniques recorded.</td></tr>'
    omitted = (
        f'<p class="note">{dossier.timeline_omitted} older entries are not shown.</p>'
        if dossier.timeline_omitted
        else ""
    )
    timeline = "".join(
        f'<tr class="{escape(entry.kind)}"><td class="time">{escape(_time(entry.at))}</td>'
        f"<td>{escape(entry.summary)}"
        + (f" (score {entry.threat_score})" if entry.threat_score is not None else "")
        + (f"<pre>{escape(entry.excerpt)}</pre>" if entry.excerpt else "")
        + "</td></tr>"
        for entry in dossier.timeline
    )
    actions = "".join(f"<li>{escape(step)}</li>" for step in dossier.recommended_actions)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis incident {escape(dossier.fingerprint_id)}</title>
<style>{CSS}</style>
</head>
<body>
<header>
<h1>Aegis Incident Report</h1>
<p>Generated: {escape(_time(dossier.generated_at))}</p>
</header>
{warning}
<h2>Summary</h2>
<table class="facts">{facts}</table>
<h2>Behavioral profile</h2>
<table class="facts">
<tr><th>Archetype</th><td><strong>{escape(behavior.archetype)}</strong></td></tr>
<tr><th>Confidence</th><td>{behavior.confidence:.0%}</td></tr>
<tr><th>Anomaly score</th><td>{behavior.anomaly_score:.2f}</td></tr>
<tr><th>Top signals</th><td><ul>{signals}</ul></td></tr>
</table>
<p class="note">{escape(ML_NOTE)}</p>
<h2>MITRE ATT&amp;CK</h2>
<table><tr><th>ID</th><th>Tactic</th><th>Technique</th><th>Meaning</th></tr>{techniques}</table>
<h2>Kill-chain timeline</h2>
{omitted}
<table><tr><th class="time">Time</th><th>Event</th></tr>{timeline}</table>
<h2>Recommended actions</h2>
<ol>{actions}</ol>
</body>
</html>
"""
