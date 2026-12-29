import assert from "node:assert/strict";
import { test } from "node:test";
import { elapsed, history, incidentRows } from "../src/console/model.ts";
import { addTranscript, setPolicy } from "../src/lib/state.ts";
import { reportBytes } from "../src/lib/pdf.ts";
import type { ContainmentPolicy, IncidentDossier, TarpitTranscript, TrapHitEvent } from "../src/lib/types.ts";

const start = Date.UTC(2026, 0, 1);
const iso = (s: number) => new Date(start + s * 1000).toISOString();

function hit(second: number): TrapHitEvent {
  return {
    schema_version: "1", id: "evt_" + second, token_id: "trap_1", trap_type: "api_key",
    occurred_at: iso(second), threat_score: 92, mitre_techniques: [], detection_latency_ms: 0.1,
    attacker: { fingerprint_id: "fp_a", ip: "192.0.2.10", user_agent: "fixture", headers_hash: "h" },
    request: { method: "GET", path: "/fixture", query: "", body_excerpt: "" },
    action_taken: "TARPIT",
  };
}
const current: ContainmentPolicy = {
  schema_version: "1", id: "pol_new", fingerprint_id: "fp_b", mode: "HARD_BLOCK",
  reason: "fixture", set_by: "analyst", created_at: iso(9), expires_at: null,
};
const closed: TarpitTranscript = {
  schema_version: "1", id: "tar_1", event_id: "evt_3", fingerprint_id: "fp_a",
  started_at: iso(3), ended_at: iso(12),
  turns: [{ at: iso(10), role: "tarpit", source: "cache", content: "sample" }],
};

test("activity buckets include both boundaries and exclude future or aged-out events", () => {
  const events = [-1, 0, 29, 30, 50, 60, 61].map(hit);
  assert.deepEqual(history(events, 2, 1, start + 60000), [2, 3]);
  assert.equal(elapsed(119.8), "2m 0s");
});

test("incident list merges sources, includes policy-only entries and orders by activity", () => {
  const rows = incidentRows([], [hit(3),hit(1)], {fp_b:current}, [closed]);
  assert.deepEqual(rows.map(r => [r.id, r.ip, r.mode]), [
    ["fp_a", "192.0.2.10", "MONITOR"], ["fp_b", "Unknown IP", "HARD_BLOCK"],
  ]);
  assert.equal(rows[0].score, 92);
  assert.equal(rows[0].at, iso(10));
  assert.equal(rows[1].type, undefined);
});

test("a delayed socket frame cannot replace a newer active policy or reopen a closed session", () => {
  const policies = { fp_b: current };
  assert.equal(setPolicy(policies, { ...current, id:"pol_old", mode:"TARPIT", created_at:iso(4) }), policies);
  const transcripts = [closed];
  assert.equal(addTranscript(transcripts, { ...closed, ended_at:null, turns:[] }), transcripts);
});

const fixture: IncidentDossier = {
  fingerprint_id:"fp_a", attacker_ip:"192.0.2.10", first_seen:iso(0), last_seen:iso(10),
  user_agent:"fixture 😄 ) /OpenAction /JavaScript (", generated_at:iso(20), evidence_complete:false,
  containment:{ mode:"MONITOR", set_by:null, reason:null, since:null, expires_at:null },
  metrics:{ trap_hits:1, trap_types:["api_key"], peak_threat_score:92, tarpit_turns:1,
    tarpit_dwell_seconds:7, transcript_status:"closed" },
  behavior:{archetype:"Test", confidence:0.8, anomaly_score:0.1, top_signals:["Test signal"]},
  mitre_techniques:[], recommended_actions:["Review evidence."], timeline_omitted:2,
  timeline:Array.from({length:36}, (_,i) => ({
    at:iso(i), kind:"trap_hit" as const, summary:"Event "+i, excerpt:"a".repeat(350),
    threat_score:92, trap_type:"api_key" as const,
  })),
};

test("PDF is paginated, has valid cross-references and includes the final event", () => {
  const pdf = Buffer.from(reportBytes(fixture)).toString("ascii");
  assert.match(pdf, /^%PDF-1\.4/);
  assert.match(pdf, /%%EOF\n$/);
  assert.ok((pdf.match(/\/Type \/Page /g) ?? []).length > 2);
  const startXref = Number(/startxref\n(\d+)/.exec(pdf)?.[1]);
  assert.equal(pdf.slice(startXref, startXref + 4), "xref");
  const offsets = [...pdf.matchAll(/^(\d{10}) 00000 n /gm)];
  assert.ok(offsets.length >= 11);
  offsets.forEach((match, i) => assert.ok(pdf.startsWith((i+1)+" 0 obj\n", Number(match[1]))));
  assert.ok(pdf.includes(Buffer.from("Event 35").toString("hex")));
});

test("PDF keeps evidence as data, discloses gaps, and marks every rehearsal page", () => {
  const pdf = Buffer.from(reportBytes(fixture, true)).toString("ascii");
  assert.doesNotMatch(pdf, /\/JavaScript|\/OpenAction/);
  assert.ok(pdf.includes(Buffer.from("Partial evidence.").toString("hex")));
  const sample = Buffer.from("REHEARSAL / SAMPLE DATA").toString("hex");
  assert.equal(pdf.split(sample).length - 1, (pdf.match(/\/Type \/Page /g) ?? []).length);
  assert.ok(!Buffer.from(reportBytes(fixture)).toString("ascii").includes(sample));
});
