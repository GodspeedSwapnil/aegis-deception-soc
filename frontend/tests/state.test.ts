import assert from "node:assert/strict";
import { test } from "node:test";
import type { ContainmentPolicy, TarpitTranscript, TrapHitEvent } from "../src/lib/types.ts";
import {
  MAX_EVENTS, activePolicies, addEvent, addTranscript, displayText, edgesForEvent,
  edgesForTranscript, kpis, modeOf, nextExpiry, policiesByFingerprint, recentAttackers,
  setPolicy, transcriptOrigin,
} from "../src/lib/state.ts";

const T0 = Date.parse("2026-01-14T10:00:00Z");
const iso = (seconds: number) => new Date(T0 + seconds * 1000).toISOString();

function hit(id: string, seconds: number, over: Partial<TrapHitEvent> = {}): TrapHitEvent {
  return {
    schema_version: "1", id, token_id: "trap_x", trap_type: "api_key", occurred_at: iso(seconds),
    attacker: { fingerprint_id: "fp_a", ip: "10.0.0.1", user_agent: "curl", headers_hash: "h" },
    request: { method: "GET", path: "/x", query: "", body_excerpt: "" },
    threat_score: 95, mitre_techniques: [], detection_latency_ms: 0.2, action_taken: "TARPIT",
    ...over,
  };
}
function policy(fp: string, mode: ContainmentPolicy["mode"], expires: number | null = null): ContainmentPolicy {
  return {
    schema_version: "1", id: `pol_${fp}_${mode}`, fingerprint_id: fp, mode, reason: "r",
    set_by: "analyst", created_at: iso(0), expires_at: expires === null ? null : iso(expires),
  };
}
function transcript(id: string, over: Partial<TarpitTranscript> = {}): TarpitTranscript {
  return {
    schema_version: "1", id, event_id: "evt_1", fingerprint_id: "fp_a", started_at: iso(0),
    ended_at: null, turns: [], ...over,
  };
}

test("events: newest first, no duplicates, capped", () => {
  let events = [hit("evt_1", 1)];
  events = addEvent(events, hit("evt_2", 2));
  events = addEvent(events, hit("evt_2", 2));
  events = addEvent(events, hit("evt_0", 0));
  assert.deepEqual(events.map((e) => e.id), ["evt_2", "evt_1", "evt_0"]);
  for (let i = 0; i < MAX_EVENTS + 5; i++) events = addEvent(events, hit(`n${i}`, 10 + i));
  assert.equal(events.length, MAX_EVENTS);
  assert.equal(events[0].id, `n${MAX_EVENTS + 4}`);
});

test("policies: replace by fingerprint, MONITOR releases", () => {
  let policies = policiesByFingerprint([policy("fp_a", "TARPIT"), policy("fp_b", "HARD_BLOCK")]);
  policies = setPolicy(policies, policy("fp_a", "HARD_BLOCK"));
  assert.equal(policies.fp_a.mode, "HARD_BLOCK");
  policies = setPolicy(policies, policy("fp_a", "MONITOR"));
  assert.deepEqual(Object.keys(policies), ["fp_b"]);
});

test("a message that arrives during a reload wins over the older snapshot", () => {
  const duringReload = [policy("fp_a", "MONITOR")];
  const merged = duringReload.reduce(setPolicy, policiesByFingerprint([policy("fp_a", "TARPIT")]));
  assert.deepEqual(merged, {});
});

test("expired policies count as MONITOR without any socket message", () => {
  const policies = policiesByFingerprint([policy("fp_a", "TARPIT", 10), policy("fp_b", "HARD_BLOCK")]);
  assert.equal(nextExpiry(policies), T0 + 10_000);
  assert.equal(modeOf(policies, "fp_a", T0 + 9_999), "TARPIT");
  assert.equal(modeOf(policies, "fp_a", T0 + 10_000), "MONITOR");
  assert.deepEqual(Object.keys(activePolicies(policies, T0 + 10_000)), ["fp_b"]);
  assert.equal(nextExpiry(policiesByFingerprint([policy("fp_b", "TARPIT")])), null);
});

test("transcripts: replace by id and keep newest first", () => {
  let list = [transcript("tar_1")];
  list = addTranscript(list, transcript("tar_2", { started_at: iso(5) }));
  list = addTranscript(list, transcript("tar_1", { ended_at: iso(9) }));
  assert.deepEqual(list.map((t) => t.id), ["tar_2", "tar_1"]);
  assert.equal(list[1].ended_at, iso(9));
});

test("transcript origin handles evt_, pol_ and unknown prefixes", () => {
  const events = [hit("evt_1", 1)];
  assert.equal(transcriptOrigin(transcript("t"), events).kind, "hit");
  assert.equal(transcriptOrigin(transcript("t", { event_id: "evt_gone" }), events).kind, "hit_unloaded");
  assert.equal(transcriptOrigin(transcript("t", { event_id: "pol_1" }), events).kind, "manual");
  assert.equal(transcriptOrigin(transcript("t", { event_id: "zzz" }), events).kind, "unknown");
});

test("KPIs", () => {
  const events = [hit("evt_2", 2, { detection_latency_ms: 0.31 }), hit("evt_1", 1)];
  const result = kpis(events, policiesByFingerprint([policy("fp_a", "TARPIT"), policy("fp_b", "HARD_BLOCK")]), []);
  assert.deepEqual(result, {
    hits: 2, hitsCapped: false, tarpitted: 1, blocked: 1, latencyMs: 0.31, activeTraps: 0, trapTypes: 0,
  });
  assert.equal(kpis([], {}, []).latencyMs, null);
});

test("topology path follows the action that the backend took", () => {
  assert.deepEqual(edgesForEvent(hit("e", 0)), ["fp_a>proxy", "proxy>api_key", "api_key>tarpit"]);
  assert.equal(edgesForEvent(hit("e", 0, { action_taken: "HARD_BLOCK" })).at(-1), "api_key>block");
  assert.equal(edgesForEvent(hit("e", 0, { action_taken: "MONITOR" })).length, 2);
});

test("a tarpit turn animates only follow-up requests, not the trap hit itself or a reply", () => {
  const turn = (role: "attacker" | "tarpit", content: string) => ({ at: iso(1), role, content, source: null });
  const events = [hit("evt_1", 1, { request: { method: "POST", path: "/x", query: "a=1", body_excerpt: "b" } })];
  const path = (turns: TarpitTranscript["turns"]) => edgesForTranscript(transcript("t", { turns }), events);
  assert.deepEqual(path([turn("attacker", "POST /x?a=1\n\nb")]), []);
  assert.deepEqual(path([turn("attacker", "GET /next")]), ["fp_a>proxy", "proxy>tarpit"]);
  assert.deepEqual(path([turn("attacker", "GET /next"), turn("tarpit", "{}")]), []);
  assert.deepEqual(path([]), []);
});

test("recent attackers include manually contained fingerprints with no hit", () => {
  const manual = { ...policy("fp_m", "TARPIT"), created_at: iso(50) };
  const list = recentAttackers([hit("evt_2", 2), hit("evt_1", 1)], { fp_m: manual }, 6);
  assert.deepEqual(list.map((a) => [a.fingerprintId, a.ip, a.hits]), [["fp_m", null, 0], ["fp_a", "10.0.0.1", 2]]);
  assert.equal(recentAttackers([hit("evt_2", 2)], { fp_m: manual }, 1).length, 1);
});

test("display text drops control and bidirectional characters", () => {
  assert.equal(displayText("a\u202eb\u0000c\u200bd\n"), "abcd\n");
});
