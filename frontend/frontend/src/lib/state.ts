/** Pure state logic: no React, no network. */
import type {
  ContainmentMode, ContainmentPolicy, HoneyToken, TarpitTranscript, TrapHitEvent, TrapType,
} from "./types.ts";

export const MAX_EVENTS = 500; // RECENT_EVENTS in backend/app/main.py
const MAX_TRANSCRIPTS = 200;
const MAX_ATTACKER_CHARS = 4096;

export type Policies = Record<string, ContainmentPolicy>;

const time = (iso: string) => Date.parse(iso);

export function addEvent(events: TrapHitEvent[], event: TrapHitEvent): TrapHitEvent[] {
  if (events.some((known) => known.id === event.id)) return events;
  const older = events.findIndex((known) => time(known.occurred_at) <= time(event.occurred_at));
  const at = older < 0 ? events.length : older;
  return [...events.slice(0, at), event, ...events.slice(at)].slice(0, MAX_EVENTS);
}

/** The backend announces a release as a MONITOR policy. */
export function setPolicy(policies: Policies, policy: ContainmentPolicy): Policies {
  const previous = policies[policy.fingerprint_id];
  if (previous && (previous.id === policy.id || time(previous.created_at) > time(policy.created_at))) return policies;
  const { [policy.fingerprint_id]: _, ...others } = policies;
  return policy.mode === "MONITOR" ? others : { ...others, [policy.fingerprint_id]: policy };
}

export const policiesByFingerprint = (list: ContainmentPolicy[]): Policies => list.reduce(setPolicy, {});

const isLive = (policy: ContainmentPolicy, now: number) =>
  policy.expires_at === null || time(policy.expires_at) > now;

export function activePolicies(policies: Policies, now: number): Policies {
  return Object.fromEntries(Object.entries(policies).filter(([, policy]) => isLive(policy, now)));
}

export function nextExpiry(policies: Policies): number | null {
  const times = Object.values(policies).flatMap((p) => (p.expires_at ? [time(p.expires_at)] : []));
  return times.length ? Math.min(...times) : null;
}

export function modeOf(policies: Policies, fingerprintId: string, now = Date.now()): ContainmentMode {
  const policy = policies[fingerprintId];
  return policy && isLive(policy, now) ? policy.mode : "MONITOR";
}

export function addTranscript(list: TarpitTranscript[], next: TarpitTranscript): TarpitTranscript[] {
  const previous = list.find(t => t.id === next.id);
  if (previous && ((previous.ended_at && !next.ended_at) ||
      time(previous.turns.at(-1)?.at ?? previous.started_at) > time(next.turns.at(-1)?.at ?? next.started_at))) return list;
  return [next, ...list.filter((known) => known.id !== next.id)]
    .sort((a, b) => time(b.started_at) - time(a.started_at))
    .slice(0, MAX_TRANSCRIPTS);
}

export type TranscriptOrigin =
  | { kind: "hit"; event: TrapHitEvent }
  | { kind: "hit_unloaded" | "manual" | "unknown" };

/** A transcript's event_id is `evt_...`, or `pol_...` for a manual tarpit with no recorded hit. */
export function transcriptOrigin(transcript: TarpitTranscript, events: TrapHitEvent[]): TranscriptOrigin {
  const event = events.find((known) => known.id === transcript.event_id);
  if (event) return { kind: "hit", event };
  if (transcript.event_id.startsWith("evt_")) return { kind: "hit_unloaded" };
  return { kind: transcript.event_id.startsWith("pol_") ? "manual" : "unknown" };
}

export function kpis(events: TrapHitEvent[], policies: Policies, traps: HoneyToken[]) {
  const modes = Object.values(policies).map((policy) => policy.mode);
  const active = traps.filter((trap) => trap.active);
  return {
    hits: events.length,
    hitsCapped: events.length >= MAX_EVENTS,
    tarpitted: modes.filter((mode) => mode === "TARPIT").length,
    blocked: modes.filter((mode) => mode === "HARD_BLOCK").length,
    latencyMs: events[0]?.detection_latency_ms ?? null,
    activeTraps: active.length,
    trapTypes: new Set(active.map((trap) => trap.type)).size,
  };
}
export type Kpis = ReturnType<typeof kpis>;

export interface AttackerView {
  fingerprintId: string;
  ip: string | null;
  hits: number;
  lastSeen: number;
}

export function recentAttackers(events: TrapHitEvent[], policies: Policies, limit: number): AttackerView[] {
  const found = new Map<string, AttackerView>();
  for (const event of events) {
    const { fingerprint_id: fingerprintId, ip } = event.attacker;
    const known = found.get(fingerprintId);
    if (known) known.hits++;
    else found.set(fingerprintId, { fingerprintId, ip, hits: 1, lastSeen: time(event.occurred_at) });
  }
  for (const { fingerprint_id: fingerprintId, created_at } of Object.values(policies)) {
    const known = found.get(fingerprintId);
    if (known) known.lastSeen = Math.max(known.lastSeen, time(created_at));
    else found.set(fingerprintId, { fingerprintId, ip: null, hits: 0, lastSeen: time(created_at) });
  }
  return [...found.values()].sort((a, b) => b.lastSeen - a.lastSeen).slice(0, limit);
}

// Topology edge IDs are "source>target".
export const TRAP_TYPES: TrapType[] = ["decoy_endpoint", "breadcrumb_file", "api_key", "canary_record"];
export const edgeId = (source: string, target: string) => `${source}>${target}`;

export function edgesForEvent({ attacker, trap_type, action_taken }: TrapHitEvent): string[] {
  const path = [edgeId(attacker.fingerprint_id, "proxy"), edgeId("proxy", trap_type)];
  if (action_taken === "TARPIT") path.push(edgeId(trap_type, "tarpit"));
  if (action_taken === "HARD_BLOCK") path.push(edgeId(trap_type, "block"));
  return path;
}

/** Text of a request as the tarpit records it (_describe in backend/app/tarpit.py). */
export function requestLine({ method, path, query, body_excerpt }: TrapHitEvent["request"]): string {
  return `${method} ${path}${query && `?${query}`}${body_excerpt && `\n\n${body_excerpt}`}`;
}

/** Path of a follow-up request that went straight to the tarpit. A trap hit has its own path. */
export function edgesForTranscript({ fingerprint_id, turns }: TarpitTranscript, events: TrapHitEvent[]): string[] {
  const last = turns.at(-1);
  if (last?.role !== "attacker") return [];
  const hit = events.find((event) => event.attacker.fingerprint_id === fingerprint_id);
  if (hit && requestLine(hit.request).slice(0, MAX_ATTACKER_CHARS) === last.content) return [];
  return [edgeId(fingerprint_id, "proxy"), edgeId("proxy", "tarpit")];
}

// Same set as UNSAFE_CHARS in backend/app/forensics.py. Raw events are not cleaned there.
const UNSAFE =
  /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g;

/** Attacker text without characters that hide or reorder what the analyst reads. */
export const displayText = (text: string) => text.replace(UNSAFE, "");
