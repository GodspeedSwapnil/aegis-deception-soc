/** Shared contracts, plus API types that exist only in the backend (see /openapi.json). */
import type { ContainmentMode, PolicySetter, TrapType } from "@shared/index";

export type {
  ContainmentMode, ContainmentPolicy, HoneyToken, PolicySetter, TarpitTranscript, TarpitTurn,
  TrapHitEvent, TrapType,
} from "@shared/index";

/** GET /health */
export interface Health {
  status: string;
  service: string;
  redis: "up" | "down";
  bus_mode: "redis" | "memory";
}

/** POST /api/traps */
export interface MintTrapInput {
  type: TrapType;
  label: string;
  placement: string;
  /** Omit it and the backend generates a value. */
  value?: string;
}

/** POST /api/containment */
export interface SetPolicyInput {
  fingerprint_id: string;
  mode: ContainmentMode;
  reason: string;
  expires_at: string | null;
}

// backend/app/ml.py
export interface BehaviorProfile {
  archetype: string;
  confidence: number;
  anomaly_score: number;
  top_signals: string[];
}

// backend/app/forensics.py
export type EntryKind =
  | "trap_hit" | "containment" | "tarpit_opened" | "attacker_request" | "tarpit_reply" | "tarpit_closed";

export interface TimelineEntry {
  at: string;
  kind: EntryKind;
  summary: string;
  excerpt: string;
  trap_type: TrapType | null;
  threat_score: number | null;
}

export interface IncidentContainment {
  mode: ContainmentMode;
  set_by: PolicySetter | null;
  reason: string | null;
  since: string | null;
  expires_at: string | null;
}

export interface IncidentMetrics {
  trap_hits: number;
  trap_types: TrapType[];
  peak_threat_score: number;
  tarpit_turns: number;
  tarpit_dwell_seconds: number;
  transcript_status: "active" | "closed" | null;
}

export interface IncidentSummary {
  fingerprint_id: string;
  /** Null when no trap hit is in memory, for example after a manual tarpit. */
  attacker_ip: string | null;
  user_agent: string | null;
  containment: IncidentContainment;
  first_seen: string;
  last_seen: string;
  metrics: IncidentMetrics;
}

export interface Technique {
  id: string;
  tactic: string;
  name: string;
  explanation: string;
}

export interface IncidentDossier extends IncidentSummary {
  generated_at: string;
  evidence_complete: boolean;
  behavior: BehaviorProfile;
  mitre_techniques: Technique[];
  timeline: TimelineEntry[];
  timeline_omitted: number;
  recommended_actions: string[];
}

export type ReportFormat = "html" | "markdown";
