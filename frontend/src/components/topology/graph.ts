import type { Edge, Node } from "@xyflow/react";
import {
  TRAP_TYPES, edgeId, modeOf, type AttackerView, type Policies,
} from "@/lib/state";
import type { ContainmentMode, HoneyToken, TrapHitEvent } from "@/lib/types";
import { TRAP_LABEL } from "../ui/format";

export type AttackerNode = Node<
  { attacker: AttackerView; mode: ContainmentMode; chosen: boolean; onSelect: (id: string) => void },
  "attacker"
>;
export type StationNode = Node<
  { title: string; detail: string; tone: "plain" | "trap" | "tarpit" | "block"; lit: boolean; big?: boolean },
  "station"
>;
export type FlowNode = AttackerNode | StationNode;

export interface GraphInput {
  attackers: AttackerView[];
  events: TrapHitEvent[];
  policies: Policies;
  traps: HoneyToken[];
  pulses: Record<string, number>;
  selected: string | null;
  onSelect: (id: string) => void;
}

const COLUMN = { attacker: 0, proxy: 400, trap: 740, outcome: 1130 };
const ROW = 78;
const MIDDLE = 230;

export function buildNodes({ attackers, events, policies, traps, pulses, selected, onSelect }: GraphInput): FlowNode[] {
  const lit = (id: string) =>
    Object.keys(pulses).some((edge) => edge.startsWith(`${id}>`) || edge.endsWith(`>${id}`));
  const station = (id: string, x: number, y: number, data: Omit<StationNode["data"], "lit">): StationNode => ({
    id, type: "station", position: { x, y }, data: { ...data, lit: lit(id) },
  });
  const contained = (mode: ContainmentMode) => {
    const count = Object.values(policies).filter((policy) => policy.mode === mode).length;
    return `${count} ${count === 1 ? "attacker" : "attackers"} held`;
  };

  // Sorted by ID, so that attackers keep their place when a new hit arrives.
  const shown = [...attackers].sort((a, b) => a.fingerprintId.localeCompare(b.fingerprintId));
  const top = MIDDLE - (Math.max(shown.length, 1) * ROW) / 2;
  const sources: FlowNode[] = shown.map((attacker, index) => ({
    id: attacker.fingerprintId,
    type: "attacker",
    position: { x: COLUMN.attacker, y: top + index * ROW },
    data: {
      attacker,
      mode: modeOf(policies, attacker.fingerprintId),
      chosen: attacker.fingerprintId === selected,
      onSelect,
    },
  }));
  if (!sources.length) {
    sources.push(station("nobody", COLUMN.attacker, top, {
      title: "No attackers yet", detail: "Waiting for a trap hit", tone: "plain",
    }));
  }

  return [
    ...sources,
    station("proxy", COLUMN.proxy, MIDDLE - 60, {
      title: "Aegis proxy", detail: "Inspects every request", tone: "plain", big: true,
    }),
    station("novapay", COLUMN.trap, 0, {
      title: "NovaPay", detail: "Real app, clean traffic", tone: "plain",
    }),
    ...TRAP_TYPES.map((type, index) => {
      const active = traps.filter((trap) => trap.active && trap.type === type).length;
      const hits = events.filter((event) => event.trap_type === type).length;
      return station(type, COLUMN.trap, 104 + index * ROW, {
        title: TRAP_LABEL[type], detail: `${active} active, ${hits} ${hits === 1 ? "hit" : "hits"}`, tone: "trap",
      });
    }),
    station("block", COLUMN.outcome, 120, {
      title: "Hard block", detail: contained("HARD_BLOCK"), tone: "block", big: true,
    }),
    station("tarpit", COLUMN.outcome, 300, {
      title: "Adaptive tarpit", detail: contained("TARPIT"), tone: "tarpit", big: true,
    }),
  ];
}

const TONE = { TARPIT: "var(--color-tarpit)", HARD_BLOCK: "var(--color-block)", MONITOR: "var(--color-mist)" };

export function buildEdges({ attackers, policies, pulses }: GraphInput): Edge[] {
  const edge = (source: string, target: string, color = "var(--color-line)", extra: Partial<Edge> = {}): Edge => {
    const id = edgeId(source, target);
    const live = id in pulses;
    return {
      id, source, target, animated: live, zIndex: live ? 1 : 0,
      style: {
        stroke: live && color === "var(--color-line)" ? "var(--color-signal)" : color,
        strokeWidth: live ? 5 : 2,
      },
      ...extra,
    };
  };
  const outcome = (source: string, target: "tarpit" | "block", extra?: Partial<Edge>) => {
    const live = edgeId(source, target) in pulses;
    return edge(source, target, live ? TONE[target === "tarpit" ? "TARPIT" : "HARD_BLOCK"] : undefined, extra);
  };

  return [
    ...(attackers.length
      ? attackers.map(({ fingerprintId }) => edge(fingerprintId, "proxy", TONE[modeOf(policies, fingerprintId)]))
      : [edge("nobody", "proxy")]),
    edge("proxy", "novapay", "var(--color-ok)"),
    ...TRAP_TYPES.flatMap((type) => [edge("proxy", type), outcome(type, "tarpit"), outcome(type, "block")]),
    // Follow-up requests of a contained attacker skip the traps, so this runs below them.
    outcome("proxy", "tarpit", { type: "smoothstep", sourceHandle: "below", targetHandle: "below" }),
  ];
}
