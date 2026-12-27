"use client";

import { useState } from "react";
import { displayText, modeOf, type AttackerView, type Policies } from "@/lib/state";
import type { ContainmentMode } from "@/lib/types";
import { Countdown } from "./ui/countdown";
import { MODE_LABEL } from "./ui/format";
import { ErrorNote, Empty, Panel } from "./ui/panel";
import { useAction } from "./ui/use-action";

const MODES: ContainmentMode[] = ["MONITOR", "TARPIT", "HARD_BLOCK"];
const ACTIVE: Record<ContainmentMode, string> = {
  MONITOR: "bg-mist text-abyss",
  TARPIT: "bg-tarpit text-abyss",
  HARD_BLOCK: "bg-block text-abyss",
};
const DURATIONS = [
  { label: "No expiry", minutes: null },
  { label: "5 minutes", minutes: 5 },
  { label: "15 minutes", minutes: 15 },
  { label: "1 hour", minutes: 60 },
];

export interface ContainmentActions {
  onContain: (fingerprintId: string, mode: ContainmentMode, durationMs: number | null) => Promise<void>;
  onRelease: (fingerprintId: string) => Promise<void>;
}

interface RowProps extends ContainmentActions {
  attacker: AttackerView;
  policies: Policies;
  durationMs: number | null;
  chosen: boolean;
  onSelect: (id: string) => void;
}

function AttackerRow({ attacker, policies, durationMs, chosen, onSelect, onContain, onRelease }: RowProps) {
  const { run, pending, error } = useAction();
  const { fingerprintId, ip, hits } = attacker;
  const mode = modeOf(policies, fingerprintId);
  const policy = mode === "MONITOR" ? undefined : policies[fingerprintId];
  return (
    <li className={`border-l-4 px-3 py-2 ${chosen ? "border-signal bg-raised/60" : "border-transparent"}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button type="button" onClick={() => onSelect(fingerprintId)} className="cursor-pointer text-left">
          <span className="block font-mono text-sm">{fingerprintId}</span>
          <span className="block text-sm text-mist">
            {ip === null ? "No hit recorded" : `${displayText(ip)}, ${hits} ${hits === 1 ? "hit" : "hits"}`}
            {policy && <>, set by {policy.set_by}</>}
            {policy?.expires_at && <>, <Countdown until={policy.expires_at} /></>}
          </span>
        </button>
        <div role="group" aria-label={`Containment for ${fingerprintId}`} className="flex overflow-hidden rounded border border-line">
          {MODES.map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={option === mode}
              disabled={pending || (option === "MONITOR" && mode === "MONITOR")}
              onClick={() => run(() =>
                option === "MONITOR" ? onRelease(fingerprintId) : onContain(fingerprintId, option, durationMs))}
              className={`cursor-pointer px-2.5 py-1.5 text-sm font-semibold -outline-offset-2 disabled:cursor-default ${option === mode ? ACTIVE[option] : "bg-raised hover:bg-line"}`}
            >
              {MODE_LABEL[option]}
            </button>
          ))}
        </div>
      </div>
      {error && <p role="alert" className="mt-1 text-sm text-block">{error}</p>}
    </li>
  );
}

interface ContainmentProps extends ContainmentActions {
  attackers: AttackerView[];
  policies: Policies;
  error: string | null;
  selected: string | null;
  onSelect: (id: string) => void;
}

export function ContainmentControls({ attackers, policies, error, selected, onSelect, ...actions }: ContainmentProps) {
  const [minutes, setMinutes] = useState<number | null>(null);
  return (
    <Panel
      title="Containment"
      className="max-h-[420px] lg:max-h-none"
      actions={
        <label className="flex items-center gap-2 text-sm text-mist">
          New policies last
          <select
            value={minutes ?? ""}
            onChange={(event) => setMinutes(event.target.value ? Number(event.target.value) : null)}
            className="rounded border border-line bg-raised px-2 py-1 text-ink"
          >
            {DURATIONS.map((option) => (
              <option key={option.label} value={option.minutes ?? ""}>{option.label}</option>
            ))}
          </select>
        </label>
      }
    >
      <ErrorNote>{error}</ErrorNote>
      {attackers.length ? (
        <ul className="min-h-0 flex-1 divide-y divide-line/60 overflow-y-auto">
          {attackers.map((attacker) => (
            <AttackerRow
              key={attacker.fingerprintId}
              attacker={attacker}
              policies={policies}
              durationMs={minutes === null ? null : minutes * 60_000}
              chosen={attacker.fingerprintId === selected}
              onSelect={onSelect}
              {...actions}
            />
          ))}
        </ul>
      ) : (
        <Empty>Attackers appear here after their first trap hit.</Empty>
      )}
    </Panel>
  );
}
