"use client";

import { Handle, Position, type NodeProps } from "@xyflow/react";
import { displayText } from "@/lib/state";
import { ModeBadge } from "../ui/badge";
import type { AttackerNode, StationNode } from "./graph";

const HANDLE = "!size-0 !min-h-0 !min-w-0 !border-0 !bg-transparent";

export function AttackerCard({ data: { attacker, mode, chosen, onSelect } }: NodeProps<AttackerNode>) {
  return (
    <button
      type="button"
      onClick={() => onSelect(attacker.fingerprintId)}
      aria-pressed={chosen}
      className={`w-76 cursor-pointer rounded border-2 bg-raised px-3 py-1 text-left ${chosen ? "border-signal" : "border-line"}`}
    >
      <span className="block font-mono text-base">{attacker.fingerprintId}</span>
      <span className="flex items-center justify-between gap-2 text-base text-mist">
        <span className="truncate">
          {attacker.ip === null ? "No hit" : `${displayText(attacker.ip)}, ${attacker.hits} ${attacker.hits === 1 ? "hit" : "hits"}`}
        </span>
        <ModeBadge mode={mode} />
      </span>
      <Handle type="source" position={Position.Right} className={HANDLE} />
    </button>
  );
}

const TONE = {
  plain: "border-line",
  trap: "border-dashed border-mist",
  tarpit: "border-tarpit",
  block: "border-block",
};

export function Station({ data: { title, detail, tone, lit, big } }: NodeProps<StationNode>) {
  return (
    <div
      className={`rounded border-2 bg-raised px-4 transition-shadow ${big ? "flex h-30 w-60 flex-col justify-center" : "w-64 py-1.5"} ${TONE[tone]} ${lit ? "shadow-[0_0_0_4px_var(--color-signal)]" : ""}`}
    >
      <Handle type="target" position={Position.Left} className={HANDLE} />
      <Handle type="target" id="below" position={Position.Bottom} className={HANDLE} />
      <p className={`font-semibold ${big ? "text-2xl" : "text-lg leading-6"}`}>{title}</p>
      <p className="text-base text-mist">{detail}</p>
      <Handle type="source" position={Position.Right} className={HANDLE} />
      <Handle type="source" id="below" position={Position.Bottom} className={HANDLE} />
    </div>
  );
}
