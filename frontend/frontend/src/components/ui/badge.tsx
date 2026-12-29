import type { ContainmentMode } from "@/lib/types";
import { MODE_LABEL } from "./format";

const TONE: Record<ContainmentMode, string> = {
  MONITOR: "border-mist/50 text-mist",
  TARPIT: "border-tarpit bg-tarpit/15 text-tarpit",
  HARD_BLOCK: "border-block bg-block/15 text-block",
};

export function ModeBadge({ mode }: { mode: ContainmentMode }) {
  return (
    <span className={`rounded border px-2 py-0.5 text-sm font-semibold whitespace-nowrap ${TONE[mode]}`}>
      {MODE_LABEL[mode]}
    </span>
  );
}
