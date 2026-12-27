import type { EntryKind, TimelineEntry } from "@/lib/types";
import { clockTime } from "../ui/format";

const DOT: Record<EntryKind, string> = {
  trap_hit: "bg-signal",
  containment: "bg-block",
  tarpit_opened: "bg-tarpit",
  tarpit_closed: "bg-tarpit",
  attacker_request: "bg-mist",
  tarpit_reply: "bg-mist",
};

export function Timeline({ entries, omitted }: { entries: TimelineEntry[]; omitted: number }) {
  return (
    <>
      {omitted > 0 && <p className="mb-2 text-sm text-mist">{omitted} older entries are left out.</p>}
      <ol className="ml-1.5 border-l-2 border-line">
        {entries.map((entry, index) => (
          <li key={index} className="relative pb-3 pl-5">
            <span aria-hidden className={`absolute top-1.5 -left-[7px] size-3 rounded-full ${DOT[entry.kind]}`} />
            <p className="flex flex-wrap gap-x-3">
              <time dateTime={entry.at} className="text-mist tabular-nums">{clockTime(entry.at)}</time>
              <span className="font-medium">{entry.summary}</span>
              {entry.threat_score !== null && <span className="text-mist">Score {entry.threat_score}</span>}
            </p>
            {entry.excerpt && (
              <p className="mt-0.5 line-clamp-3 font-mono text-sm break-all whitespace-pre-wrap text-mist">{entry.excerpt}</p>
            )}
          </li>
        ))}
      </ol>
    </>
  );
}
