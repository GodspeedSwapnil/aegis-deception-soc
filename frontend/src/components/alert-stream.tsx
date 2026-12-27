import { displayText } from "@/lib/state";
import type { TrapHitEvent } from "@/lib/types";
import { ModeBadge } from "./ui/badge";
import { TRAP_LABEL, clockTime } from "./ui/format";
import { Empty, ErrorNote, Panel } from "./ui/panel";

const SHOWN = 100;

interface AlertStreamProps {
  events: TrapHitEvent[];
  error: string | null;
  selected: string | null;
  onSelect: (fingerprintId: string) => void;
}

export function AlertStream({ events, error, selected, onSelect }: AlertStreamProps) {
  return (
    <Panel
      title="Live alerts"
      className="max-h-[480px] lg:max-h-none"
      actions={events.length > SHOWN && <span className="text-sm text-mist">Newest {SHOWN} of {events.length}</span>}
    >
      <ErrorNote>{error}</ErrorNote>
      {events.length ? (
        <ol className="min-h-0 flex-1 divide-y divide-line/60 overflow-y-auto">
          {events.slice(0, SHOWN).map((event) => {
            const chosen = event.attacker.fingerprint_id === selected;
            return (
              <li key={event.id} className="arrival">
                <button
                  type="button"
                  onClick={() => onSelect(event.attacker.fingerprint_id)}
                  className={`grid w-full cursor-pointer grid-cols-[3rem_minmax(0,1fr)_auto] items-center gap-x-2 border-l-4 px-3 py-2 text-left -outline-offset-2 hover:bg-raised ${chosen ? "border-signal" : "border-transparent"}`}
                >
                  <span className="text-2xl font-semibold tabular-nums" title="Threat score of 100">
                    {event.threat_score}
                  </span>
                  <span className="min-w-0">
                    <span className="block font-medium">{TRAP_LABEL[event.trap_type]}</span>
                    <span className="block truncate font-mono text-sm text-mist">
                      {displayText(`${event.request.method} ${event.request.path}`)}
                    </span>
                  </span>
                  <span className="text-right">
                    <ModeBadge mode={event.action_taken} />
                    <time dateTime={event.occurred_at} className="mt-1 block text-sm text-mist tabular-nums">
                      {clockTime(event.occurred_at)}
                    </time>
                  </span>
                </button>
              </li>
            );
          })}
        </ol>
      ) : (
        <Empty>No trap hits. Normal traffic never raises an alert.</Empty>
      )}
    </Panel>
  );
}
