import type { DossierState, StaleReason } from "@/lib/soc-data";
import { modeOf, type Policies } from "@/lib/state";
import type { IncidentSummary, ReportFormat } from "@/lib/types";
import { ModeBadge } from "../ui/badge";
import { Button } from "../ui/button";
import { Empty, ErrorNote, Panel } from "../ui/panel";
import { Dossier } from "./dossier";

const STALE: Record<StaleReason, string> = {
  reconnect: "May be out of date after a reconnect",
  tarpit: "New tarpit activity since this loaded",
};

interface ForensicsProps {
  incidents: IncidentSummary[] | null;
  error: string | null;
  stale: StaleReason | null;
  dossier: DossierState;
  policies: Policies;
  selected: string | null;
  onSelect: (fingerprintId: string) => void;
  onRefresh: () => void;
  onDownload: (fingerprintId: string, format: ReportFormat) => Promise<void>;
}

export function Forensics(props: ForensicsProps) {
  const { incidents, error, stale, dossier, policies, selected, onSelect, onRefresh, onDownload } = props;
  return (
    <Panel
      title="Incident forensics"
      className="lg:h-auto"
      actions={
        <div className="flex items-center gap-3 text-sm">
          {stale && <span role="status" className="text-mist">{STALE[stale]}</span>}
          <Button onClick={onRefresh}>Refresh</Button>
        </div>
      }
    >
      <ErrorNote>{error}</ErrorNote>
      {incidents?.length ? (
        <div className="flex min-h-0 flex-1 flex-col md:flex-row">
          <ul className="max-h-48 shrink-0 divide-y divide-line/60 overflow-y-auto border-line md:max-h-none md:w-60 md:border-r">
            {incidents.map(({ fingerprint_id: id, metrics }) => (
              <li key={id}>
                <button
                  type="button"
                  aria-pressed={id === selected}
                  onClick={() => onSelect(id)}
                  className={`w-full cursor-pointer border-l-4 px-3 py-2 text-left -outline-offset-2 hover:bg-raised ${id === selected ? "border-signal bg-raised/60" : "border-transparent"}`}
                >
                  <span className="block font-mono text-sm">{id}</span>
                  <span className="mt-1 flex items-center justify-between text-sm text-mist">
                    Peak score {metrics.peak_threat_score}
                    <ModeBadge mode={modeOf(policies, id)} />
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <div className="flex h-[480px] min-h-0 min-w-0 flex-1 flex-col pt-2 md:h-auto">
            <Dossier key={selected} dossier={dossier} mode={modeOf(policies, selected ?? "")} onDownload={onDownload} />
          </div>
        </div>
      ) : (
        !error && <Empty>{incidents ? "No incidents. Each attacker gets a dossier after a trap hit or a manual policy." : "Loading incidents…"}</Empty>
      )}
    </Panel>
  );
}
