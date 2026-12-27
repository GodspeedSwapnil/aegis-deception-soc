"use client";

/** The only component that reads live data. Every panel below gets plain props. */
import { useMemo, useState } from "react";
import { useSoc } from "@/lib/soc-data";
import { kpis, modeOf, recentAttackers } from "@/lib/state";
import { AlertStream } from "./alert-stream";
import { ContainmentControls } from "./containment-controls";
import { Forensics } from "./forensics/forensics";
import { KpiStrip } from "./kpi-strip";
import { StatusBar } from "./status-bar";
import { TarpitViewer } from "./tarpit-viewer";
import { Topology } from "./topology/topology";
import { TrapRegistry } from "./trap-registry";

const ON_MAP = 6;
const IN_LIST = 50;

export default function Dashboard() {
  const soc = useSoc();
  const [trapsOpen, setTrapsOpen] = useState(false);
  const { events, policies, traps, selected, select } = soc;
  const attackers = useMemo(() => recentAttackers(events, policies, IN_LIST), [events, policies]);
  const onMap = useMemo(() => attackers.slice(0, ON_MAP), [attackers]);

  return (
    <main className="flex min-h-screen flex-col gap-4 p-4 lg:h-screen lg:min-h-[960px]">
      <StatusBar
        health={soc.health}
        healthError={soc.healthError}
        sockets={soc.sockets}
        onOpenTraps={() => setTrapsOpen(true)}
      />
      <KpiStrip kpis={kpis(events, policies, traps)} />

      <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,29rem)] lg:grid-rows-[minmax(0,11fr)_minmax(0,10fr)]">
        <Topology
          attackers={onMap}
          events={events}
          policies={policies}
          traps={traps}
          pulses={soc.pulses}
          selected={selected}
          onSelect={select}
        />
        <div className="grid min-h-0 gap-4 lg:grid-rows-[minmax(0,2fr)_minmax(0,3fr)]">
          <ContainmentControls
            attackers={attackers}
            policies={policies}
            error={soc.policiesError}
            selected={selected}
            onSelect={select}
            onContain={soc.contain}
            onRelease={soc.release}
          />
          <AlertStream events={events} error={soc.eventsError} selected={selected} onSelect={select} />
        </div>
        <div className="grid min-h-0 gap-4 lg:col-span-2 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <TarpitViewer
            transcripts={soc.transcripts}
            events={events}
            error={soc.transcriptsError}
            selected={selected}
            mode={modeOf(policies, selected ?? "")}
          />
          <Forensics
            incidents={soc.incidents}
            error={soc.incidentsError}
            stale={soc.forensicsStale}
            dossier={soc.dossier}
            policies={policies}
            selected={selected}
            onSelect={select}
            onRefresh={soc.refreshForensics}
            onDownload={soc.downloadReport}
          />
        </div>
      </div>

      <TrapRegistry
        open={trapsOpen}
        traps={traps}
        error={soc.trapsError}
        onClose={() => setTrapsOpen(false)}
        onMint={soc.mintTrap}
        onDeactivate={soc.deactivateTrap}
      />
    </main>
  );
}
