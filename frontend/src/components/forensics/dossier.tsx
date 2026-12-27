"use client";

import { useState } from "react";
import type { DossierState } from "@/lib/soc-data";
import type { ContainmentMode, ReportFormat } from "@/lib/types";
import { ModeBadge } from "../ui/badge";
import { Button } from "../ui/button";
import { UNKNOWN_CLIENT, clockTime, duration } from "../ui/format";
import { Empty, ErrorNote } from "../ui/panel";
import { useAction } from "../ui/use-action";
import { MitreTable } from "./mitre-table";
import { Profile } from "./profile";
import { Timeline } from "./timeline";

const TABS = ["Attacker profile", "MITRE ATT&CK", "Kill chain", "Next steps"] as const;

interface DossierProps {
  dossier: DossierState;
  /** From the live policies: the dossier copy does not notice an expiry. */
  mode: ContainmentMode;
  onDownload: (fingerprintId: string, format: ReportFormat) => Promise<void>;
}

export function Dossier({ dossier, mode, onDownload }: DossierProps) {
  const [tab, setTab] = useState<(typeof TABS)[number]>(TABS[0]);
  const download = useAction();
  const { data, loading, missing, error } = dossier;

  if (!data) {
    if (error) return <ErrorNote>{error}</ErrorNote>;
    return (
      <Empty>
        {missing
          ? "No evidence is left for this fingerprint. The backend keeps nothing about a released policy that saw no traffic."
          : loading ? "Building the dossier…" : "Select an incident to open its dossier."}
      </Empty>
    );
  }

  const facts = [
    ["Source IP", data.attacker_ip ?? UNKNOWN_CLIENT],
    ["User agent", data.user_agent === null ? UNKNOWN_CLIENT : data.user_agent || "Not sent"],
    ["Active", `${clockTime(data.first_seen)} to ${clockTime(data.last_seen)}`],
    ["Evidence", `${data.metrics.trap_hits} trap ${data.metrics.trap_hits === 1 ? "hit" : "hits"}, ${data.metrics.tarpit_turns} tarpit turns, ${duration(data.metrics.tarpit_dwell_seconds)} held`],
  ];
  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      <ErrorNote>{error ?? download.error}</ErrorNote>
      <div className="px-4 pb-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <h3 className="font-mono text-lg">{data.fingerprint_id}</h3>
          <ModeBadge mode={mode} />
          <div className="ml-auto flex flex-wrap gap-2">
            <Button disabled={download.pending} onClick={() => download.run(() => onDownload(data.fingerprint_id, "html"))}>
              Download HTML report
            </Button>
            <Button disabled={download.pending} onClick={() => download.run(() => onDownload(data.fingerprint_id, "markdown"))}>
              Download Markdown report
            </Button>
          </div>
        </div>
        <dl className="mt-2 grid gap-x-6 gap-y-1 text-sm xl:grid-cols-2">
          {facts.map(([label, value]) => (
            <div key={label} className="flex min-w-0 gap-2">
              <dt className="shrink-0 text-mist">{label}</dt>
              <dd className="truncate" title={value}>{value}</dd>
            </div>
          ))}
        </dl>
        {!data.evidence_complete && (
          <p className="mt-1 text-sm text-mist">A memory limit was reached, so older evidence may be missing.</p>
        )}
      </div>
      <div role="tablist" aria-label="Dossier sections" className="flex flex-wrap gap-x-1 border-b border-line px-4">
        {TABS.map((name) => (
          <button
            key={name}
            type="button"
            role="tab"
            aria-selected={name === tab}
            onClick={() => setTab(name)}
            className={`cursor-pointer border-b-2 px-3 py-1.5 font-medium -outline-offset-2 ${name === tab ? "border-signal" : "border-transparent text-mist hover:text-ink"}`}
          >
            {name}
          </button>
        ))}
      </div>
      <div role="tabpanel" aria-label={tab} tabIndex={0} className="min-h-0 flex-1 overflow-y-auto p-4 -outline-offset-2">
        {tab === "Attacker profile" && <Profile behavior={data.behavior} />}
        {tab === "MITRE ATT&CK" && <MitreTable techniques={data.mitre_techniques} />}
        {tab === "Kill chain" && <Timeline entries={data.timeline} omitted={data.timeline_omitted} />}
        {tab === "Next steps" && (
          <ul className="list-disc space-y-2 pl-5">
            {data.recommended_actions.map((action) => <li key={action}>{action}</li>)}
          </ul>
        )}
      </div>
    </div>
  );
}
