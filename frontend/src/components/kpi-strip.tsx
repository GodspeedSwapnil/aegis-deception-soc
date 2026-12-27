import type { ReactNode } from "react";
import type { Kpis } from "@/lib/state";

function Kpi({ label, value, detail }: { label: string; value: ReactNode; detail: string }) {
  return (
    <div className="flex items-center gap-4 border-line xl:border-l xl:px-5 xl:first:border-l-0 xl:first:pl-0">
      <dd className="order-1 text-4xl font-semibold tabular-nums">{value}</dd>
      <dt className="order-2 text-base leading-tight font-medium">
        {label}
        <span className="block text-sm font-normal text-mist">{detail}</span>
      </dt>
    </div>
  );
}

export function KpiStrip({ kpis }: { kpis: Kpis }) {
  const latency = kpis.latencyMs;
  return (
    <dl className="grid gap-y-3 sm:grid-cols-2 xl:grid-cols-4">
      <Kpi
        label="Trap hits"
        value={`${kpis.hits}${kpis.hitsCapped ? "+" : ""}`}
        detail={kpis.hitsCapped ? "Backend keeps the latest 500" : "Since the backend started"}
      />
      <Kpi
        label="Attackers contained"
        value={kpis.tarpitted + kpis.blocked}
        detail={`${kpis.tarpitted} in tarpit, ${kpis.blocked} blocked`}
      />
      <Kpi
        label="Latest detection"
        value={latency === null ? "–" : <>{latency.toFixed(2)}<span className="text-xl"> ms</span></>}
        detail={latency === null ? "No trap hit yet" : "Budget is 30 ms"}
      />
      <Kpi label="Active honey traps" value={kpis.activeTraps} detail={`${kpis.trapTypes} of 4 trap types`} />
    </dl>
  );
}
