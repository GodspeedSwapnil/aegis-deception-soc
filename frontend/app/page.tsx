import type { ContainmentMode } from "@shared/index";
import TrapMap from "./trap-map";

const mode: ContainmentMode = "MONITOR";

export default function Page() {
  return (
    <main className="flex h-screen flex-col gap-4 p-4">
      <h1 className="text-xl font-semibold">
        Aegis SOC <span className="text-sm text-slate-400">{mode}</span>
      </h1>
      <div className="flex-1 rounded-lg border border-slate-800">
        <TrapMap />
      </div>
    </main>
  );
}
