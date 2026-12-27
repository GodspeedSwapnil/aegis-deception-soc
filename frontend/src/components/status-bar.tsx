import type { Health } from "@/lib/types";
import type { SocketStatus } from "@/lib/ws";
import { Button } from "./ui/button";

interface StatusBarProps {
  health: Health | null;
  healthError: string | null;
  sockets: Record<"events" | "tarpit" | "containment", SocketStatus>;
  onOpenTraps: () => void;
}

function Light({ ok, label, value }: { ok: boolean; label: string; value: string }) {
  return (
    <span className="flex items-center gap-2 whitespace-nowrap">
      <span
        aria-hidden
        className={`size-2.5 ${ok ? "rounded-full bg-ok" : "rotate-45 bg-block"}`}
      />
      <span className="text-mist">{label}</span>
      <span className="font-semibold">{value}</span>
    </span>
  );
}

export function StatusBar({ health, healthError, sockets, onOpenTraps }: StatusBarProps) {
  const states = Object.entries(sockets);
  const down = states.filter(([, status]) => status !== "open").map(([name]) => name);
  return (
    <header className="flex flex-wrap items-center gap-x-8 gap-y-2">
      <h1 className="flex items-center gap-2.5 text-2xl font-bold">
        <svg aria-hidden viewBox="0 0 24 24" className="size-7 fill-none stroke-signal stroke-2">
          <path d="M12 2 4 5v6c0 5.2 3.4 9 8 11 4.6-2 8-5.8 8-11V5z" />
          <path d="M12 7v5a2.5 2.5 0 1 0 5 0" />
        </svg>
        Aegis deception SOC
      </h1>
      <div role="status" className="flex flex-wrap items-center gap-x-6 gap-y-1 text-base">
        <Light
          ok={health?.status === "ok"}
          label="Backend"
          value={health ? health.status : healthError ? "offline" : "checking"}
        />
        {health && (
          <span className="whitespace-nowrap">
            <span className="text-mist">Event bus </span>
            <span className="font-semibold">{health.bus_mode}</span>
          </span>
        )}
        <Light
          ok={!down.length}
          label="Live feeds"
          value={down.length ? `reconnecting: ${down.join(", ")}` : `${states.length} of ${states.length}`}
        />
      </div>
      <Button className="ml-auto text-base" onClick={onOpenTraps}>
        Manage honey traps
      </Button>
      {healthError && <p role="alert" className="w-full text-base text-block">{healthError}</p>}
    </header>
  );
}
