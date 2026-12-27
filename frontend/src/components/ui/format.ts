import type { ContainmentMode, TrapType } from "@/lib/types";

export const TRAP_LABEL: Record<TrapType, string> = {
  api_key: "Honey API key",
  decoy_endpoint: "Decoy endpoint",
  canary_record: "Canary record",
  breadcrumb_file: "Breadcrumb file",
};

export const MODE_LABEL: Record<ContainmentMode, string> = {
  MONITOR: "Monitor",
  TARPIT: "Tarpit",
  HARD_BLOCK: "Hard block",
};

export const UNKNOWN_CLIENT = "Unknown (no trap hit recorded)";

export const clockTime = (iso: string) => new Date(iso).toLocaleTimeString("en-GB");

export function duration(seconds: number): string {
  const total = Math.max(0, Math.ceil(seconds));
  const pad = (value: number) => String(value).padStart(2, "0");
  const hours = Math.floor(total / 3600);
  const rest = `${pad(Math.floor(total / 60) % 60)}:${pad(total % 60)}`;
  return hours ? `${hours}:${rest}` : rest;
}
