import { API_BASE } from "./config.ts";
import type {
  ContainmentPolicy, Health, HoneyToken, IncidentDossier, IncidentSummary, MintTrapInput,
  ReportFormat, SetPolicyInput, TarpitTranscript, TrapHitEvent,
} from "./types.ts";

const TIMEOUT_MS = 10_000;

export class ApiError extends Error {
  readonly status: number; // 0: no response

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** FastAPI sends `detail` as text, or as a list of validation errors. */
export function errorMessage(status: number, body: unknown): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && typeof detail[0]?.msg === "string") {
    return detail.map((error) => String(error.msg).replace(/^Value error, /, "")).join(". ");
  }
  return `The backend returned HTTP ${status}`;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(API_BASE + path, {
      cache: "no-store",
      signal: AbortSignal.timeout(TIMEOUT_MS),
      ...init,
    });
  } catch {
    // The browser gives the same error for a stopped server and for a refused origin.
    throw new ApiError(
      0,
      `No response from ${API_BASE}. Check that the backend runs and that FRONTEND_ORIGIN is ${location.origin}.`,
    );
  }
  if (!response.ok) {
    throw new ApiError(response.status, errorMessage(response.status, await response.json().catch(() => null)));
  }
  return response;
}

async function json<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const init = body === undefined
    ? { method }
    : { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  return (await request(path, init)).json() as Promise<T>;
}

const id = encodeURIComponent;

export const api = {
  health: () => json<Health>("/health"),
  events: () => json<TrapHitEvent[]>("/api/events"),
  policies: () => json<ContainmentPolicy[]>("/api/containment"),
  setPolicy: (input: SetPolicyInput) => json<ContainmentPolicy>("/api/containment", "POST", input),
  releasePolicy: (fingerprintId: string) =>
    json<ContainmentPolicy>(`/api/containment/${id(fingerprintId)}`, "DELETE"),
  transcripts: () => json<TarpitTranscript[]>("/api/tarpit/transcripts"),
  incidents: () => json<IncidentSummary[]>("/api/forensics/incidents"),
  incident: (fingerprintId: string) => json<IncidentDossier>(`/api/forensics/incidents/${id(fingerprintId)}`),
  traps: () => json<HoneyToken[]>("/api/traps"),
  mintTrap: (input: MintTrapInput) => json<HoneyToken>("/api/traps", "POST", input),
  deactivateTrap: (tokenId: string) => json<HoneyToken>(`/api/traps/${id(tokenId)}`, "DELETE"),
};

export function reportFilename(contentDisposition: string | null, fallback: string): string {
  return contentDisposition?.match(/filename="?([^";]+)"?/i)?.[1] ?? fallback;
}

/** Save the report under the name that the backend chose. */
export async function downloadReport(fingerprintId: string, format: ReportFormat): Promise<void> {
  const response = await request(`/api/forensics/incidents/${id(fingerprintId)}/report?format=${format}`);
  const fallback = `aegis-incident-${fingerprintId}.${format === "html" ? "html" : "md"}`;
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = reportFilename(response.headers.get("Content-Disposition"), fallback);
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
