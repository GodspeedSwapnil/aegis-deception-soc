export interface Env {
  api?: string;
  ws?: string;
  /** Full URL of the alerts socket: the only variable that docker-compose.yml passes. */
  alertsWs?: string;
}

const trimSlash = (url: string) => url.replace(/\/+$/, "");
const swapScheme = (url: string, from: "http" | "ws", to: "http" | "ws") =>
  url.replace(new RegExp(`^${from}`), to);

export function resolveConfig({ api, ws, alertsWs }: Env): { apiBase: string; wsBase: string } {
  const legacy = alertsWs && trimSlash(alertsWs).replace(/\/ws\/(alerts|events)$/, "");
  const wsBase = trimSlash(ws || (api && swapScheme(api, "http", "ws")) || legacy || "ws://127.0.0.1:8000");
  return { apiBase: trimSlash(api || swapScheme(wsBase, "ws", "http")), wsBase };
}

// Next.js replaces these at build time, so each name must be written out in full.
export const { apiBase: API_BASE, wsBase: WS_BASE } = resolveConfig({
  api: process.env.NEXT_PUBLIC_API_BASE_URL,
  ws: process.env.NEXT_PUBLIC_WS_BASE_URL,
  alertsWs: process.env.NEXT_PUBLIC_BACKEND_WS_URL,
});
