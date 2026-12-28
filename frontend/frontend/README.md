# Aegis Deception SOC · frontend

This directory replaces the test frontend in the team's Aegis monorepo. It uses the existing package manifest, lockfile, shared TypeScript contracts, backend APIs and Docker configuration.

## Pixel theme

The default style is **Pixel** with the Ultraviolet palette. Switch to **Classic** under **Settings → Interface style** to restore the original line icons. Both styles work with all six color palettes. Changes are saved in this browser. Settings → Motion → Off disables the moving effects.

Pixel uses the local Aegis Pixel display font for headings and numbers. Body text and evidence use the existing readable fonts. The small interface glyphs are in `src/console/pixels.ts`, the color sprites are in `src/console/sprites.ts`, and the desktop and phone map layouts are in `src/console/pixel-map.tsx`. Both styles use the same live data, controls and PDF exporter.

## Install

1. Save any uncommitted work in your existing frontend.
2. Move the old `frontend/` aside, then put this complete `frontend/` directory at the repository root next to `shared/` and `backend/`. Merging folders can leave obsolete components in the TypeScript build.
3. From the repository root, start the stack with the team's existing Docker setup.

```sh
docker compose up --build
```

Open [http://localhost:3000](http://localhost:3000). Keep the localhost hostname consistent with the backend's allowed origin. Build once while dependencies are reachable. Keep the demo on loopback.

If the team already has the backend running on port 8000, use Node 24 and run the following from the repository root.

```sh
cd frontend
npm ci
npm test
npm run typecheck
npm run build
npm start
```

Use `npm run dev` during development. The existing Docker build passes `NEXT_PUBLIC_BACKEND_WS_URL`. A separate setup can supply `NEXT_PUBLIC_API_BASE_URL` and `NEXT_PUBLIC_WS_BASE_URL` before building. The client defaults to the loopback backend on port 8000. The events socket uses the backend's `/ws/events` alias for `/ws/alerts`.

## Try the demo

The Next app starts in **Live** mode. Changes in that workspace affect the connected backend. Select **Settings → Enter rehearsal** for sample incidents. The separate offline preview opens directly in rehearsal, with a built-in map and no connection to the team stack. **Topology → Arrange** uses React Flow and is available in the Next app.

1. In rehearsal, choose a source on the map or an alert. Show the trigger, model signals and observed response time.
2. Open **Transcript** to see where each reply came from. **Timeline → Replay** steps through the retained snapshot without sending requests. Speed controls change the time between steps.
3. Select **Hard block**, then **Release**. The source returns to monitoring. Choose a duration before **Tarpit** to demonstrate expiry. Rehearsal changes stay in memory and reset when you leave.
4. Select **Download PDF**. The browser produces a searchable A4 file from a fresh dossier. Rehearsal PDFs carry a sample marker on every page.
5. Open **Intelligence** to explore hit frequency by interval. **Analyze profiles** requests up to eight recent dossiers sequentially. Use **Honey traps** to mint or deactivate entries. Placement is a registry description. Your team still places the decoy in the application.
6. Press **P** for presentation. On the live feed, the view follows new alerts unless you pin a source or disable following in Settings.

| Key | Action |
| --- | --- |
| Ctrl / Command + K | Search pages and incident sources |
| 1 through 7 | Navigate |
| Comma | Settings |
| P | Toggle presentation |
| Escape | Close a dialog or exit presentation |

Settings store the analyst display name, theme, motion, density, grid, clock and presentation preferences in the current browser. The analyst label is cosmetic. Change the default palette in `src/console/model.ts` or customize the workspace in Settings.

## Evidence and live behavior

- The system badge shows health and the three WebSocket connections. Opening it gives a manual resync. A gap in a live stream disables response actions until reconnection. Health is checked every five seconds. Forensic requests are coalesced after relevant activity.
- The map displays recent fingerprints and the routes the proxy can take. The NovaPay route is static because normal requests have no telemetry feed. Detection latency is measured inside the proxy. It excludes end-to-end network and rendering time.
- The backend retains a bounded event history and current policy state in memory. A restart may clear evidence. Export the dossier before stopping the stack. The PDF identifies incomplete evidence, the current policy and omitted entries. PDF times are UTC. Dashboard times use the local clock.
- Export reads the backend's masked dossier. The report writer in `src/lib/pdf.ts` encodes evidence as text. Characters outside the built-in font's supported range appear as explicit Unicode escapes. Live transcripts and the trap registry can display bait values, so use the rehearsal view when projecting sensitive screens.
- Confidence describes model fit to synthetic training profiles. A trap hit warrants investigation. Describe false-positive results using the actual measured baseline and sample size.
- Fonts, icon data and license notices are bundled locally. Rehearsal requires no CDN or AI service.

## Before the presentation

Run the build checks above on the team machine. With the live stack running, check all three feeds in System status, use a team-provided test incident, compare the source and policy in the console and downloaded PDF, and verify a disconnect and reconnect. Check the actual projector resolution and the condensed mobile menu. Keep the standalone rehearsal file available as an offline backup.
