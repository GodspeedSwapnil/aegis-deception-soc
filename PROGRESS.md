# PROGRESS

## Step 0: monorepo scaffold + v1 contracts
- Branch: committed `52d6b55`; current `feat/backend-proxy`. Status: partial.
- Files: `shared/schemas/`, `backend/`, `target-app/`, `frontend/`, `redteam/`, `docs/`, `docker-compose.yml`, `.env.example`.
- Passed: 5 schema tests, `next build`, `/health` on backend + target-app, frontend HTTP 200, compose YAML parses.
- Blocker: Docker + Redis not found. `docker compose up`, Dockerfiles, pub/sub untested.
- Gotchas: `@xyflow/react` 13 + TypeScript 7 (new majors). Ports bound to 127.0.0.1. Team to review v1 fields.
- Next: install Docker Desktop, run `docker compose up --build`, confirm `/health` shows `redis: up`.

## Step 1: core trap proxy + live alert engine
- Branch: `feat/backend-proxy`. Status: partial (real Redis untested).
- Files: `backend/app/` (`bus`, `traps`, `fingerprint`, `decoys`, `proxy`, `ws`, `main`, `config`), `backend/tests/`, `backend/pytest.ini`, `backend/requirements-dev.txt`.
- Passed: 109 backend + 5 schema tests. Live run without Redis: normal request 0 alerts, 4 traps gave 4 WebSocket events, detection about 0.2 ms.
- API: `/proxy/*`, `/api/traps`, `/api/events`, `/ws/events` (alias `/ws/alerts`). Seed trap values are in `backend/app/traps.py`.
- Gotchas: only requests are inspected, so Ray's canary script must send the canary ID. Scores and MITRE IDs are provisional. `/api/*` has no auth, keep it on 127.0.0.1.
- Scan limits (30 ms budget): body 1 MiB, URL-decoded body 32 KiB, first 1000 query params.
- Next: test against real Redis (`/health` shows `bus_mode: redis`), then Step 2 tarpit + containment through `TrapHandler` in `decoys.py`.

## Step 2: adaptive tarpit + containment
- Branch: `feat/backend-tarpit`. Status: partial (real Redis and a real LLM untested).
- Files: `backend/app/` (new `containment`, `tarpit`; changed `proxy`, `decoys`, `ws`, `main`, `config`), `backend/tests/` (new `test_containment`, `test_tarpit`, `test_enforcement`).
- Passed: 173 backend + 5 schema tests. Live offline run: trap hit, auto TARPIT, HARD_BLOCK, release; detection about 0.3 ms.
- API: `/api/containment` (GET, POST, DELETE `/{fingerprint_id}`), `/api/tarpit/transcripts` (`/{fingerprint_id}` = newest), `/ws/tarpit`, `/ws/containment`. Alert sockets unchanged.
- Gotchas: every seed trap scores 85+, so the first hit tarpits. Ray: use one User-Agent per script, or release between runs. A new User-Agent is a new fingerprint.
- Gotchas: policies are in memory, so a restart releases everyone. Expiry sends no WebSocket message; the UI must use `expires_at`.
- LLM is off by default. `TARPIT_*` and `AUTO_TARPIT_THRESHOLD` are not yet in `.env.example` or `docker-compose.yml`.
- Next: commit and open PR, then wire Ray's scripts and the UI to the new endpoints; test with real Redis.

## Step 2b: backend hardening (18 QA + 4 Codex findings)
- Branch: `fix/backend-hardening`. Status: partial (Docker, Compose startup, target-app image, real Redis and a real LLM untested).
- Files: new `backend/app/sanitize.py`; all other `backend/app/` modules except `decoys`; `backend/tests/`, `.env.example`, `docker-compose.yml`, `target-app/Dockerfile`, `shared/schemas/test_schemas.py`. Contracts unchanged.
- Passed: 386 backend + 6 schema tests, 0 OpenAPI warnings. Live run: redirect, 413, masking, release during a tarpit delay.
- Evasion risk: `novapay_session` or `X-Session-Id` is part of the fingerprint. A contained attacker who adds, changes or drops it (or the User-Agent) becomes a new fingerprint in MONITOR.
- Consumers: transcript `event_id` is `evt_...`, or `pol_...` for a manual TARPIT with no recorded hit. Handle both. Expiry and policy eviction send no WebSocket message.
- `detection_latency_ms` covers fingerprint, policy lookup, matching and action. It excludes body read, masking, publishing and tarpit delay. 204 traps with a 2 MiB body took about 39 ms, over the 30 ms budget.
- Stored requests are masked (passwords, tokens, API keys, PIN, CVV, card number); active honey tokens stay visible. JSON property names and query names no longer trip traps.
- Limits: body 10 MiB (413), 5000 policies (analyst containment is never evicted; 409 when full), 200 inactive traps.
- Next: commit and open PR, then test Compose and real Redis on a machine with Docker.

## Step 3: NovaPay target app
- Branch: `feat/target-app`. Status: partial (Docker image, Python 3.12 and Compose untested).
- Files: `target-app/app/` (new `db`, `auth`, `passwords`, `pages`; rewritten `main`), `target-app/tests/`, `pytest.ini`, `requirements-dev.txt`, `Dockerfile` (no longer copies `data/`).
- Demo logins (username or email / password): `a.fernandes` or `a.fernandes@novapay.example` / `Monsoon#4821`; `meridian` or `accounts@meridian-exports.example` / `Harbour#7350`; `k.iyer` or `k.iyer@novapay.example` / `Filter#2694`.
- Passed: 68 target-app + 386 backend tests. Live run through `/proxy`: 3 customers log in, browse and pay with 0 alerts; 4 traps gave 4 alerts.
- API: `/`, `/health`, `/robots.txt`, `/api/auth/{login,logout,me}`, `/api/accounts`, `/api/accounts/{id}`, `/api/transactions`, `/api/payments` (`from_account`, `to_account`, `amount`, `memo`).
- Ray: `/robots.txt` lists both decoy paths. `/api/accounts?status=dormant` without login reveals the canary ID; the alert fires when a request sends that ID. Account reads by ID are open on purpose.
- Gotchas: balances survive restarts. To reset, stop the app and delete `target-app/data/novapay.db`. `NOVAPAY_DB_PATH` overrides the path.
- Next: review and commit, then write Ray's 4 scripts against these endpoints; test the image with Docker.

## Step 4: incident forensics + ML attacker profiler
- Branch: `feat/forensics`. Status: partial (Docker image, Python 3.12 and real Redis untested).
- Files: new `backend/app/` `forensics`, `ml`, `report`; `traps` (remembers up to 1000 dropped API keys for masking); `main` (router, startup training, `Content-Disposition` exposed to CORS); `requirements.txt` (pins `scikit-learn`, `numpy`, `scipy`); `backend/tests/test_forensics.py`.
- API: `/api/forensics/incidents`, `/{fingerprint_id}`, `/{fingerprint_id}/report?format=markdown|html`. Types are in `/openapi.json`, not in `shared/schemas`.
- Passed: 445 backend + 6 schema + 68 target-app tests, 0 OpenAPI warnings. Live run: 4 attack styles classified correctly, no key or script tag in the reports.
- Timing: training about 125 ms, once per process. Importing scikit-learn adds 3-4 s to startup (14 s on the first run after install).
- Proxy median: 7 ms idle, 14 ms while worst-case reports run nonstop (max 38 ms). Detection stays under 0.3 ms. The UI should not poll the incident list in a tight loop.
- Gotchas: the model learns from synthetic data, so confidence is not real accuracy. IP and User-Agent are null for a manual tarpit with no hit. Only the current policy is known, not its history.
- Ray: `redteam/mitre_mapping.json` has empty technique lists, so `forensics.py` has its own table.
- Next: review and commit, build the image with Docker, then check the archetypes against Ray's real scripts.

## Step 5: SOC dashboard
- Branch: `feat/frontend`. Status: partial (Docker image, real Redis and a real projector untested). No packages added.
- Files: `frontend/src/lib/` (data and network: `config`, `types`, `api`, `ws`, `coalesce`, `state`, `soc-data`), `frontend/src/components/` (visuals, props only), `frontend/app/`, `frontend/tests/`, `tsconfig.json` (`@/*` is now `src/*`).
- Passed: 15 unit tests (`npm test`), `next build`, `npm run typecheck`. Headless Chrome against live NovaPay + Aegis: 4 traps, containment, expiry, reports, minting, backend restart; no console errors while the backend is up, no external requests.
- Priyanshu: restyle in `src/components/` and the theme tokens in `app/globals.css`. Only `dashboard.tsx` reads live data.
- Gotcha: open `http://localhost:3000`, not `127.0.0.1:3000`, or CORS blocks the API (`FRONTEND_ORIGIN`).
- URLs are baked in at build time: `NEXT_PUBLIC_API_BASE_URL`, `NEXT_PUBLIC_WS_BASE_URL`, else `NEXT_PUBLIC_BACKEND_WS_URL`, else `127.0.0.1:8000`. The first two are not yet in `.env.example`.
- Gotcha: tarpit turns do not reload forensics; the panel says so and offers Refresh. Clean traffic sends no event, so the NovaPay edge never animates.
- Next: review and commit, then run Ray's scripts against the dashboard and check it on the projector.

## Fix: backend import on Python 3.12
- Branch: `main` (uncommitted). Status: verified.
- Files: `backend/app/traps.py` (adds `from __future__ import annotations`).
- Cause: `TrapRegistry.list` shadowed the built-in `list` in later annotations. Python 3.14 evaluates annotations lazily, so local tests missed it.
- Passed: 445 backend tests on 3.14 and on 3.12 (in the backend image). All `backend/app` modules import on 3.12.
- Gotcha: `ContainmentEngine` and `Tarpit` also define `list`. They work now, but a later `list[...]` annotation in either class would break 3.12.
- Next: review and commit, then rerun `docker compose up --build` for the full stack.

## Step 6: red-team suite merged + full-stack Docker/Redis run
- Branch: `feat/redteam` merged into `main` (`ed882a9`). Status: verified.
- Files: `redteam/` `demo_runner.py`, `scripts/` (`customer_baseline`, `admin_decoy_demo`, `remaining_demos`), `tests/`, `mitre_mapping.json` (now filled), `requirements.txt` (`httpx`, `rich`), `README.md`.
- Run: `python -m redteam.demo_runner --scenario <name>` with `customer`, `recon`, `env`, `apikey`, `canary`, `full`, or `all`. Loopback only. If `customer` fails in `all`, the rest are skipped.
- Passed: 24 red-team + 445 backend + 68 target-app + 6 schema tests, all offline.
- Live run (reported by Swapnil): Docker Compose + Redis (`bus_mode: redis`), 6/6 scenarios PASS, 0 false positives on `customer`, detection about 0.20 ms, automatic `TARPIT` and all ML archetypes verified. Closes the Docker and Redis blockers in earlier steps.
- Gotcha: `pytest backend target-app` in one command fails at collection (`No module named 'app.db'`), because both folders have a package named `app`. Run pytest once inside each folder.
- Gotcha: `customer` needs the seeded demo password (prompt or `AEGIS_DEMO_PASSWORD`) and an idle stack.
- Next: timed stage rehearsal with Bhumi. Optional: root README and UI polish.

## Docs: root README rewrite
- Branch: `main` (uncommitted). Status: partial (not yet viewed on GitHub).
- Files: `README.md` (overview, diagrams, traps, dashboard, setup, API, tests, limits, team).
- Passed: 68 target-app, 24 red-team, 23 frontend, 6 schema tests. Backend 444 of 445.
- Blocker: `test_huge_query_stays_under_30ms` fails on this machine (31.7 ms in the full run). It passed in earlier runs. Check it on the demo laptop when idle.
- Gotcha: the frontend `coalesce` test is timing-sensitive. It failed once under load and passed on rerun.
- Next: review and commit, then add dashboard screenshots to the README.
