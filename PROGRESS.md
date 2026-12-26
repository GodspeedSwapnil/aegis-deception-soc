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
