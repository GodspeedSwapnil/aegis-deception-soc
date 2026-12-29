# Active Deception & Adaptive Honey-Token SOC

| Folder | Owner |
|---|---|
| `backend/`, `shared/schemas/`, `docker-compose.yml` | Backend & Integration Lead | burr |
| `frontend/` | Priyanshu |
| `redteam/` | Ray |
| `target-app/`, `docs/` | Bhumi |

## Run (Docker)

    docker compose up --build

Frontend http://localhost:3000 · Backend http://localhost:8000/health · Target app http://localhost:8001/health

Build once while online. Afterwards `docker compose up` works offline.

## Run (native, PowerShell, from repo root)

    python -m venv .venv
    .venv\Scripts\pip install -e shared/schemas/python -r backend/requirements.txt
    .venv\Scripts\uvicorn app.main:app --app-dir backend --port 8000
    .venv\Scripts\uvicorn app.main:app --app-dir target-app --port 8001   # second terminal
    cd frontend; npm ci; npm run dev                                       # third terminal

Without Redis, the backend `/health` reports `"redis": "down"`.
