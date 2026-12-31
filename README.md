<div align="center">

<img src="frontend/app/icon.svg" width="120" alt="Aegis logo">

# Aegis

### Active Deception & Adaptive Honey-Token SOC

**Plant bait. Catch the intruder on first touch. Trap them, profile them, report on them.**

<br>

![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js_16-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![Redis](https://img.shields.io/badge/Redis_7-DC382D?style=for-the-badge&logo=redis&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)
![Docker](https://img.shields.io/badge/Docker_Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)

![Offline](https://img.shields.io/badge/runs-100%25_offline-8759ff?style=flat-square)
![Detection](https://img.shields.io/badge/detection_budget-30_ms-8759ff?style=flat-square)
![Traps](https://img.shields.io/badge/trap_types-4-8759ff?style=flat-square)
![MITRE](https://img.shields.io/badge/mapped_to-MITRE_ATT%26CK-8759ff?style=flat-square)

[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[Traps](#the-four-traps) ·
[Dashboard](#soc-command-center) ·
[Live demo](#red-team-demo) ·
[API](#api-reference) ·
[Testing](#testing) ·
[Team](#team)

</div>

---

## The idea

Traditional intrusion detection guesses which traffic looks suspicious. Analysts drown in false positives, and often react only after real data is gone.

Aegis takes the opposite approach. It plants fake API keys, admin endpoints, bank accounts and backup files that **no legitimate user has a reason to touch**. A request that uses one is a strong signal, so there is no baseline to tune.

| | Traditional IDS | Aegis |
|---|---|---|
| **Signal** | Anomalies and signatures | Use of a planted honey-token |
| **Noise** | Many alerts to triage | 0 alerts in the scripted customer baseline |
| **Response** | Block, and lose sight of the attacker | Divert to a believable tarpit and keep watching |
| **Evidence** | Assembled by hand | Timeline, MITRE mapping and report generated per attacker |

### Highlights

- 🪤 **Trap-aware reverse proxy.** Inspects every request's path, query, headers and body, including encoded and path-traversal variants.
- ⚡ **Fast detection.** About 0.2 ms in live demo runs, against a 30 ms budget.
- 🕸️ **Adaptive tarpit.** Contained attackers get slow, plausible fake data. Works from an offline cache, with optional LLM replies.
- 🎯 **One-click containment.** `MONITOR`, `TARPIT` or `HARD_BLOCK` per attacker, with optional expiry.
- 🧠 **Behavioral profiler.** A local scikit-learn model names the attack style and explains why.
- 📄 **Instant forensics.** Export an incident as PDF, HTML, Markdown or JSON, with secrets masked.
- 📡 **Real-time dashboard.** Three WebSocket feeds drive the map, alerts, transcripts and policies.
- 🔌 **No internet needed.** Build once online, then run everything on `localhost`.

---

## How it works

```mermaid
flowchart LR
    U([Customer]) --> P
    A([Attacker]) --> P

    subgraph AEGIS["Aegis backend :8000"]
        P["Reverse proxy<br/>/proxy/*"] --> D{"Honey-token<br/>used?"}
        D -- yes --> C["Containment engine"]
        C --> T["Adaptive tarpit"]
        F["Forensics and<br/>ML profiler"]
    end

    D -- no --> N["NovaPay target app<br/>:8001"]
    D -. trap hit .-> R[("Redis pub/sub")]
    C -. policy .-> R
    T -. transcript .-> R
    R -- WebSockets --> S["SOC Command Center<br/>:3000"]
    S -- contain / mint --> C
    F -- dossiers --> S

    classDef good fill:#0f5c4a,stroke:#57dfbc,color:#fff
    classDef bad fill:#6b1f2a,stroke:#ff797f,color:#fff
    classDef core fill:#35216b,stroke:#b895ff,color:#fff
    classDef data fill:#123a5c,stroke:#74bfff,color:#fff
    class U,N good
    class A bad
    class P,D,C,T,F core
    class R,S data
```

If Redis is unavailable, the event bus switches to an in-memory fallback, and the dashboard stays connected.

<details>
<summary><b>Life of an attack, step by step</b></summary>
<br>

```mermaid
sequenceDiagram
    autonumber
    actor X as Attacker
    participant P as Aegis proxy
    participant C as Containment
    participant T as Tarpit
    participant S as SOC dashboard

    X->>P: GET /proxy/backup/.env.production.bak
    P->>P: Fingerprint client and match traps
    P->>C: Threat score 90, over threshold 85
    C->>C: Set TARPIT for this fingerprint
    P-->>S: Live alert
    C-->>S: Policy change
    P->>T: Hand over the request
    T-->>X: Fake .env file that holds a honey API key
    T-->>S: Live transcript
    X->>P: Any further request
    P->>T: Never reaches the real app
    S->>C: Analyst selects HARD_BLOCK
    X->>P: Next request
    P-->>X: 403 Forbidden
```

</details>

### Containment modes

| Mode | What the attacker experiences | Set by |
|---|---|---|
| `MONITOR` | Traffic passes through, trap hits are still recorded | Default |
| `TARPIT` | Every request gets a delayed, fake answer | Automatic at score ≥ 85, or an analyst |
| `HARD_BLOCK` | `403 Forbidden` on every request | Analyst |

---

## The four traps

| Trap | Seeded bait | Where an attacker finds it | Score | MITRE ATT&CK |
|---|---|---|:-:|---|
| **Decoy endpoint** | `/api/v1/admin/export-users` | `robots.txt` | 85 | `T1595.003` `T1190` |
| **Breadcrumb file** | `/backup/.env.production.bak` | `robots.txt` | 90 | `T1083` `T1552.001` |
| **Honey API key** | `nvp_live_4f9c2b7e8a1d6035c2e9` | Inside the fake `.env` backup | 95 | `T1078` `T1552` |
| **Canary record** | `ACC-7F3K-99421-QX` | Dormant accounts listing | 98 | `T1213` |

The traps chain together: `robots.txt` leads to the backup file, which leaks the API key. All values are synthetic. Analysts can mint more traps from the dashboard, and Aegis rejects values that ordinary traffic could contain by accident.

### Attacker profiles

A random forest classifies each session, and an isolation forest scores how unusual it is.

| Archetype | Typical behavior |
|---|---|
| **Automated Recon Scanner** | Rapid probing of decoy paths and bait files |
| **Credential / Key Abuser** | Reuses a stolen honey API key |
| **Canary Data Exfiltrator** | Goes after canary records |
| **Interactive Intruder** | Slower, mixed techniques, longer time in the tarpit |

> [!NOTE]
> The models train on synthetic sessions at startup. Confidence describes the fit to those profiles, not accuracy measured on real attacks.

---

## SOC Command Center

| Page | What it is for |
|---|---|
| **Overview** | Live metrics, alert stream and incident queue |
| **Topology** | Deception map of attackers, traps and routes |
| **Incidents** | Every fingerprint with its score, mode and containment controls |
| **Intelligence** | Hit frequency and attacker profiles |
| **Honey traps** | Mint and deactivate honey-tokens |
| **Tarpit sessions** | Live attacker and tarpit conversations |
| **Forensics** | Dossiers and PDF export |

There is a pixel-art style and a classic one, six color palettes, and a full-screen presentation view. **Settings → Enter rehearsal** loads sample incidents without touching the live backend.

<details>
<summary><b>Keyboard shortcuts</b></summary>
<br>

| Key | Action |
|---|---|
| <kbd>Ctrl</kbd> / <kbd>⌘</kbd> + <kbd>K</kbd> | Search pages and incidents |
| <kbd>1</kbd> to <kbd>7</kbd> | Switch page |
| <kbd>,</kbd> | Settings |
| <kbd>P</kbd> | Presentation view |
| <kbd>Esc</kbd> | Close a dialog or leave presentation |

</details>

---

## Quick start

### Docker (recommended)

```sh
git clone https://github.com/GodspeedSwapnil/aegis-deception-soc.git
cd aegis-deception-soc
docker compose up --build
```

| Service | URL |
|---|---|
| **SOC dashboard** | http://localhost:3000 |
| **NovaPay through Aegis** | http://localhost:8000/proxy/ |
| Backend health | http://localhost:8000/health |
| NovaPay direct, unprotected | http://localhost:8001 |

Build once while online. After that, `docker compose up` works offline.

> [!IMPORTANT]
> Open the dashboard at `localhost:3000`, not `127.0.0.1:3000`. The backend accepts only the origin set in `FRONTEND_ORIGIN`.

**Spring your first trap:**

```sh
curl http://localhost:8000/proxy/backup/.env.production.bak
```

The alert appears on the dashboard, and that client is now in the tarpit.

<details>
<summary><b>Run natively on Windows (PowerShell)</b></summary>
<br>

Requires Python 3.12+ and Node.js 24. Run each terminal from the repository root.

```powershell
# Terminal 1: backend
python -m venv .venv
.venv\Scripts\pip install -e shared/schemas/python -r backend/requirements.txt
.venv\Scripts\uvicorn app.main:app --app-dir backend --port 8000

# Terminal 2: NovaPay target app
.venv\Scripts\uvicorn app.main:app --app-dir target-app --port 8001

# Terminal 3: dashboard
cd frontend; npm ci; npm run dev
```

Redis is optional here. Without it, `/health` reports `"redis": "down"` and `"bus_mode": "memory"`.

</details>

<details>
<summary><b>Configuration</b></summary>
<br>

The defaults work as they are. To change them, copy `.env.example` to `.env`; Docker Compose reads it automatically.

| Variable | Default | Purpose |
|---|---|---|
| `REDIS_PORT`, `BACKEND_PORT`, `TARGET_APP_PORT`, `FRONTEND_PORT` | `6379`, `8000`, `8001`, `3000` | Host ports, bound to `127.0.0.1` |
| `FRONTEND_ORIGIN` | `http://localhost:3000` | Browser origin allowed to call the backend |
| `AUTO_TARPIT_THRESHOLD` | `85` | Threat score that triggers the tarpit |
| `TARPIT_DELAY_SECONDS` | `0.5` | Delay before each tarpit reply |
| `TARPIT_LLM_ENABLED` | `false` | Use an LLM for tarpit replies |
| `TARPIT_LLM_URL`, `TARPIT_LLM_API_KEY`, `TARPIT_LLM_MODEL` | empty | OpenAI-compatible `/chat/completions` endpoint |
| `MAX_PROXY_BODY_BYTES` | `10485760` | Larger requests get a 413 |
| `MAX_POLICIES` | `5000` | Containment policies kept in memory |
| `MAX_INACTIVE_TRAPS` | `200` | Deactivated traps kept for old events |
| `NEXT_PUBLIC_BACKEND_WS_URL` | `ws://localhost:8000/ws/alerts` | Built into the dashboard, so rebuild after a change |

If an LLM reply is slow, fails or has the wrong shape, the tarpit uses its offline cache.

</details>

---

## Red-team demo

Six scripted scenarios run against your own local stack. The runner accepts only `http://127.0.0.1:8000`.

```sh
python -m pip install -r redteam/requirements.txt
python -m redteam.demo_runner --scenario all
```

| Scenario | What it does | Expected result |
|---|---|---|
| `customer` | Normal login, browsing and logout | **0 alerts** |
| `recon` | Probes the decoy admin endpoint | Automated Recon Scanner |
| `env` | Fetches the bait backup file | Automated Recon Scanner |
| `apikey` | Uses the leaked honey API key | Credential / Key Abuser |
| `canary` | Requests the canary account | Canary Data Exfiltrator |
| `full` | Combines the steps under one identity | Interactive Intruder |

Each attack scenario checks the alert, the automatic tarpit, the transcript and the profile. Start with an idle stack. If `customer` fails, `all` skips the rest.

<details>
<summary><b>Synthetic demo logins</b></summary>
<br>

NovaPay is fictional, and so are these customers. The `customer` scenario prompts for the password, or reads `AEGIS_DEMO_PASSWORD`.

| Username | Password |
|---|---|
| `a.fernandes` | `Monsoon#4821` |
| `meridian` | `Harbour#7350` |
| `k.iyer` | `Filter#2694` |

To reset balances in a native setup, stop the target app and delete `target-app/data/novapay.db`.

</details>

---

## API reference

The backend serves its OpenAPI schema at `/openapi.json`.

| Method | Path | Purpose |
|---|---|---|
| any | `/proxy/{path}` | Protected route to NovaPay |
| `GET` | `/health` | Service, Redis and event bus status |
| `GET` `POST` | `/api/traps` | List or mint honey-tokens |
| `DELETE` | `/api/traps/{token_id}` | Deactivate a honey-token |
| `GET` | `/api/events` | Recent trap hits, newest first |
| `GET` `POST` | `/api/containment` | List or set policies |
| `DELETE` | `/api/containment/{fingerprint_id}` | Release an attacker |
| `GET` | `/api/tarpit/transcripts` | All transcripts |
| `GET` | `/api/tarpit/transcripts/{fingerprint_id}` | Latest transcript for one attacker |
| `GET` | `/api/forensics/incidents` | Incident summaries |
| `GET` | `/api/forensics/incidents/{fingerprint_id}` | Full dossier (JSON) |
| `GET` | `/api/forensics/incidents/{fingerprint_id}/report?format=markdown\|html` | Download a report |

| WebSocket | Streams | Contract |
|---|---|---|
| `/ws/alerts` (alias `/ws/events`) | Trap hits | `TrapHitEvent` |
| `/ws/tarpit` | Tarpit conversations | `TarpitTranscript` |
| `/ws/containment` | Policy changes | `ContainmentPolicy` |

<details>
<summary><b>Example: block an attacker for a limited time</b></summary>
<br>

```http
POST /api/containment
Content-Type: application/json

{
  "fingerprint_id": "fp_0123456789abcdef",
  "mode": "HARD_BLOCK",
  "reason": "Confirmed key abuse",
  "expires_at": "2099-01-15T12:00:00Z"
}
```

Leave out `expires_at` to keep the policy until it is released or the backend restarts.

</details>

---

## Project structure

```text
aegis-deception-soc/
├── backend/          Proxy, traps, containment, tarpit, forensics, ML profiler
├── frontend/         SOC Command Center (Next.js, React Flow, Tailwind CSS)
├── target-app/       NovaPay, the mock fintech portal (FastAPI, SQLite)
├── redteam/          Scripted scenarios and MITRE ATT&CK mapping
├── shared/schemas/   Frozen v1 contracts: Pydantic, JSON Schema, TypeScript
├── docs/             Report template and pitch material
├── docker-compose.yml
└── PROGRESS.md       Build log, decisions and known gotchas
```

**Contract first.** `shared/schemas/python/aegis_schemas/models.py` is the source of truth for `HoneyToken`, `TrapHitEvent`, `TarpitTranscript` and `ContainmentPolicy`. The JSON Schema and TypeScript files are generated from it. See the [schema guide](shared/schemas/README.md) before changing a field.

More detail: [frontend guide](frontend/README.md) · [red-team guide](redteam/README.md) · [progress log](PROGRESS.md)

---

## Testing

| Suite | Tests | Folder | Command |
|---|:-:|---|---|
| Backend | 445 | `backend/` | `python -m pytest` |
| Target app | 68 | `target-app/` | `python -m pytest` |
| Red team | 24 | repository root | `python -m pytest redteam` |
| Frontend | 23 | `frontend/` | `npm test` |
| Shared contracts | 6 | `shared/schemas/` | `python -m pytest` |

Install the Python test dependencies first, from the repository root:

```sh
python -m pip install -e shared/schemas/python -r backend/requirements-dev.txt -r target-app/requirements-dev.txt -r redteam/requirements.txt
```

Run each suite separately, because `backend` and `target-app` both contain a package named `app`. A few tests assert real timings, such as the 30 ms budget, and can fail on a slow or busy machine.

---

## Security and limits

> [!WARNING]
> Aegis is a hackathon prototype for local demos. The management API has **no authentication**. Keep every port on `127.0.0.1`, as the Compose file does.

- **Memory only.** Policies, events and transcripts are lost when the backend restarts. Export reports first.
- **Fingerprints can be evaded.** They combine IP, User-Agent, header names and session. An attacker who changes one appears as a new source, until the next trap hit.
- **Requests only.** Aegis detects bait in requests, not in the target app's responses.
- **Latency scope.** The detection figure covers fingerprinting, policy lookup and matching. It excludes reading the body, network time and the tarpit delay. Very large requests or many traps can exceed 30 ms.
- **Masking.** Stored requests hide passwords, tokens and card data. Active honey-tokens stay visible as evidence in the dashboard.

---

## Team

| Member | Role | Owns |
|---|---|---|
| **Swapnil** | Backend, AI and integration lead | `backend/` `shared/schemas/` `docker-compose.yml` |
| **Priyanshu** | Frontend and SOC Command Center lead | `frontend/` |
| **Ray** | Cybersecurity and red-team lead | `redteam/` |
| **Bhumi** | Target app, forensics, QA and pitch lead | `target-app/` `docs/` |

<div align="center">
<br>

**Built for a college hackathon, January 14–15.**

<sub>NovaPay and all customers, accounts and credentials in this repository are fictional.</sub>

</div>
