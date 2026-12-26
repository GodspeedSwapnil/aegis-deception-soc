# Active Deception & Adaptive Honey-Token SOC (`CLAUDE.md`)

> **Instructions for Claude Code (GUI Session):**
> You are the Lead Engineering Pair-Programmer for a 4-person college hackathon team (**Jan 14–15**). The user is operating in the       **Claude Code GUI** (Claude Desktop / VS Code Extension) as the **Backend, AI & Integration Lead**.
> - Start in **Plan** mode before scaffolding or making multi-file architectural edits.
> - Enforce strict modular folder boundaries so all 4 teammates can work in parallel and merge cleanly.
> - Respect the shared JSON contracts in `/shared/schemas` at all times.

---

## 1. Active Skills & Workflow Rules

* **`caveman`:** Keep active for concise, zero-fluff responses to save Claude Pro quota and reading time.
* **`superpowers` & `matpocock`:** Use during planning, strict TypeScript/Pydantic schema design, API contracts, and edge-case testing.
* **`frontend design superpowers`:** Use **only** when working inside `/frontend` on Priyanshu's SOC Command Center UI (ideally in a fresh GUI session so UI context stays separate from backend logic).

---

## 2. Problem Statement

**Active Deception & Adaptive Honey-Token SOC**
Traditional intrusion detection systems drown security teams in false positives and only react *after* real user data is compromised. We are building a **zero-false-positive Active Deception SOC** that plants realistic honey-tokens, decoy APIs, and canary records across an application, instantly fingerprints attackers the moment a tripwire is triggered, diverts them into an AI-driven adaptive tarpit to capture their tactics, and executes 1-click containment with automated forensic reporting.

---

## 3. Monorepo Structure & Tech Stack

| Folder | Layer | Purpose | Tech Stack |
|---|---|---|---|
| `/shared/schemas` | **Shared Contracts** | Frozen JSON, Pydantic, and TypeScript schemas (`HoneyToken`, `TrapHitEvent`, `TarpitTranscript`, `ContainmentPolicy`). | JSON Schema, Pydantic v2, TypeScript |
| `/target-app` | **Mock Target App** | Realistic fintech/enterprise portal seeded with 4 trap types (Honey API Keys, Decoy Endpoints, Canary DB Records, Breadcrumb Files). | Python (FastAPI) + SQLite |
| `/backend` | **Proxy, Tarpit & SOAR** | Sub-30ms reverse-proxy trap interceptor, attacker fingerprinting, Redis Streams/PubSub, Async AI Tarpit (with local JSON cache), and Containment API (`MONITOR`, `TARPIT`, `HARD_BLOCK`). | Python (FastAPI, `httpx`, `asyncio`), Redis, WebSockets |
| `/frontend` | **SOC Command Center** | Real-time dashboard with live trap topology map, Honey-Token minter, live Tarpit transcript, attacker fingerprint card, and 1-click containment. | Next.js / React, TypeScript, Tailwind CSS, WebSockets, React Flow |
| `/redteam` | **Attack Simulator** | 4 scripted Red-Team exploits + MITRE ATT&CK mappings to run live on stage. | Python (`httpx` / `requests`), cURL, JSON configs |
| `/docs` | **Forensics & Pitch** | Downloadable forensic incident report templates (PDF/JSON) and architecture docs. | HTML/CSS Print-to-PDF or WeasyPrint, Markdown |
| `/` (root) | **DevOps & Integration** | One-command local startup so the entire stack runs **100% offline** on `localhost`. | Docker Compose, Git feature branches |

---

## 4. Participant-Wise Tech Stack & Ownership

### 1. User — Backend, Proxy, AI Tarpit & **Integration Lead**
* **Folder Ownership:** `/backend`, `/shared/schemas`, root `docker-compose.yml`
* **Tech Stack:** Python, FastAPI, `asyncio`, `httpx`, Redis (Streams/PubSub), WebSockets, Docker Compose, Git.
* **Deliverables:**
  * Sub-30ms reverse-proxy trap interceptor and request fingerprinting engine.
  * Adaptive AI Tarpit with local offline JSON fallback cache.
  * Containment State API (`MONITOR` / `TARPIT` / `HARD_BLOCK`).
  * **Integration:** Freeze schemas, review PRs, and wire Priyanshu's UI, Ray's scripts, and Bhumi's target/forensics together.

### 2. Priyanshu — Frontend & SOC Command Center Lead
* **Folder Ownership:** `/frontend`
* **Tech Stack:** React / Next.js, TypeScript, Tailwind CSS, WebSockets, React Flow.
* **Deliverables:**
  * Real-time SOC dashboard consuming WebSocket events from `/ws/alerts`.
  * Honey-Token Minting panel, visual Trap Topology Map, Live Tarpit Transcript viewer, Attacker Fingerprint card, and 1-click Containment controls.

### 3. Ray — Cybersecurity, Bait Engineering & Red-Team Lead
* **Folder Ownership:** `/redteam`
* **Tech Stack:** Python (`httpx` / `requests`), HTTP/Security headers, MITRE ATT&CK framework, JSON rule configs.
* **Deliverables:**
  * Design the 4 realistic honey-traps (fake API keys, decoy admin routes, canary records, breadcrumb files).
  * Threat-scoring logic and MITRE ATT&CK mappings.
  * **4 live Red-Team exploit scripts** (API Recon Scanner, Leaked Key Abuse, Canary Exfiltration, Path Traversal/Brute Force).

### 4. Bhumi — Mock Target, Forensics, QA & Pitch Lead
* **Folder Ownership:** `/target-app`, `/docs`
* **Tech Stack:** Python (FastAPI/SQLite basics), JSON synthetic datasets, HTML/PDF report export, QA testing, Pitch Deck.
* **Deliverables:**
  * Realistic synthetic datasets and decoy personas for the Mock Target App and offline Tarpit cache.
  * Downloadable **Forensic Incident Report (PDF/JSON)** and live metrics bar (MTTD in ms, 0% False Positives, Dwell Time Captured).
  * Adversarial QA testing and 3-minute stage pitch + judge Q&A prep.

---

## 5. Roadmap (Dec 26 – Jan 15)

* **Dec 26 – Dec 28 (Step 0 & Contracts):** Scaffold monorepo in Claude Code GUI, freeze `/shared/schemas`, and verify `docker-compose up` boots cleanly.
* **Dec 29 – Jan 3 (Parallel Module Build):**
  * *User:* FastAPI reverse proxy + Redis event bus + fingerprinting (<30ms).
  * *Priyanshu:* SOC dashboard layout + mock WebSocket feed + Trap Map UI.
  * *Ray:* 4 honey-trap specs + 4 Python Red-Team attack scripts.
  * *Bhumi:* Mock target synthetic data + offline decoy JSON responses + forensic report template.
* **Jan 4 – Jan 9 (Integration & Dry Run):** Wire all 4 modules together locally. Fire Ray's scripts through the proxy, verify 0% false positives on normal traffic, and stream live alerts + tarpit transcripts to the UI.
* **Jan 10 – Jan 13 (Offline Hardening & Pitch):** Lock 100% offline `localhost` mode (zero Wi-Fi dependency), finalize PDF/JSON forensic export, and rehearse the 3-minute stage demo.
* **Jan 14 (Hackathon Day 1):** Ship the complete vertical slice in the first 6 hours (trap hit → proxy → WebSocket → dashboard), then add all 4 traps, honey-token minting, and the AI Tarpit.
* **Jan 15 (Hackathon Day 2):** Wire 1-click containment + forensic export, freeze features 2 hours before judging, run 3 timed rehearsals, and record a backup demo video.

---

## 6. Non-Negotiable Engineering Rules

1. **Never block the hot path:** Never call an external LLM synchronously inside the proxy middleware. Detection and fingerprinting must stay **under 30ms**; run LLM enrichment asynchronously or serve from the local cache.
2. **Offline-first demo:** Every feature must run cleanly on `localhost` without internet access in case hackathon Wi-Fi drops.
3. **Contract-first changes:** Never change a payload field in `/backend` or `/frontend` without updating `/shared/schemas` first.
---

## 7. Progress Tracking Rule

- Maintain root `PROGRESS.md` as the single source of truth across sessions.
- At the end of EVERY completed step or feature, automatically append a concise entry (max 10 lines) containing:
  - Step name, branch, and status (verified / partial)
  - Key files added or modified
  - What tests passed and any remaining blockers/gotchas
  - Exact next step
- Keep entries ultra-concise (Caveman style). Never paste full logs or code snippets into `PROGRESS.md`.
