# Deploying ThreatGuard on Render (Docker Free Tier)

This guide explains how to deploy ThreatGuard as a single-container public demo on **Render** using [`render.yaml`](render.yaml), [`Dockerfile`](Dockerfile), [`start.sh`](start.sh), and [`.dockerignore`](.dockerignore).

---

## Architecture in the Container

- **Scoped Moto Server (`scripts/start_moto.py` on `127.0.0.1:5000`):** Runs in the background bound strictly to container loopback and restricted exclusively to the five AWS services ThreatGuard uses (`s3`, `ec2`, `iam`, `sts`, `cloudtrail`). Never exposed publicly.
- **Single-Worker Flask Application (`start.sh` -> `app.py`):** Enforces single-worker / single-instance execution (`WEB_CONCURRENCY=1`, `WORKERS=1`, `flock` lock on `/tmp/threatguard.lock`), listens on `0.0.0.0:$PORT`, loads the slim runtime ML bundle (`models/runtime_v2.joblib`, containing only IF + Z-score), `data/fixtures/splunk/`, `datasets/metadata/`, `datasets/processed/`, `docs/ml_results.json`, and `docs/multi_seed_results.md`, and exposes `GET /healthz` (`200 OK`, zero DB/state access).
- **Interactive Demo Sandbox (`CG_DEMO_MODE=1`):**
  - Visitors automatically receive an `HttpOnly`, CSRF-protected `demo` session cookie (`cg_session`) with zero login prompt, allowing interactive attacks, scenario simulations (isolated per visitor session), fixture replays, SOC/cost workflows, and HITL remediations against Moto.
  - Destructive shared-state resets (`POST /api/cost/demo-scenario/reset`), admin audit ledger exports (`GET /api/audit/export`), and non-fixture replay IDs remain strictly locked to operators authenticating with `CG_API_KEY` (`403` for `demo` role).
  - Lazy request-triggered auto-reset clears volatile state after `CG_DEMO_IDLE_RESET_SECONDS` (default `1800`s) of inactivity and surfaces an unobtrusive dashboard reset banner.
  - Per-IP write rate limiting (`30/min` -> `429`), a global concurrent heavy-operation cap (`2` concurrent heavy requests -> `429`), disabled Telegram polling/senders, ownerless `.cg_key`, `CG_SECURE_COOKIES=1`, and strict Moto loopback/credential invariants (`backend/aws_guard.py`) are active automatically.

---

## Render Deployment Steps

1. **Generate an optional admin secret locally** *(skip if you want operator login disabled in demo mode)*:
   ```bash
   python scripts/generate_key.py
   ```
2. **Create a Render Blueprint or Docker Web Service:**
   - In the Render Dashboard, choose **New + -> Blueprint** (or **Web Service**) and connect this GitHub repository on `main`.
   - Render detects [`render.yaml`](render.yaml) automatically:
     - Runtime: `docker`
     - Plan: `free`
     - Health Check Path: `/healthz`
     - Environment variables pre-configured: `CG_DEMO_MODE=1`, `CG_SECURE_COOKIES=1`, `THREATGUARD_MODEL_PATH=/app/models/runtime_v2.joblib`, `CG_DEMO_IDLE_RESET_SECONDS=1800`, `OMP_NUM_THREADS=1`, `MALLOC_ARENA_MAX=2`, `HOST=0.0.0.0`
3. **Set `CG_API_KEY` (`sync: false`):**
   - If you want operator login enabled for admin actions (such as shared FinOps scenario resets or `GET /api/audit/export`), paste the output from `scripts/generate_key.py` into `CG_API_KEY` in the Render environment tab.
   - Leave `CG_API_KEY` unset if you only want the interactive public demo sandbox (`POST /api/auth/login` will return `403`, while visitor sandbox exploration still works seamlessly).
4. **Deploy and Verify:**
   - Wait for the Docker build (`requirements.txt` + `moto[server]`) and `/healthz` check to pass.
   - Confirm `GET /` loads the ThreatGuard dashboard and `GET /api/replay/datasets` returns the two shipped Apache-2.0 Splunk fixtures (`splunk_s3_public_bucket`, `splunk_bedrock`).

---

## Demo-Day Notes (Free Tier Behavior)

- **Cold Starts (~1 Minute):** Render free-tier web services spin down after **15 minutes of inactivity**. The first request after sleep takes roughly **45–60 seconds** while the container boots `moto_server` and initializes `app.py`. Ping the URL 2 minutes before starting a live demo.
- **Ephemeral State & Restart Resets:** The container runs with in-memory `SOCStore`, `SessionStore`, `ScenarioSessionManager`, in-memory Moto resources, and an ephemeral SQLite `cg_audit.db`. Any simulated attacks, alerts, remediations, or uploaded sessions reset on container sleep, restart, or redeploy.
- **Memory Budget:** Render free tier enforces a **512 MB RAM** limit. `OMP_NUM_THREADS=1` and `MALLOC_ARENA_MAX=2` are set in [`render.yaml`](render.yaml) to keep combined Python/NumPy/Moto RSS comfortably below the ceiling.

---

## Local Docker Smoke Test

```bash
docker build -t threatguard-demo .
docker run --rm -p 8000:8000 -e CG_DEMO_MODE=1 -e CG_API_KEY="$(python scripts/generate_key.py)" threatguard-demo
# Verify health and dashboard:
curl http://127.0.0.1:8000/healthz
curl -I http://127.0.0.1:8000/
```
