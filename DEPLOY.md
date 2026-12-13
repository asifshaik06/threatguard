# Deploying ThreatGuard on Render (Docker Free Tier)

This guide explains how to deploy ThreatGuard as a single-container public demo on **Render** using [`render.yaml`](render.yaml), [`Dockerfile`](Dockerfile), [`start.sh`](start.sh), and [`.dockerignore`](.dockerignore).

---

## Architecture in the Container

- **`moto_server` (`127.0.0.1:5000`):** Runs in the background bound strictly to container loopback so it is never exposed publicly.
- **Flask Application (`app.py`, single worker):** Listens on `0.0.0.0:$PORT`, loads `models/baseline_v2.joblib` + `data/fixtures/splunk/` + `datasets/metadata/` + `datasets/processed/` + `docs/ml_results.json` + `docs/multi_seed_results.md`, and exposes `GET /healthz` for Render health checks (`200 OK` with no state/DB dependency).
- **Public Demo Security Defaults:**
  - `CG_DEMO_MODE=1` disables auto-generating `.cg_key` on the container; read-only dashboard views are public, while operator/admin mutations stay locked unless you set `CG_API_KEY`.
  - `CG_DEMO_MODE=1` forces local Moto simulation and prevents reading live AWS credentials (`backend/aws_guard.py`).
  - `CG_SECURE_COOKIES=1` marks the `cg_session` cookie `Secure` behind Render's TLS proxy.
  - `POST /api/auth/login` is rate-limited to `5` requests per minute per IP (`429 Too Many Requests`).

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
     - Environment variables pre-configured: `CG_DEMO_MODE=1`, `CG_SECURE_COOKIES=1`, `OMP_NUM_THREADS=1`, `MALLOC_ARENA_MAX=2`, `HOST=0.0.0.0`
3. **Set `CG_API_KEY` (`sync: false`):**
   - If you want operator login enabled for live walkthroughs, paste the output from `scripts/generate_key.py` into `CG_API_KEY` in the Render environment tab.
   - Leave `CG_API_KEY` unset if you want a strictly read-only public demo (`POST /api/auth/login` will return `403`).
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
