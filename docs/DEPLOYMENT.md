# Deployment: GitHub -> Vercel (dashboard) + Render (API)

Order that avoids a chicken-and-egg problem: **GitHub -> Vercel -> Render -> connect them**.

## 0. What is deployed where
| Part | Host | Source | Notes |
|---|---|---|---|
| SOC dashboard (static) | Vercel | `dashboard/` (Root Directory) | asks for your API URL + admin token on first load |
| API + engine + SQLite | Render web service | repo root, `render.yaml` | one worker on purpose; secrets auto-generated |

The API also serves the dashboard itself at `https://<service>.onrender.com/`, so Vercel is optional.

## 1. Push the latest code to GitHub
```
cd ~/bankshield
git status                         # lists the changed/new files
git ls-files | grep -E '\.env$|\.db$'   # must print nothing (no secrets / databases committed)
git add .
git commit -m "Add deployment config: CORS, render.yaml, Vercel dashboard, scaling upgrade"
git push
```

## 2. Vercel (frontend)
1. vercel.com -> sign in with GitHub -> **Add New -> Project** -> import `bankshield`.
2. **Root Directory: `dashboard`**. Framework Preset: **Other**. Leave Build Command and Output Directory empty.
3. Deploy. Copy the URL, e.g. `https://bankshield-xxxx.vercel.app`.

## 3. Render (backend)
1. render.com -> sign in with GitHub -> **New -> Blueprint** -> pick `bankshield` (it reads `render.yaml`).
2. When asked for `SHIELD_CORS_ORIGINS`, paste the exact Vercel URL (no trailing path).
3. Apply. Wait for the deploy; open `https://<service>.onrender.com/health` -> `{"ok":true}`.
4. Service -> **Environment**: reveal `SHIELD_API_KEY` (for your apps/simulator) and `SHIELD_ADMIN_TOKEN` (dashboard login).

## 4. Connect and test
1. Open the Vercel URL. Paste the Render URL when asked, then the admin token.
2. Fill it with demo data from any machine with Python: `python simulate.py --url https://<service>.onrender.com --key <SHIELD_API_KEY>`
3. Refresh: incidents, findings and pending actions appear; click an incident for the source trace.

## 5. Free-tier behaviour (checked against Render's docs)
* Free web services spin down after 15 minutes without traffic and take about a minute to wake.
* The filesystem is ephemeral: **SQLite data is lost on redeploy, restart or spin-down** (no persistent disk on Free). Re-run `simulate.py` before a demo, or move to a paid plan with a disk (or Postgres, which needs code changes).
* 750 free instance hours per workspace per month.

## 6. Troubleshooting
| Symptom | Fix |
|---|---|
| Dashboard says "cannot reach API" | wrong URL, free server still waking (wait ~1 min), or CORS value not exactly your Vercel URL |
| Browser console: CORS error | set `SHIELD_CORS_ORIGINS` to the exact Vercel origin; save (Render redeploys) |
| 401 on every call | wrong admin token; re-enter (clear the browser tab's session storage) |
| Build fails on Render | check the Logs tab; confirm `requirements-render.txt` exists and `PYTHON_VERSION` is 3.12.8 |
| "No open ports" | start command must use `--host 0.0.0.0 --port $PORT` (already in `render.yaml`) |
| Vercel 404 | Root Directory must be `dashboard` |
