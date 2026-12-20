"""HTTP API + dashboard."""
import logging
import os
import threading
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel

from . import notify, vuln
from .auth import Auth
from .engine import Engine, short

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
HERE = os.path.dirname(__file__)
engine = Engine(os.environ.get("PW_CONFIG", "/config/config.yaml"), os.environ.get("PW_DATA", "/data"))
auth = Auth(engine.data_dir, os.environ.get("PW_AUTH", ""))  # see auth.py: generated password unless PW_AUTH says otherwise
OPEN_PATHS = {"/healthz", "/badge.svg"}
# Read-only status for a Homer card or a Home Assistant sensor, which cannot log in. They name every
# tracked item, so they need the login too unless PW_PUBLIC_STATUS=true.
STATUS_PATHS = {"/api/containers", "/api/v1/checks/", "/api/summary"}
if os.environ.get("PW_PUBLIC_STATUS", "").strip().lower() in ("1", "true", "yes", "on"):
    OPEN_PATHS |= STATUS_PATHS


@asynccontextmanager
async def lifespan(app):
    if os.environ.get("PW_SCHEDULER", "1") == "1":
        threading.Thread(target=engine.run_forever, daemon=True).start()
    yield


app = FastAPI(title="PatchWatch", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_headers=["*"])


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if request.url.path not in OPEN_PATHS and request.method != "OPTIONS":
        status = auth.check(request.headers.get("authorization", ""), request.client.host if request.client else "")
        if status == 429:
            return Response("Too many wrong passwords. Wait a minute and try again.", status_code=429,
                            headers={"Retry-After": "60"})
        if status != 200:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="PatchWatch", charset="UTF-8"'})
    return await call_next(request)


@app.get("/")
def index():
    return FileResponse(os.path.join(HERE, "static", "index.html"), headers={"Cache-Control": "no-cache"})


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/api/items")
def items():
    return {"summary": engine.summary(), "items": engine.list_items()}


@app.get("/api/items/{item_id}")
def item(item_id: str):
    d = engine.detail(item_id)
    if not d:
        raise HTTPException(404)
    return d


@app.get("/api/summary")
def summary():
    return engine.summary()


@app.post("/api/check")
def check_all(bg: BackgroundTasks, cves: bool = False):
    if engine.progress["running"]:
        return {"started": False}
    bg.add_task(engine.check, None, cves)
    return {"started": True}


@app.post("/api/items/{item_id}/check")
def check_one(item_id: str, bg: BackgroundTasks):
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    if engine.progress["running"]:
        return {"started": False}
    bg.add_task(engine.check, item_id, True)
    return {"started": True}


class Manual(BaseModel):
    version: str


@app.post("/api/items/{item_id}/manual")
def set_manual(item_id: str, body: Manual, bg: BackgroundTasks):
    if not engine.item_cfg(item_id):
        raise HTTPException(404)
    engine.db.update_item(item_id, manual=body.version.strip()[:60])
    bg.add_task(engine.check, item_id, True)
    return {"ok": True}


@app.get("/api/events")
def events(limit: int = 100):
    return engine.db.q("SELECT * FROM events ORDER BY id DESC LIMIT ?", (min(limit, 500),))


@app.get("/api/cpe-search")
def cpe_search(q: str):
    try:
        return vuln.nvd_cpe_search(q, engine.settings.get("nvd_api_key", ""))
    except Exception as e:
        raise HTTPException(502, short(e))


@app.post("/api/test/{channel}")
def test_channel(channel: str):
    n = {k: engine.channel(k) for k in ("home_assistant", "email")}
    if channel in n and not n[channel]:
        raise HTTPException(400, f"notify.{channel} is not fully configured")
    try:
        if channel == "home_assistant":
            for target in engine.ha_targets():
                notify.ha_notify(target, "PatchWatch", f"Test notification - {target['service']} works.",
                                 engine.settings.get("base_url", ""))
        elif channel == "email":
            notify.send_email(n["email"], "PatchWatch test", "Test message - this channel works.")
        elif channel in ("ntfy", "webhook"):
            targets = engine.targets(channel)
            if not targets:
                raise HTTPException(400, f"notify.{channel} is not configured")
            for target in targets:
                getattr(notify, channel)(target, "PatchWatch", "Test notification - this channel works.",
                                         engine.settings.get("base_url", ""))
        elif channel == "digest":
            engine.send_digest()
        else:
            raise HTTPException(404)
    except HTTPException:
        raise
    except KeyError as e:
        raise HTTPException(400, f"notify.{e.args[0]} is not configured")
    except Exception as e:
        raise HTTPException(502, short(e))
    return {"ok": True}


@app.get("/api/containers")
def wud_compatible():
    """Same shape as What's Up Docker's API, so Homer's built-in WUD card shows
    '<tracked> running, <n> update(s)' for PatchWatch."""
    return JSONResponse([{"id": i["id"], "name": i["name"], "updateAvailable": i["status"] == "outdated"}
                         for i in engine.list_items() if not i["parent"]], headers={"Cache-Control": "no-store"})


@app.get("/api/v1/checks/")
def healthchecks_compatible():
    """Same shape as the Healthchecks API, so Homer's Healthchecks card shows three counters:
    up = everything tracked, grace = updates available, down = items with known CVEs, plus any
    component (PHP, nginx ...) whose CVEs are critical or known to be exploited."""
    everything = engine.list_items()
    items = [i for i in everything if not i["parent"]]
    checks = [{"name": i["name"], "status": "up"} for i in items]
    checks += [{"name": i["name"] + " (update)", "status": "grace"} for i in items if i["status"] == "outdated"]
    checks += [{"name": i["name"] + " (CVE)", "status": "down"} for i in items if i["cve"]["total"]]
    checks += [{"name": i["name"] + " (CVE)", "status": "down"} for i in everything
               if i["parent"] and (i["cve"]["kev"] or i["cve"]["critical"])]
    return JSONResponse({"checks": checks}, headers={"Cache-Control": "no-store"})


@app.get("/badge.svg")
def badge():
    s = engine.summary()
    if s["kev"]:
        text, colour = f"{s['kev']} exploited", "#c0392b"
    elif s["cves"]:
        text, colour = f"{s['cves']} CVEs", "#c2701c"
    elif s["outdated"]:
        text, colour = f"{s['outdated']} updates", "#2f6fbd"
    else:
        text, colour = "up to date", "#2e8b57"
    w = 14 + 7 * len(text)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="22" role="img" aria-label="{text}">'
           f'<rect width="{w}" height="22" rx="4" fill="{colour}"/><text x="{w / 2}" y="15" fill="#fff" '
           f'font-family="Verdana,sans-serif" font-size="11" text-anchor="middle">{text}</text></svg>')
    return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "no-store"})
