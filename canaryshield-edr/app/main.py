"""
API REST y servidor web de CanaryShield EDR (FastAPI).

Endpoints:

* ``GET  /``                     Dashboard SOC (plantilla Jinja2).
* ``GET  /api/status``           Estado global, KPIs y tabla de archivos.
* ``GET  /api/events?after=N``   Eventos nuevos de la consola forense.
* ``GET  /api/incidents``        Incidentes estructurados.
* ``GET  /api/forensics/export`` Informe forense completo en JSON (descarga).
* ``POST /api/restore``          Restaurar desde la Shadow Vault.
* ``POST /api/reset``            Reiniciar el entorno demo.
* ``POST /api/simulate``         Lanzar el simulador de ransomware.
* ``GET  /api/health``           Comprobación de vida.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import config
from .forensics import ForensicsLogger
from .monitor import EDRMonitor

config.ensure_runtime_dirs()

# Instancias únicas compartidas por run.py y por el servidor.
forensics = ForensicsLogger(config.FORENSICS_DB)
monitor = EDRMonitor(forensics)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Si se arranca con "uvicorn app.main:app" en lugar de run.py, el
    # observador se inicia aquí. start() es idempotente.
    monitor.start()
    yield
    monitor.stop_simulator()
    monitor.stop()
    forensics.log_event("INFO", "SISTEMA", "CanaryShield EDR detenido")


app = FastAPI(
    title="CanaryShield EDR",
    description="Detección temprana y contención de ransomware con archivos canario y entropía de Shannon",
    version="1.0.0",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(config.STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(config.TEMPLATES_DIR))

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@app.middleware("http")
async def local_origin_guard(request: Request, call_next):
    """
    Las acciones (POST) pueden terminar procesos y reescribir archivos, así
    que solo se aceptan desde páginas servidas por el propio localhost. Esto
    impide que una web externa abierta en el navegador las dispare (CSRF).
    """
    if request.method == "POST":
        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin:
            host = urlparse(origin).hostname or ""
            if host not in LOCAL_HOSTS:
                return JSONResponse({"ok": False, "message": "Origen no permitido"}, status_code=403)
    return await call_next(request)


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "workspace": str(config.WORKSPACE_DIR),
            "threshold": f"{config.ENTROPY_THRESHOLD:.2f}",
            "poll_ms": config.POLL_INTERVAL_MS,
        },
    )


@app.get("/api/health")
async def health():
    return {"ok": True, "monitoring": monitor.running}


@app.get("/api/status")
async def status():
    return await run_in_threadpool(monitor.snapshot)


@app.get("/api/events")
async def events(after: int = 0, limit: int = 200):
    limit = max(1, min(limit, 500))
    return {"events": await run_in_threadpool(forensics.get_events, after, limit)}


@app.get("/api/incidents")
async def incidents(limit: int = 50):
    limit = max(1, min(limit, 500))
    return {"incidents": await run_in_threadpool(forensics.get_incidents, limit)}


@app.get("/api/forensics/export")
async def export_report():
    report = await run_in_threadpool(forensics.export_report)
    return JSONResponse(
        report,
        headers={"Content-Disposition": 'attachment; filename="canaryshield_informe_forense.json"'},
    )


@app.post("/api/restore")
async def restore():
    result = await run_in_threadpool(monitor.restore_from_vault)
    ok = not result["failed"] and result["integrity_pct"] == 100.0
    message = (
        f"Restauración completada: {len(result['restored'])} archivos restaurados, "
        f"{len(result['removed'])} artefactos eliminados, integridad SHA-256 "
        f"{result['verified']}/{result['total']} ({result['integrity_pct']:.0f} %) y canarios regenerados."
    )
    return {"ok": ok, "message": message, **result}


@app.post("/api/reset")
async def reset():
    result = await run_in_threadpool(monitor.reset_environment, "botón Reiniciar Entorno Demo")
    return {"ok": True, "message": f"Entorno reiniciado: {result['documents']} documentos y "
                                   f"{result['canaries']} canarios.", **result}


@app.post("/api/simulate")
async def simulate():
    result = await run_in_threadpool(monitor.launch_simulator)
    return JSONResponse(result, status_code=200 if result["ok"] else 409)
