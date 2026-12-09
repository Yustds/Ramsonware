"""
Punto de entrada de CanaryShield EDR.

    python run.py                 # http://127.0.0.1:8000
    python run.py --port 8080     # otro puerto
    python run.py --open          # además abre el navegador
    python run.py --keep          # conserva workspace_demo/ tal como está

Secuencia de arranque:
1. Prepara workspace_demo/ (documentos + canarios) y la Shadow Vault.
2. Inicia el observador Watchdog en un hilo en segundo plano.
3. Inicia el servidor Uvicorn (solo localhost).
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser
from pathlib import Path

# Permite ejecutar "python run.py" desde cualquier directorio.
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import uvicorn  # noqa: E402

from app import config  # noqa: E402
from app.main import app, forensics, monitor  # noqa: E402

BANNER = r"""
   ____                              ____  _     _      _     _
  / ___|__ _ _ __   __ _ _ __ _   _/ ___|| |__ (_) ___| | __| |
 | |   / _` | '_ \ / _` | '__| | | \___ \| '_ \| |/ _ \ |/ _` |
 | |__| (_| | | | | (_| | |  | |_| |___) | | | | |  __/ | (_| |
  \____\__,_|_| |_|\__,_|_|   \__, |____/|_| |_|_|\___|_|\__,_|
                              |___/          EDR  v1.0
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CanaryShield EDR - Dashboard SOC local")
    parser.add_argument("--host", default=config.HOST, help="Interfaz de escucha (por defecto 127.0.0.1)")
    parser.add_argument("--port", type=int, default=config.PORT, help="Puerto (por defecto 8000)")
    parser.add_argument("--open", action="store_true", help="Abrir el dashboard en el navegador")
    parser.add_argument("--keep", action="store_true",
                        help="No regenerar workspace_demo/ al arrancar (usa el estado existente)")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    print(BANNER)

    # 1) Entorno de prueba + Shadow Vault
    if args.keep and monitor.manifest.get("documents"):
        print("[*] Conservando el entorno demo existente (--keep)")
    else:
        result = monitor.reset_environment(reason="arranque de run.py")
        print(f"[+] workspace_demo/ preparado: {result['documents']} documentos + "
              f"{result['canaries']} archivos canario")
        print(f"[+] Shadow Vault sincronizada en {config.SHADOW_VAULT_DIR}")

    # 2) Watchdog
    monitor.start()
    print(f"[+] Watchdog vigilando {config.WORKSPACE_DIR}")
    print(f"[+] Umbral de entropía: {config.ENTROPY_THRESHOLD:.2f} bits/byte")
    print(f"[+] PID del EDR (protegido): {os.getpid()}")

    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}"
    print(f"[+] Dashboard SOC: {url}\n")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] ADVERTENCIA: escuchando fuera de localhost. Los endpoints pueden terminar procesos.\n")

    if args.open:
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()

    # 3) Servidor Uvicorn
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    finally:
        monitor.stop_simulator()
        monitor.stop()
        forensics.close()


if __name__ == "__main__":
    main()
