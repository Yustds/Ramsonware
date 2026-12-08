"""
Configuración central de CanaryShield EDR.

Todas las rutas se calculan de forma absoluta a partir de la ubicación de este
archivo, de modo que el sistema funciona igual en Windows y en Linux sin
importar desde qué directorio se ejecute ``run.py``.
"""

from __future__ import annotations

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Rutas del proyecto
# ---------------------------------------------------------------------------
BASE_DIR: Path = Path(__file__).resolve().parent.parent
APP_DIR: Path = BASE_DIR / "app"
STATIC_DIR: Path = BASE_DIR / "static"
TEMPLATES_DIR: Path = BASE_DIR / "templates"
SIMULATOR_PATH: Path = BASE_DIR / "simulator" / "ransomware_sim.py"

# Carpeta monitoreada (entorno de prueba) y bóveda aislada de respaldo
WORKSPACE_DIR: Path = BASE_DIR / "workspace_demo"
SHADOW_VAULT_DIR: Path = BASE_DIR / "shadow_vault"
VAULT_MANIFEST: Path = SHADOW_VAULT_DIR / "manifest.json"

# Datos de ejecución: base forense SQLite, logs del simulador, claves demo
DATA_DIR: Path = BASE_DIR / "data"
FORENSICS_DB: Path = DATA_DIR / "forensics.db"
SIMULATOR_LOG: Path = DATA_DIR / "simulator_output.log"
SIMULATOR_KEYS_DIR: Path = DATA_DIR / "sim_keys"

# ---------------------------------------------------------------------------
# Servidor web (solo localhost: los endpoints pueden terminar procesos)
# ---------------------------------------------------------------------------
HOST: str = os.environ.get("CANARYSHIELD_HOST", "127.0.0.1")
PORT: int = int(os.environ.get("CANARYSHIELD_PORT", "8000"))
POLL_INTERVAL_MS: int = 800

# ---------------------------------------------------------------------------
# Parámetros de detección
# ---------------------------------------------------------------------------
# Umbral de entropía de Shannon (bits/byte) a partir del cual se considera
# que el contenido de un archivo está cifrado o comprimido.
ENTROPY_THRESHOLD: float = 7.50
# Límite inferior de la franja "amarilla" (sospechosa) en el dashboard.
ENTROPY_WARNING: float = 6.50

# Extensiones típicas que añaden las familias de ransomware.
SUSPICIOUS_EXTENSIONS: tuple[str, ...] = (".locked", ".enc", ".crypt")

# Archivos canario (honeypots). Los nombres están elegidos para quedar al
# INICIO ("!" ordena antes que dígitos y letras) y al FINAL ("zz_") del orden
# alfabético, que es como recorren los directorios la mayoría de ransomware.
CANARY_FILES: tuple[str, ...] = (
    "!000_claves_bancarias.txt",
    "!001_nomina_confidencial.csv",
    "zz_respaldo_llaves.json",
)

# Período de gracia (segundos) tras una operación interna (reinicio o
# restauración) durante el cual se ignoran los eventos generados por el
# propio EDR al reescribir archivos.
MAINTENANCE_GRACE_SECONDS: float = 1.0

# ---------------------------------------------------------------------------
# Contención: lista blanca de procesos que JAMÁS se deben terminar
# ---------------------------------------------------------------------------
# PIDs reservados por el sistema operativo:
#   0 -> System Idle Process (Windows) / swapper (Linux)
#   1 -> init / systemd (Linux) / launchd (macOS)
#   4 -> System (kernel de Windows)
PROTECTED_PIDS: frozenset[int] = frozenset({0, 1, 2, 4})

# Nombres de procesos críticos (comparación en minúsculas).
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        # Windows
        "explorer.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
        "csrss.exe", "smss.exe", "lsass.exe", "services.exe", "system",
        "registry", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe",
        "system idle process", "memory compression", "sihost.exe",
        "taskhostw.exe", "conhost.exe", "runtimebroker.exe",
        # Linux / Unix
        "systemd", "init", "kthreadd", "systemd-journald", "systemd-logind",
        "systemd-udevd", "dbus-daemon", "sshd", "login", "gnome-shell",
        "xorg", "xwayland", "pipewire", "pulseaudio", "networkmanager",
        # macOS
        "launchd", "kernel_task", "windowserver", "loginwindow", "finder",
    }
)

# Firma (en la línea de comandos) del simulador educativo.
SIMULATOR_SIGNATURE: str = "ransomware_sim.py"

# Presupuesto máximo (segundos) para la búsqueda de manejadores abiertos
# sobre workspace_demo/ con psutil. Evita que el escaneo bloquee el EDR en
# equipos con muchos procesos.
HANDLE_SCAN_BUDGET_SECONDS: float = 2.0


def ensure_runtime_dirs() -> None:
    """Crea las carpetas de ejecución si no existen."""
    for directory in (WORKSPACE_DIR, SHADOW_VAULT_DIR, DATA_DIR, SIMULATOR_KEYS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
