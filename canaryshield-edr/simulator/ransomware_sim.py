"""
Simulador EDUCATIVO y CONFINADO de ransomware para CanaryShield EDR.

    python simulator/ransomware_sim.py
    python simulator/ransomware_sim.py --delay 0.35

Qué hace:
* Recorre en orden alfabético los archivos de ``workspace_demo/`` (y SOLO de
  esa carpeta), los cifra de verdad con ``cryptography.fernet`` (AES-128-CBC
  + HMAC-SHA256), reemplaza su contenido y los renombra con ``.locked``.
* Hace una pausa de 0.35 s entre archivos para que en la sustentación se vea
  cómo CanaryShield lo intercepta tras 1 o 2 archivos.

Garantías de seguridad (cero riesgo para el resto del equipo):
1. La carpeta objetivo se calcula a partir de la ubicación de este script
   (``<proyecto>/workspace_demo``) y se exige, con ``assert`` y además con una
   comprobación explícita que sigue activa con ``python -O``, que el objetivo
   resuelto sea EXACTAMENTE esa carpeta.
2. Se rechaza el objetivo si él mismo o la carpeta del proyecto es un enlace
   simbólico, y cada archivo se resuelve a ruta absoluta y se verifica que su
   carpeta padre sea workspace_demo/.
3. Nunca se siguen enlaces simbólicos (se omiten) ni se entra en
   subcarpetas. En POSIX los archivos se abren con O_NOFOLLOW.
4. Límites de tamaño y cantidad de archivos como salvaguarda adicional.

Nota técnica: un token Fernet se entrega codificado en Base64, cuyo alfabeto
de 64 símbolos limita la entropía a ~6 bits/byte. Por eso se escribe el token
en su forma BINARIA (Base64 decodificado), que es lo que haría un ransomware
real y que eleva la entropía a ~7.9 bits/byte.
"""

from __future__ import annotations

import argparse
import base64
import os
import sys
import time
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet

PROJECT_DIR = Path(__file__).resolve().parent.parent
ALLOWED_TARGET = PROJECT_DIR / "workspace_demo"
KEYS_DIR = PROJECT_DIR / "data" / "sim_keys"
LOCKED_EXTENSION = ".locked"
DEFAULT_DELAY = 0.35
MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB
MAX_FILES = 200


class SafetyError(RuntimeError):
    """Se lanza cuando cualquier comprobación de confinamiento falla."""


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(str(a)) == os.path.normcase(str(b))


def validate_target(raw_target: str | None) -> Path:
    """Valida que el objetivo sea exactamente <proyecto>/workspace_demo/."""
    if PROJECT_DIR.is_symlink() or ALLOWED_TARGET.is_symlink():
        raise SafetyError("La carpeta del proyecto o workspace_demo/ es un enlace simbólico. Abortando.")
    allowed = ALLOWED_TARGET.resolve(strict=False)
    candidate_raw = Path(raw_target) if raw_target else ALLOWED_TARGET
    if candidate_raw.is_symlink():
        raise SafetyError(f"El objetivo '{candidate_raw}' es un enlace simbólico. Abortando.")
    candidate = candidate_raw.resolve(strict=False)

    # Validación estricta exigida: el simulador SOLO opera en workspace_demo/.
    assert _same_path(candidate, allowed), (
        f"Objetivo no permitido: {candidate}. Solo se permite {allowed}"
    )
    # Repetimos la comprobación sin assert para que siga activa con python -O.
    if not _same_path(candidate, allowed):
        raise SafetyError(f"Objetivo no permitido: {candidate}. Solo se permite {allowed}")
    if not candidate.is_dir():
        raise SafetyError(f"{candidate} no existe. Inicie CanaryShield (run.py) para crear el entorno demo.")
    return candidate


def collect_targets(workspace: Path) -> list[Path]:
    """Archivos regulares de workspace_demo/ (sin subcarpetas ni enlaces), en orden alfabético."""
    targets: list[Path] = []
    with os.scandir(workspace) as entries:
        for entry in entries:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            if entry.name.lower().endswith(LOCKED_EXTENSION):
                continue
            path = Path(entry.path).resolve(strict=True)
            assert _same_path(path.parent, workspace), f"Ruta fuera del confinamiento: {path}"
            if not _same_path(path.parent, workspace):
                raise SafetyError(f"Ruta fuera del confinamiento: {path}")
            targets.append(path)
    targets.sort(key=lambda p: p.name)
    if len(targets) > MAX_FILES:
        raise SafetyError(f"Demasiados archivos ({len(targets)}) para un entorno demo. Abortando.")
    return targets


def _open_flags(base: int) -> int:
    flags = base | getattr(os, "O_BINARY", 0)
    return flags | getattr(os, "O_NOFOLLOW", 0)


def encrypt_file(path: Path, fernet: Fernet, workspace: Path) -> Path:
    """Cifra un archivo en su sitio y lo renombra con .locked."""
    if path.is_symlink() or not _same_path(path.resolve().parent, workspace):
        raise SafetyError(f"Ruta fuera del confinamiento: {path}")
    if path.stat().st_size > MAX_FILE_SIZE:
        raise SafetyError(f"{path.name} supera el tamaño máximo permitido para la demo")

    fd = os.open(path, _open_flags(os.O_RDONLY))
    with os.fdopen(fd, "rb") as handle:
        plaintext = handle.read()

    token = fernet.encrypt(plaintext)
    ciphertext = base64.urlsafe_b64decode(token)  # Token Fernet binario (alta entropía)

    fd = os.open(path, _open_flags(os.O_WRONLY | os.O_TRUNC))
    with os.fdopen(fd, "wb") as handle:
        handle.write(ciphertext)
        handle.flush()
        os.fsync(handle.fileno())

    locked = path.with_name(path.name + LOCKED_EXTENSION)
    os.replace(path, locked)
    return locked


def save_key(key: bytes) -> Path | None:
    """Guarda la clave de la sesión (solo con fines educativos/forenses)."""
    try:
        KEYS_DIR.mkdir(parents=True, exist_ok=True)
        key_path = KEYS_DIR / f"clave_{datetime.now():%Y%m%d_%H%M%S}.key"
        key_path.write_bytes(key)
        return key_path
    except OSError:
        return None


def run(target: str | None, delay: float) -> int:
    workspace = validate_target(target)
    targets = collect_targets(workspace)
    if not targets:
        print("[sim] No hay archivos que cifrar en workspace_demo/.")
        return 0

    key = Fernet.generate_key()
    fernet = Fernet(key)
    key_path = save_key(key)

    print(f"[sim] PID {os.getpid()} | objetivo confinado: {workspace}")
    print(f"[sim] {len(targets)} archivos en cola (orden alfabético) | pausa {delay:.2f} s")
    if key_path:
        print(f"[sim] Clave Fernet de la sesión guardada en {key_path}")
    sys.stdout.flush()

    encrypted = 0
    for index, path in enumerate(targets, start=1):
        try:
            locked = encrypt_file(path, fernet, workspace)
            encrypted += 1
            print(f"[sim] ({index}/{len(targets)}) cifrado: {path.name} -> {locked.name}")
        except PermissionError:
            print(f"[sim] ({index}/{len(targets)}) BLOQUEADO por el EDR: {path.name} es de solo lectura")
        except FileNotFoundError:
            print(f"[sim] ({index}/{len(targets)}) omitido: {path.name} ya no existe")
        sys.stdout.flush()
        time.sleep(delay)

    print(f"[sim] Simulación terminada sin ser detenida: {encrypted} archivos cifrados.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulador educativo de ransomware CONFINADO a workspace_demo/")
    parser.add_argument("--target", default=None,
                        help="Carpeta objetivo (solo se acepta <proyecto>/workspace_demo)")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help="Pausa entre archivos en segundos (por defecto 0.35)")
    args = parser.parse_args()
    if not 0.0 <= args.delay <= 10.0:
        parser.error("--delay debe estar entre 0 y 10 segundos")
    try:
        return run(args.target, args.delay)
    except (SafetyError, AssertionError) as exc:
        print(f"[sim] ABORTADO POR SEGURIDAD: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
