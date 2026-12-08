"""
Motor de contención de CanaryShield EDR.

Responsabilidades:

1. Identificar los procesos responsables de un ataque:
   a) Intérpretes de Python cuya línea de comandos ejecuta la firma del
      simulador (``ransomware_sim.py``). Es el pase más rápido.
   b) Cualquier proceso (Python o externo) que mantenga manejadores de
      archivo abiertos sobre ``workspace_demo/``.
2. Terminarlos con ``psutil.Process.kill()`` midiendo el tiempo de reacción
   en milisegundos.
3. Aplicar un **bloqueo preventivo**: marcar como solo-lectura los archivos
   que siguen íntegros para frenar cualquier escritura posterior hasta que
   el analista restaure el entorno.

REGLA CRÍTICA DE SEGURIDAD: jamás se termina el propio proceso del EDR
(``os.getpid()``), ninguno de sus procesos ancestros (padre, shell que lo
lanzó, etc.), los PIDs reservados del sistema ni procesos críticos del
sistema operativo (explorer.exe, systemd, init, svchost.exe, wininit.exe...).
"""

from __future__ import annotations

import os
import stat
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

import psutil

from . import config

PYTHON_NAME_HINTS = ("python", "py.exe", "pythonw")


@dataclass
class KilledProcess:
    pid: int
    name: str
    executable: str
    cmdline: str
    reason: str
    reaction_ms: float


@dataclass
class ContainmentResult:
    killed: list[KilledProcess] = field(default_factory=list)
    skipped_protected: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    locked_files: int = 0
    total_ms: float = 0.0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["killed"] = [asdict(k) for k in self.killed]
        return data


def _norm(path: str | Path) -> str:
    """Normaliza una ruta para comparar (absoluta + mayúsculas en Windows)."""
    return os.path.normcase(os.path.abspath(str(path)))


class ContainmentEngine:
    """Detección y terminación segura de procesos sospechosos."""

    def __init__(self, workspace: Path | None = None) -> None:
        self.workspace = Path(workspace or config.WORKSPACE_DIR).resolve()
        self.workspace_norm = _norm(self.workspace)
        self.self_pid = os.getpid()
        self.protected_pids = self._build_protected_pids()

    # ------------------------------------------------------------ lista blanca
    def _build_protected_pids(self) -> set[int]:
        """PIDs que nunca se tocan: el EDR, toda su cadena de ancestros y los PIDs del SO."""
        protected = set(config.PROTECTED_PIDS)
        protected.add(self.self_pid)
        protected.add(os.getppid())
        try:
            for ancestor in psutil.Process(self.self_pid).parents():
                protected.add(ancestor.pid)
        except (psutil.Error, OSError):
            pass
        return protected

    def is_protected(self, proc: psutil.Process, name: str | None = None) -> tuple[bool, str]:
        """Devuelve (True, motivo) si el proceso está en la lista blanca."""
        if proc.pid in self.protected_pids:
            if proc.pid == self.self_pid:
                return True, "proceso del propio EDR"
            if proc.pid == os.getppid():
                return True, "proceso padre del EDR"
            return True, "PID protegido (sistema o ancestro del EDR)"
        try:
            proc_name = (name or proc.name() or "").lower()
        except (psutil.Error, OSError):
            proc_name = ""
        if proc_name in config.PROTECTED_PROCESS_NAMES:
            return True, f"proceso crítico del sistema ({proc_name})"
        return False, ""

    # --------------------------------------------------------------- búsqueda
    @staticmethod
    def _cmdline_matches(cmdline: Iterable[str] | None) -> bool:
        if not cmdline:
            return False
        signature = config.SIMULATOR_SIGNATURE.lower()
        return any((part or "").lower().replace("\\", "/").endswith(signature) for part in cmdline)

    def _touches_workspace(self, proc: psutil.Process) -> bool:
        """True si el proceso tiene manejadores abiertos o su cwd dentro de workspace_demo/."""
        try:
            for handle in proc.open_files():
                path = _norm(handle.path)
                if path == self.workspace_norm or path.startswith(self.workspace_norm + os.sep):
                    return True
        except (psutil.Error, OSError):
            return False
        return False

    def find_simulator_processes(self) -> list[psutil.Process]:
        """
        Pase rápido: intérpretes de Python cuya línea de comandos ejecuta el
        simulador. Se limita a intérpretes para no confundir, por ejemplo, un
        editor de texto que tenga abierto ``ransomware_sim.py``.
        """
        found: list[psutil.Process] = []
        for proc in psutil.process_iter(["pid", "name"]):
            name = (proc.info.get("name") or "").lower()
            if proc.pid in self.protected_pids or not any(h in name for h in PYTHON_NAME_HINTS):
                continue
            try:
                if self._cmdline_matches(proc.cmdline()):
                    found.append(proc)
            except (psutil.Error, OSError):
                continue
        return found

    def find_handle_holders(self, exclude: set[int]) -> list[psutil.Process]:
        """
        Pase profundo: cualquier proceso con manejadores abiertos sobre
        workspace_demo/. Limitado por un presupuesto de tiempo.
        """
        deadline = time.perf_counter() + config.HANDLE_SCAN_BUDGET_SECONDS
        holders: list[psutil.Process] = []
        for proc in psutil.process_iter(["pid", "name"]):
            if time.perf_counter() > deadline:
                break
            if proc.pid in exclude or proc.pid in self.protected_pids:
                continue
            if self._touches_workspace(proc):
                holders.append(proc)
        return holders

    # -------------------------------------------------------------- terminación
    def _kill(self, proc: psutil.Process, reason: str, t0: float, result: ContainmentResult) -> None:
        protected, why = self.is_protected(proc)
        if protected:
            result.skipped_protected.append({"pid": proc.pid, "reason": why})
            return
        try:
            with proc.oneshot():
                name = proc.name()
                try:
                    exe = proc.exe()
                except (psutil.Error, OSError):
                    exe = ""
                try:
                    cmdline = " ".join(proc.cmdline())
                except (psutil.Error, OSError):
                    cmdline = ""
            proc.kill()
            reaction_ms = (time.perf_counter() - t0) * 1000.0
            try:
                proc.wait(timeout=1.0)
            except (psutil.Error, OSError):
                pass
            result.killed.append(
                KilledProcess(
                    pid=proc.pid, name=name, executable=exe, cmdline=cmdline,
                    reason=reason, reaction_ms=round(reaction_ms, 2),
                )
            )
        except psutil.NoSuchProcess:
            pass  # Terminó por sí mismo antes de que lo alcanzáramos
        except psutil.AccessDenied as exc:
            result.errors.append(f"Acceso denegado al terminar PID {proc.pid}: {exc}")
        except (psutil.Error, OSError) as exc:
            result.errors.append(f"Error al terminar PID {proc.pid}: {exc}")

    def contain(self, t0: float | None = None, deep_scan: bool = True) -> ContainmentResult:
        """
        Ejecuta la contención completa. ``t0`` es el instante (perf_counter)
        en que se detectó el evento, para medir el tiempo de reacción real.
        """
        t0 = t0 if t0 is not None else time.perf_counter()
        result = ContainmentResult()

        # 1) Firma del simulador: se elimina lo antes posible.
        for proc in self.find_simulator_processes():
            self._kill(proc, f"intérprete ejecutando '{config.SIMULATOR_SIGNATURE}'", t0, result)

        # 2) Procesos con manejadores abiertos en workspace_demo/.
        if deep_scan:
            already = {k.pid for k in result.killed}
            for proc in self.find_handle_holders(exclude=already):
                self._kill(proc, "manejador abierto sobre workspace_demo/", t0, result)

        result.total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return result

    # ------------------------------------------------------ bloqueo preventivo
    def preventive_lock(self, keep: Iterable[str]) -> int:
        """
        Marca como solo-lectura los archivos íntegros indicados en ``keep``
        (nombres dentro de workspace_demo/). Devuelve cuántos se bloquearon.
        """
        locked = 0
        for name in keep:
            path = self.workspace / name
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
                locked += 1
            except OSError:
                continue
        return locked

    def release_lock(self) -> None:
        """Devuelve permisos de escritura a todos los archivos de workspace_demo/."""
        if not self.workspace.is_dir():
            return
        for entry in os.scandir(self.workspace):
            try:
                if entry.is_file(follow_symlinks=False):
                    os.chmod(entry.path, stat.S_IREAD | stat.S_IWRITE | stat.S_IRGRP | stat.S_IROTH)
            except OSError:
                continue


def describe_platform() -> str:
    return f"{sys.platform} / psutil {psutil.__version__}"
