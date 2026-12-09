"""
Monitor en tiempo real de CanaryShield EDR.

Contiene:

* Generador del entorno de prueba: 13 documentos de oficina realistas
  (.csv, .txt, .json, .sql, .log) de entropía baja/media y 3 archivos
  canario estratégicamente nombrados.
* Gestión de la Shadow Vault: copia aislada de los documentos legítimos con
  su manifiesto de hashes SHA-256, y restauración verificada.
* Observador ``watchdog`` que intercepta creaciones, modificaciones,
  renombrados y eliminaciones en ``workspace_demo/`` y aplica las reglas de
  detección conductual.
* ``EDRMonitor``: estado global del EDR (protección activa / amenaza
  neutralizada), coordinación con el motor de contención y el registro
  forense, e instantáneas para el dashboard.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from watchdog.events import (
    FileSystemEvent,
    FileSystemEventHandler,
    FileSystemMovedEvent,
)
from watchdog.observers import Observer

from . import config
from .containment import ContainmentEngine
from .entropy import analyze_file, sha256_bytes, shannon_entropy
from .forensics import ForensicsLogger, now_iso

# ===========================================================================
# 1. Generación de contenido realista (determinista, baja/media entropía)
# ===========================================================================
NOMBRES = ["Ana", "Luis", "María", "Carlos", "Lucía", "Jorge", "Valentina", "Andrés",
           "Camila", "Felipe", "Daniela", "Santiago", "Isabel", "Mateo", "Paula", "Diego"]
APELLIDOS = ["García", "Rodríguez", "Martínez", "López", "González", "Pérez", "Sánchez",
             "Ramírez", "Torres", "Flores", "Rivera", "Gómez", "Díaz", "Vargas", "Castro"]
CIUDADES = ["Bogotá", "Medellín", "Cali", "Barranquilla", "Cartagena", "Bucaramanga",
            "Pereira", "Manizales"]
AREAS = ["Contabilidad", "Ventas", "Recursos Humanos", "TI", "Logística", "Gerencia", "Compras"]
PRODUCTOS = ["Portátil 14in", "Monitor 24in", "Teclado mecánico", "Mouse inalámbrico",
             "Silla ergonómica", "Escritorio", "Impresora láser", "Router WiFi 6",
             "Disco SSD 1TB", "Memoria RAM 16GB", "Cámara web HD", "Diadema USB"]


def _rng(seed: str) -> random.Random:
    return random.Random(f"canaryshield::{seed}")


def _persona(r: random.Random) -> tuple[str, str]:
    return r.choice(NOMBRES), r.choice(APELLIDOS)


def gen_clientes_csv() -> str:
    r = _rng("clientes")
    lines = ["id_cliente,nombre,apellido,ciudad,email,telefono,saldo_cop,estado"]
    for i in range(1, 91):
        n, a = _persona(r)
        lines.append(
            f"CL-{i:04d},{n},{a},{r.choice(CIUDADES)},{n.lower()}.{a.lower()}@correo.com,"
            f"300{r.randint(1000000, 9999999)},{r.randint(0, 900) * 1000},"
            f"{r.choice(['activo', 'activo', 'activo', 'moroso', 'inactivo'])}"
        )
    return "\n".join(lines) + "\n"


def gen_inventario_csv() -> str:
    r = _rng("inventario")
    lines = ["sku,producto,bodega,cantidad,costo_unitario,proveedor,ultima_revision"]
    base = datetime(2024, 1, 2)
    for i in range(1, 81):
        lines.append(
            f"SKU-{1000 + i},{r.choice(PRODUCTOS)},Bodega {r.choice(['Norte', 'Sur', 'Centro'])},"
            f"{r.randint(0, 250)},{r.randint(20, 900) * 1000},PROV-{r.randint(1, 15):03d},"
            f"{(base + timedelta(days=r.randint(0, 330))).date()}"
        )
    return "\n".join(lines) + "\n"


def gen_ventas_csv() -> str:
    r = _rng("ventas")
    lines = ["trimestre,mes,region,vendedor,unidades,ingresos_cop,meta_cumplida"]
    meses = ["enero", "febrero", "marzo", "abril", "mayo", "junio",
             "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"]
    for idx, mes in enumerate(meses):
        for region in ("Andina", "Caribe", "Pacífico", "Orinoquía"):
            n, a = _persona(r)
            unidades = r.randint(40, 400)
            lines.append(
                f"Q{idx // 3 + 1},{mes},{region},{n} {a},{unidades},"
                f"{unidades * r.randint(80, 200) * 1000},{r.choice(['si', 'si', 'no'])}"
            )
    return "\n".join(lines) + "\n"


def gen_proveedores_json() -> str:
    r = _rng("proveedores")
    proveedores = []
    for i in range(1, 16):
        n, a = _persona(r)
        proveedores.append({
            "codigo": f"PROV-{i:03d}",
            "razon_social": f"Distribuidora {a} y Asociados S.A.S.",
            "nit": f"900{r.randint(100000, 999999)}-{r.randint(0, 9)}",
            "ciudad": r.choice(CIUDADES),
            "contacto": {"nombre": f"{n} {a}", "telefono": f"601{r.randint(1000000, 9999999)}"},
            "plazo_pago_dias": r.choice([30, 45, 60, 90]),
            "categoria": r.choice(["tecnología", "mobiliario", "papelería", "servicios"]),
            "activo": r.random() > 0.15,
        })
    return json.dumps({"empresa": "Comercializadora Andina S.A.S.", "proveedores": proveedores},
                      ensure_ascii=False, indent=2) + "\n"


def gen_config_erp_json() -> str:
    data = {
        "aplicacion": "ERP Corporativo",
        "version": "4.2.1",
        "entorno": "produccion",
        "base_datos": {"motor": "postgresql", "host": "db.interno.local", "puerto": 5432,
                       "nombre": "erp_prod", "pool_conexiones": 20, "timeout_segundos": 30},
        "modulos": {area.lower().replace(" ", "_"): {"habilitado": True, "usuarios_max": 25}
                    for area in AREAS},
        "respaldo": {"frecuencia": "diaria", "hora": "02:00", "retencion_dias": 30,
                     "destino": "\\\\nas01\\respaldos\\erp"},
        "seguridad": {"mfa_obligatorio": True, "bloqueo_intentos": 5,
                      "expiracion_sesion_minutos": 15, "politica_contrasena": "min 12 caracteres"},
        "registro": {"nivel": "INFO", "ruta": "/var/log/erp/erp.log", "rotacion_mb": 50},
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def gen_empleados_json() -> str:
    r = _rng("empleados")
    empleados = []
    for i in range(1, 31):
        n, a = _persona(r)
        empleados.append({
            "id": f"EMP-{i:03d}", "nombre": f"{n} {a}", "area": r.choice(AREAS),
            "cargo": r.choice(["Analista", "Coordinador", "Asistente", "Jefe", "Especialista"]),
            "extension": 2000 + i, "correo": f"{n.lower()}.{a.lower()}@empresa.local",
            "sede": r.choice(CIUDADES),
        })
    return json.dumps({"directorio": empleados}, ensure_ascii=False, indent=2) + "\n"


def gen_respaldo_sql() -> str:
    r = _rng("respaldo_sql")
    out = [
        "-- Respaldo lógico de la tabla clientes",
        "-- Generado por pg_dump 15.4 - base erp_prod",
        "BEGIN;",
        "CREATE TABLE IF NOT EXISTS clientes (",
        "    id_cliente VARCHAR(10) PRIMARY KEY,",
        "    nombre VARCHAR(60) NOT NULL,",
        "    ciudad VARCHAR(40),",
        "    saldo NUMERIC(14,2) DEFAULT 0",
        ");",
    ]
    for i in range(1, 71):
        n, a = _persona(r)
        out.append(
            f"INSERT INTO clientes (id_cliente, nombre, ciudad, saldo) VALUES "
            f"('CL-{i:04d}', '{n} {a}', '{r.choice(CIUDADES)}', {r.randint(0, 900000)}.00);"
        )
    out.append("COMMIT;")
    return "\n".join(out) + "\n"


def gen_esquema_sql() -> str:
    tablas = {
        "facturas": ["id SERIAL PRIMARY KEY", "numero VARCHAR(20) UNIQUE NOT NULL",
                     "id_cliente VARCHAR(10) REFERENCES clientes(id_cliente)",
                     "fecha_emision DATE NOT NULL", "subtotal NUMERIC(14,2)",
                     "iva NUMERIC(14,2)", "total NUMERIC(14,2)", "estado VARCHAR(15)"],
        "detalle_factura": ["id SERIAL PRIMARY KEY", "id_factura INTEGER REFERENCES facturas(id)",
                            "sku VARCHAR(12)", "cantidad INTEGER", "precio_unitario NUMERIC(12,2)"],
        "pagos": ["id SERIAL PRIMARY KEY", "id_factura INTEGER REFERENCES facturas(id)",
                  "fecha_pago DATE", "medio VARCHAR(20)", "valor NUMERIC(14,2)"],
        "notas_credito": ["id SERIAL PRIMARY KEY", "id_factura INTEGER REFERENCES facturas(id)",
                          "motivo TEXT", "valor NUMERIC(14,2)", "fecha DATE"],
    }
    out = ["-- Esquema del módulo de facturación electrónica", "-- Motor: PostgreSQL 15", ""]
    for nombre, columnas in tablas.items():
        out.append(f"CREATE TABLE {nombre} (")
        out.append(",\n".join(f"    {c}" for c in columnas))
        out.append(");")
        out.append(f"CREATE INDEX idx_{nombre}_id ON {nombre} (id);")
        out.append(f"COMMENT ON TABLE {nombre} IS 'Tabla {nombre} del módulo de facturación';")
        out.append("")
    out.append("CREATE VIEW v_cartera AS")
    out.append("    SELECT f.id_cliente, SUM(f.total) - COALESCE(SUM(p.valor), 0) AS saldo")
    out.append("    FROM facturas f LEFT JOIN pagos p ON p.id_factura = f.id")
    out.append("    GROUP BY f.id_cliente;")
    out.append("")
    out.append("GRANT SELECT ON ALL TABLES IN SCHEMA public TO rol_auditoria;")
    out.append("GRANT SELECT, INSERT, UPDATE ON facturas, detalle_factura, pagos TO rol_facturacion;")
    return "\n".join(out) + "\n"


def gen_acta_txt() -> str:
    return """ACTA DE REUNIÓN DE JUNTA DIRECTIVA N.° 042
Fecha: 14 de marzo de 2024
Lugar: Sala de juntas, sede principal
Asistentes: Gerencia General, Dirección Financiera, Dirección de TI, Revisoría Fiscal

1. VERIFICACIÓN DEL QUÓRUM
Se verifica la asistencia de la totalidad de los miembros de la junta y se
declara quórum para deliberar y decidir.

2. INFORME DE GESTIÓN DEL TRIMESTRE
La gerencia presenta el informe de ventas del primer trimestre. Las ventas
crecieron un 12 % frente al mismo periodo del año anterior, impulsadas por la
región Caribe. Se recomienda reforzar el inventario de equipos de cómputo.

3. SEGURIDAD DE LA INFORMACIÓN
La Dirección de TI informa sobre el aumento de ataques de ransomware dirigidos
a empresas del sector. Se aprueba la implementación de una solución de
detección temprana basada en archivos canario y análisis de entropía, junto con
copias de respaldo aisladas (shadow vault) verificadas mediante hashes SHA-256.

4. PRESUPUESTO 2024
Se aprueba el presupuesto de inversión en tecnología por un valor equivalente
al 4 % de los ingresos operacionales. Se asigna una partida a capacitación del
personal en prevención de phishing.

5. PROPOSICIONES Y VARIOS
Se propone realizar simulacros trimestrales de respuesta a incidentes. La
propuesta es aprobada por unanimidad.

Siendo las 11:45 a. m. se da por terminada la reunión.

_____________________________          _____________________________
Presidente de la Junta                 Secretario de la Junta
"""


def gen_politica_txt() -> str:
    secciones = [
        ("OBJETIVO", "Establecer los lineamientos para proteger la confidencialidad, "
                     "integridad y disponibilidad de la información de la organización."),
        ("ALCANCE", "Aplica a todos los empleados, contratistas y terceros que tengan acceso "
                    "a los sistemas de información y a los datos de la organización."),
        ("CLASIFICACIÓN DE LA INFORMACIÓN", "La información se clasifica en pública, interna, "
                                            "confidencial y restringida. Cada dueño de proceso es "
                                            "responsable de clasificar sus activos."),
        ("CONTROL DE ACCESO", "El acceso se otorga bajo el principio de mínimo privilegio. "
                              "Las cuentas privilegiadas requieren autenticación multifactor."),
        ("COPIAS DE RESPALDO", "Se realizan copias diarias, se almacenan fuera de línea y se "
                               "verifica su integridad mediante funciones hash criptográficas."),
        ("GESTIÓN DE INCIDENTES", "Todo incidente debe reportarse al equipo de seguridad en un "
                                  "plazo máximo de una hora. El SOC registra evidencia forense."),
        ("USO ACEPTABLE", "Está prohibido instalar software no autorizado, desactivar el antivirus "
                          "o compartir credenciales por correo electrónico."),
        ("SANCIONES", "El incumplimiento de esta política acarrea sanciones disciplinarias de "
                      "acuerdo con el reglamento interno de trabajo."),
    ]
    out = ["POLÍTICA DE SEGURIDAD DE LA INFORMACIÓN", "Versión 3.1 - Aprobada por la Junta Directiva", ""]
    for idx, (titulo, texto) in enumerate(secciones, start=1):
        out.append(f"{idx}. {titulo}")
        out.append(texto)
        out.append("")
    return "\n".join(out)


def gen_access_log() -> str:
    r = _rng("access_log")
    rutas = ["/", "/login", "/dashboard", "/api/clientes", "/api/facturas", "/static/app.css",
             "/static/app.js", "/reportes/ventas", "/logout", "/api/inventario"]
    agentes = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Mozilla/5.0 (X11; Linux x86_64)"]
    base = datetime(2024, 3, 14, 8, 0, 0)
    out = []
    for i in range(110):
        ts = base + timedelta(seconds=i * r.randint(5, 40))
        out.append(
            f"192.168.1.{r.randint(10, 60)} - - [{ts:%d/%b/%Y:%H:%M:%S} -0500] "
            f"\"{r.choice(['GET', 'GET', 'GET', 'POST'])} {r.choice(rutas)} HTTP/1.1\" "
            f"{r.choice([200, 200, 200, 200, 302, 404])} {r.randint(200, 9000)} \"-\" \"{r.choice(agentes)}\""
        )
    return "\n".join(out) + "\n"


def gen_auditoria_log() -> str:
    r = _rng("auditoria")
    acciones = ["INICIO_SESION", "CIERRE_SESION", "CONSULTA_REPORTE", "EXPORTAR_CSV",
                "CAMBIO_CONTRASENA", "INTENTO_FALLIDO", "ACTUALIZAR_REGISTRO"]
    base = datetime(2024, 3, 14, 7, 30, 0)
    out = []
    for i in range(100):
        n, a = _persona(r)
        ts = base + timedelta(minutes=i * 3)
        accion = r.choice(acciones)
        nivel = "WARN" if accion == "INTENTO_FALLIDO" else "INFO"
        out.append(f"{ts:%Y-%m-%d %H:%M:%S} [{nivel}] usuario={n.lower()}.{a.lower()} "
                   f"accion={accion} modulo={r.choice(AREAS)} resultado=OK")
    return "\n".join(out) + "\n"


def gen_memorando_txt() -> str:
    return """MEMORANDO INTERNO GG-118
Para: Todo el personal
De: Gerencia General
Asunto: Cierre contable y vacaciones colectivas

Cordial saludo.

Se informa que el cierre contable del año se realizará el 27 de diciembre.
Todas las áreas deben radicar sus facturas y legalizaciones de gastos a más
tardar el 20 de diciembre ante el área de Contabilidad.

Las vacaciones colectivas iniciarán el 28 de diciembre y finalizarán el 8 de
enero. Durante este periodo el área de TI mantendrá un turno de guardia para
atender incidentes críticos de seguridad.

Recuerde no abrir archivos adjuntos de remitentes desconocidos y reportar
cualquier correo sospechoso a la mesa de ayuda.

Atentamente,
Gerencia General
"""


DEMO_FILES: dict[str, Callable[[], str]] = {
    "acta_reunion_junta.txt": gen_acta_txt,
    "auditoria_sistema.log": gen_auditoria_log,
    "clientes_2024.csv": gen_clientes_csv,
    "config_erp.json": gen_config_erp_json,
    "directorio_empleados.json": gen_empleados_json,
    "esquema_facturacion.sql": gen_esquema_sql,
    "inventario_bodega.csv": gen_inventario_csv,
    "memorando_gerencia.txt": gen_memorando_txt,
    "politica_seguridad.txt": gen_politica_txt,
    "proveedores.json": gen_proveedores_json,
    "respaldo_clientes.sql": gen_respaldo_sql,
    "servidor_web_access.log": gen_access_log,
    "ventas_trimestrales.csv": gen_ventas_csv,
}


# ---------------------------------------------------------------- canarios
def gen_canary_claves() -> str:
    r = _rng("canary_claves")
    out = ["CLAVES DE ACCESO A BANCA EMPRESARIAL - USO EXCLUSIVO TESORERÍA",
           "NO COMPARTIR - DOCUMENTO CONFIDENCIAL", ""]
    for banco in ("Banco Nacional", "Banco de Occidente Demo", "Banco Andino", "Cooperativa Central"):
        out.append(f"[{banco}]")
        out.append(f"usuario_empresa = TESORERIA{r.randint(10, 99)}")
        out.append(f"clave_portal    = Canario-{r.randint(1000, 9999)}-Señuelo")
        out.append(f"token_serial    = TK-{r.randint(100000, 999999)}")
        out.append(f"cuenta_corriente = 0{r.randint(100, 999)}-{r.randint(100000, 999999)}-{r.randint(10, 99)}")
        out.append("")
    out.append("# Archivo señuelo de CanaryShield EDR: cualquier modificación dispara una alerta.")
    out.append("# " + "Registro de auditoría de accesos al documento. " * 20)
    for i in range(30):
        out.append(f"acceso_{i:02d} = tesoreria@empresa.local consulta lectura autorizada")
    return "\n".join(out) + "\n"


def gen_canary_nomina() -> str:
    r = _rng("canary_nomina")
    lines = ["cedula,nombre,cargo,salario_basico,bonificacion,cuenta_nomina,banco"]
    for _ in range(45):
        n, a = _persona(r)
        lines.append(
            f"{r.randint(10000000, 1099999999)},{n} {a},{r.choice(['Gerente', 'Director', 'Analista', 'Jefe'])},"
            f"{r.randint(3, 25) * 1000000},{r.randint(0, 5) * 500000},"
            f"{r.randint(1000000000, 9999999999)},Banco Nacional"
        )
    return "\n".join(lines) + "\n"


def gen_canary_llaves() -> str:
    r = _rng("canary_llaves")
    data = {
        "descripcion": "Respaldo de llaves maestras de servidores - CONFIDENCIAL",
        "generado": "2024-03-01T02:00:00",
        "llaves": [
            {"servidor": f"srv-{nombre}-{i:02d}.interno.local",
             "usuario": "administrador",
             "contrasena": f"Senuelo-{nombre}-{r.randint(1000, 9999)}",
             "ssh_fingerprint": ":".join(f"{r.randint(0, 255):02x}" for _ in range(8))}
            for i, nombre in enumerate(("erp", "nas", "dc", "web", "db", "mail", "vpn", "backup",
                                        "erp", "nas", "dc", "web", "db", "mail", "vpn", "backup"))
        ],
        "nota": "Archivo canario de CanaryShield EDR. Su modificación indica actividad maliciosa.",
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


CANARY_GENERATORS: dict[str, Callable[[], str]] = {
    config.CANARY_FILES[0]: gen_canary_claves,
    config.CANARY_FILES[1]: gen_canary_nomina,
    config.CANARY_FILES[2]: gen_canary_llaves,
}


# ===========================================================================
# 2. Utilidades de rutas seguras
# ===========================================================================
def is_inside(path: Path, root: Path) -> bool:
    """True si ``path`` (resuelto) está dentro de ``root`` (resuelto)."""
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def has_suspicious_extension(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(ext) for ext in config.SUSPICIOUS_EXTENSIONS)


def strip_suspicious_extension(name: str) -> str:
    lower = name.lower()
    for ext in config.SUSPICIOUS_EXTENSIONS:
        if lower.endswith(ext):
            return name[: -len(ext)]
    return name


# ===========================================================================
# 3. Manejador de eventos watchdog
# ===========================================================================
class WorkspaceEventHandler(FileSystemEventHandler):
    """Traduce eventos del sistema de archivos a análisis del EDR."""

    def __init__(self, monitor: "EDRMonitor") -> None:
        super().__init__()
        self.monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.analyze_event("creado", str(event.src_path), None, time.perf_counter())

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.analyze_event("modificado", str(event.src_path), None, time.perf_counter())

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.analyze_event("eliminado", str(event.src_path), None, time.perf_counter())

    def on_moved(self, event: FileSystemMovedEvent) -> None:  # type: ignore[override]
        if not event.is_directory:
            self.monitor.analyze_event(
                "renombrado", str(event.src_path), str(event.dest_path), time.perf_counter()
            )


# ===========================================================================
# 4. Núcleo del EDR
# ===========================================================================
class EDRMonitor:
    """Estado global, reglas de detección, Shadow Vault y orquestación."""

    STATE_ACTIVE = "PROTECCION_ACTIVA"
    STATE_NEUTRALIZED = "AMENAZA_NEUTRALIZADA"
    STATE_ALERT = "ALERTA_CRITICA"

    def __init__(self, forensics: ForensicsLogger) -> None:
        config.ensure_runtime_dirs()
        self.workspace = config.WORKSPACE_DIR.resolve()
        self.vault = config.SHADOW_VAULT_DIR.resolve()
        self.forensics = forensics
        self.containment = ContainmentEngine(self.workspace)

        self._lock = threading.RLock()
        self._observer: Any = None
        self._maintenance_until = 0.0
        self._maintenance_depth = 0
        self._fingerprint_cache: dict[str, tuple[int, int, Any]] = {}
        self._alerted: set[tuple[str, str]] = set()
        self._sim_process: subprocess.Popen | None = None
        self._killed_pids: set[int] = set()

        self.state = self.STATE_ACTIVE
        self.lockdown = False
        self.threats_blocked = 0
        self.alerts_session = 0
        self.last_incident: dict[str, Any] | None = None
        self.started_at = now_iso()
        self.manifest: dict[str, Any] = self._load_manifest()

    # ----------------------------------------------------------- mantenimiento
    def _begin_maintenance(self) -> None:
        with self._lock:
            self._maintenance_depth += 1

    def _end_maintenance(self) -> None:
        with self._lock:
            self._maintenance_depth = max(0, self._maintenance_depth - 1)
            self._maintenance_until = time.monotonic() + config.MAINTENANCE_GRACE_SECONDS

    def in_maintenance(self) -> bool:
        return self._maintenance_depth > 0 or time.monotonic() < self._maintenance_until

    # ---------------------------------------------------------------- observer
    def start(self) -> None:
        """Arranca el observador watchdog (idempotente)."""
        with self._lock:
            if self._observer is not None:
                return
            if not self.manifest.get("documents"):
                self.reset_environment(reason="primer arranque")
            observer = Observer()
            observer.schedule(WorkspaceEventHandler(self), str(self.workspace), recursive=False)
            observer.daemon = True
            observer.start()
            self._observer = observer
        self.forensics.log_event(
            "SUCCESS", "SISTEMA",
            f"Watchdog activo sobre {self.workspace} | umbral de entropía "
            f"{config.ENTROPY_THRESHOLD:.2f} bits/byte | PID del EDR {os.getpid()}",
        )

    def stop(self) -> None:
        with self._lock:
            observer, self._observer = self._observer, None
        if observer is not None:
            observer.stop()
            observer.join(timeout=3)

    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    # ============================================================ DETECCIÓN
    def analyze_event(self, kind: str, src: str, dest: str | None, t0: float) -> None:
        """Aplica las reglas de detección a un evento del sistema de archivos."""
        if self.in_maintenance():
            return
        src_path = Path(src)
        dest_path = Path(dest) if dest else None
        src_name = src_path.name
        dest_name = dest_path.name if dest_path else None
        canaries = self.manifest.get("canaries", {})

        # --- Regla A: archivo canario tocado --------------------------------
        if src_name in canaries:
            if kind in ("eliminado", "renombrado"):
                detalle = f" → {dest_name}" if dest_name else ""
                self._trigger(
                    rule=f"CANARIO {kind.upper()}",
                    message=f"Archivo canario '{src_name}' {kind}{detalle}",
                    path=dest or src, t0=t0,
                )
                return
            if kind in ("modificado", "creado"):
                fp = self._safe_fingerprint(src_path)
                if fp is None or fp.sha256 != canaries[src_name]["sha256"]:
                    self._trigger(
                        rule="CANARIO MODIFICADO",
                        message=f"Integridad del archivo canario '{src_name}' violada",
                        path=src, t0=t0,
                        entropy=fp.entropy if fp else None, sha=fp.sha256 if fp else None,
                    )
                return

        # --- Regla B1: extensión sospechosa (.locked, .enc, .crypt) ---------
        target_name = dest_name or src_name
        target_path = dest_path or src_path
        if kind in ("creado", "renombrado", "modificado") and has_suspicious_extension(target_name):
            fp = self._safe_fingerprint(target_path)
            self._trigger(
                rule="EXTENSIÓN SOSPECHOSA",
                message=f"'{src_name}' {kind} con extensión de ransomware → {target_name}",
                path=str(target_path), t0=t0,
                entropy=fp.entropy if fp else None, sha=fp.sha256 if fp else None,
            )
            return

        # --- Regla B2: entropía por encima del umbral ----------------------
        if kind in ("creado", "modificado", "renombrado") and target_path.exists():
            fp = self._safe_fingerprint(target_path)
            if fp is None:
                return
            if fp.size > 0 and fp.entropy > config.ENTROPY_THRESHOLD:
                self._trigger(
                    rule="ENTROPÍA CRÍTICA",
                    message=f"'{target_name}' alcanzó {fp.entropy:.2f} bits/byte "
                            f"(umbral {config.ENTROPY_THRESHOLD:.2f}) → posible cifrado",
                    path=str(target_path), t0=t0, entropy=fp.entropy, sha=fp.sha256,
                )
                return
            documents = self.manifest.get("documents", {})
            original = documents.get(target_name)
            if original and fp.sha256 != original["sha256"]:
                key = ("mod", f"{target_name}:{fp.sha256}")
                if key not in self._alerted:
                    self._alerted.add(key)
                    self.forensics.log_event(
                        "WARNING", "INTEGRIDAD",
                        f"'{target_name}' modificado (entropía {fp.entropy:.2f}, por debajo del umbral)",
                        {"sha256": fp.sha256},
                    )
            return

        if kind == "eliminado" and src_name in self.manifest.get("documents", {}):
            self.forensics.log_event("WARNING", "INTEGRIDAD", f"Documento '{src_name}' eliminado")

    def _safe_fingerprint(self, path: Path):
        try:
            if path.is_symlink() or not path.is_file():
                return None
            return analyze_file(path)
        except OSError:
            return None

    def _trigger(
        self,
        *,
        rule: str,
        message: str,
        path: str,
        t0: float,
        entropy: float | None = None,
        sha: str | None = None,
    ) -> None:
        """Alerta CRÍTICA + contención inmediata + registro forense."""
        with self._lock:
            first_alert = not self.lockdown
            self.alerts_session += 1
            self.forensics.log_event(
                "CRITICAL", "DETECCIÓN", f"[{rule}] {message}",
                {"ruta": path, "entropia": entropy, "sha256": sha},
            )

            result = self.containment.contain(t0=t0, deep_scan=first_alert)

            for killed in result.killed:
                self.threats_blocked += 1
                self._killed_pids.add(killed.pid)
                incident_id = self.forensics.record_incident(
                    rule=rule, action="PROCESO TERMINADO (kill)", file_path=path,
                    entropy=entropy, sha256=sha, pid=killed.pid, process_name=killed.name,
                    executable=killed.executable, cmdline=killed.cmdline,
                    reaction_ms=killed.reaction_ms,
                    details={"motivo": killed.reason, "mensaje": message},
                )
                self.forensics.log_event(
                    "SUCCESS", "CONTENCIÓN",
                    f"Proceso neutralizado PID {killed.pid} ({killed.name}) en "
                    f"{killed.reaction_ms:.1f} ms | ruta: {killed.executable or 'n/d'}",
                    {"incidente": incident_id, "cmdline": killed.cmdline, "motivo": killed.reason},
                )
                self.last_incident = {
                    "id": incident_id, "ts": now_iso(), "rule": rule, "pid": killed.pid,
                    "process": killed.name, "executable": killed.executable,
                    "reaction_ms": killed.reaction_ms, "file": Path(path).name,
                }

            for skipped in result.skipped_protected:
                self.forensics.log_event(
                    "INFO", "CONTENCIÓN",
                    f"PID {skipped['pid']} omitido por lista blanca: {skipped['reason']}",
                )
            for error in result.errors:
                self.forensics.log_event("WARNING", "CONTENCIÓN", error)

            if first_alert and not result.killed:
                incident_id = self.forensics.record_incident(
                    rule=rule, action="ALERTA SIN PROCESO IDENTIFICABLE", file_path=path,
                    entropy=entropy, sha256=sha, reaction_ms=result.total_ms,
                    details={"mensaje": message},
                )
                self.last_incident = {
                    "id": incident_id, "ts": now_iso(), "rule": rule, "pid": None,
                    "process": None, "executable": None, "reaction_ms": result.total_ms,
                    "file": Path(path).name,
                }

            if result.killed:
                self.state = self.STATE_NEUTRALIZED
            elif self.state == self.STATE_ACTIVE:
                self.state = self.STATE_ALERT

            if first_alert:
                self.lockdown = True
                # Los eventos de cambio de permisos que genera el bloqueo no
                # alteran el hash, por lo que las reglas los descartan solas.
                intact = [f["name"] for f in self.scan_files() if f["status"] == "Íntegro"]
                locked = self.containment.preventive_lock(intact)
                self.forensics.log_event(
                    "WARNING", "BLOQUEO",
                    f"Bloqueo preventivo activado: {locked} archivos íntegros marcados como "
                    f"solo-lectura hasta la restauración",
                )

    # ======================================================== SHADOW VAULT
    def _load_manifest(self) -> dict[str, Any]:
        try:
            with open(config.VAULT_MANIFEST, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {"documents": {}, "canaries": {}}

    def _save_manifest(self) -> None:
        tmp = config.VAULT_MANIFEST.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(self.manifest, handle, ensure_ascii=False, indent=2)
        os.replace(tmp, config.VAULT_MANIFEST)

    @staticmethod
    def _clear_directory(directory: Path) -> None:
        """Vacía una carpeta del proyecto sin seguir enlaces simbólicos."""
        directory.mkdir(parents=True, exist_ok=True)
        for entry in os.scandir(directory):
            try:
                if entry.is_symlink() or entry.is_file(follow_symlinks=False):
                    try:
                        os.chmod(entry.path, 0o666)
                    except OSError:
                        pass
                    os.remove(entry.path)
                elif entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(entry.path, ignore_errors=True)
            except OSError:
                continue

    def _write_canaries(self) -> dict[str, Any]:
        canaries: dict[str, Any] = {}
        for name, generator in CANARY_GENERATORS.items():
            data = generator().encode("utf-8")
            path = self.workspace / name
            if path.exists():
                os.chmod(path, 0o666)
            path.write_bytes(data)
            canaries[name] = {"sha256": sha256_bytes(data), "entropy": shannon_entropy(data),
                              "size": len(data)}
        return canaries

    def reset_environment(self, reason: str = "solicitud del analista") -> dict[str, Any]:
        """
        Regenera workspace_demo/ desde cero, copia los documentos a la Shadow
        Vault con sus hashes SHA-256 e inyecta los 3 archivos canario.
        """
        self.stop_simulator()
        self._begin_maintenance()
        try:
            with self._lock:
                self._clear_directory(self.workspace)
                self._clear_directory(self.vault)
                documents: dict[str, Any] = {}
                for name, generator in DEMO_FILES.items():
                    data = generator().encode("utf-8")
                    (self.workspace / name).write_bytes(data)
                    shutil.copy2(self.workspace / name, self.vault / name)
                    documents[name] = {"sha256": sha256_bytes(data), "entropy": shannon_entropy(data),
                                       "size": len(data)}
                canaries = self._write_canaries()
                self.manifest = {"created_at": now_iso(), "documents": documents, "canaries": canaries}
                self._save_manifest()
                self._fingerprint_cache.clear()
                self._alerted.clear()
                self.state = self.STATE_ACTIVE
                self.lockdown = False
                self.last_incident = None
        finally:
            self._end_maintenance()
        self.forensics.log_event(
            "SUCCESS", "ENTORNO",
            f"Entorno demo reiniciado ({reason}): {len(documents)} documentos + "
            f"{len(canaries)} canarios; Shadow Vault sincronizada con hashes SHA-256",
        )
        return {"documents": len(documents), "canaries": len(canaries)}

    def restore_from_vault(self) -> dict[str, Any]:
        """
        Restaura desde la Shadow Vault: libera el bloqueo, elimina archivos
        con extensión de ransomware, repone los documentos dañados, verifica
        el 100 % de los hashes SHA-256 y regenera los canarios.
        """
        self.stop_simulator()
        removed, restored, verified, failed = [], [], [], []
        self._begin_maintenance()
        try:
            with self._lock:
                self.containment.release_lock()
                documents = self.manifest.get("documents", {})
                canary_names = set(self.manifest.get("canaries", {}))

                # 1) Eliminar artefactos cifrados (.locked/.enc/.crypt) y archivos ajenos
                for entry in os.scandir(self.workspace):
                    if entry.is_dir(follow_symlinks=False):
                        continue
                    name = entry.name
                    if (has_suspicious_extension(name) or entry.is_symlink()
                            or (name not in documents and name not in canary_names)):
                        try:
                            os.remove(entry.path)
                            removed.append(name)
                        except OSError as exc:
                            failed.append(f"{name}: {exc}")

                # 2) Reponer documentos ausentes o alterados desde la bóveda
                for name, meta in documents.items():
                    vault_file = self.vault / name
                    target = self.workspace / name
                    if not vault_file.is_file():
                        failed.append(f"{name}: ausente en la Shadow Vault")
                        continue
                    current = self._safe_fingerprint(target) if target.exists() else None
                    if current is None or current.sha256 != meta["sha256"]:
                        shutil.copy2(vault_file, target)
                        restored.append(name)

                # 3) Verificación de integridad SHA-256 al 100 %
                for name, meta in documents.items():
                    fp = self._safe_fingerprint(self.workspace / name)
                    if fp is not None and fp.sha256 == meta["sha256"]:
                        verified.append(name)
                    else:
                        failed.append(f"{name}: hash no coincide tras restaurar")

                # 4) Regenerar canarios
                self.manifest["canaries"] = self._write_canaries()
                self._save_manifest()

                self._fingerprint_cache.clear()
                self._alerted.clear()
                self.lockdown = False
                self.state = self.STATE_ACTIVE
        finally:
            self._end_maintenance()

        total = len(self.manifest.get("documents", {}))
        integrity = round(100.0 * len(verified) / total, 2) if total else 0.0
        level = "SUCCESS" if not failed and integrity == 100.0 else "WARNING"
        self.forensics.log_event(
            level, "RESTAURACIÓN",
            f"Shadow Vault: {len(restored)} documentos restaurados, {len(removed)} artefactos "
            f"eliminados, integridad SHA-256 verificada {len(verified)}/{total} ({integrity:.0f} %), "
            f"canarios regenerados",
            {"restaurados": restored, "eliminados": removed, "fallos": failed},
        )
        return {"restored": restored, "removed": removed, "verified": len(verified),
                "total": total, "integrity_pct": integrity, "failed": failed}

    # ========================================================== SIMULADOR
    def launch_simulator(self) -> dict[str, Any]:
        """Lanza simulator/ransomware_sim.py como subproceso confinado a workspace_demo/."""
        with self._lock:
            if self.lockdown:
                return {"ok": False, "message": "El EDR está en bloqueo preventivo. "
                                                "Restaure desde la Shadow Vault antes de un nuevo ataque."}
            if self._sim_process is not None and self._sim_process.poll() is None:
                return {"ok": False, "message": f"Ya hay una simulación en curso (PID {self._sim_process.pid})."}
            if not config.SIMULATOR_PATH.is_file():
                return {"ok": False, "message": "No se encontró simulator/ransomware_sim.py"}
            log_handle = open(config.SIMULATOR_LOG, "a", encoding="utf-8")
            log_handle.write(f"\n===== Simulación lanzada desde el dashboard {now_iso()} =====\n")
            log_handle.flush()
            kwargs: dict[str, Any] = {}
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            process = subprocess.Popen(
                [sys.executable, "-u", str(config.SIMULATOR_PATH), "--target", str(self.workspace)],
                cwd=str(config.BASE_DIR), stdout=log_handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, **kwargs,
            )
            log_handle.close()
            self._sim_process = process
        threading.Thread(target=self._reap_simulator, args=(process,), daemon=True).start()
        self.forensics.log_event(
            "WARNING", "SIMULACIÓN",
            f"Simulación de ransomware lanzada desde la interfaz (PID {process.pid}) "
            f"→ objetivo {self.workspace}",
        )
        return {"ok": True, "pid": process.pid, "message": f"Simulación iniciada (PID {process.pid})"}

    def _reap_simulator(self, process: subprocess.Popen) -> None:
        """Recoge el código de salida del subproceso (evita procesos zombie)."""
        code = process.wait()
        with self._lock:  # Espera a que termine el registro de una contención en curso
            killed_by_edr = process.pid in self._killed_pids
        if killed_by_edr:
            self.forensics.log_event("INFO", "SIMULACIÓN",
                                     f"Subproceso del simulador (PID {process.pid}) confirmado como "
                                     f"terminado por CanaryShield")
        elif code == 0:
            self.forensics.log_event("INFO", "SIMULACIÓN",
                                     f"El simulador (PID {process.pid}) finalizó por sí mismo (código 0)")
        else:
            self.forensics.log_event("INFO", "SIMULACIÓN",
                                     f"El simulador (PID {process.pid}) terminó con código {code}")

    def stop_simulator(self) -> None:
        process = self._sim_process
        if process is not None and process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                pass

    @property
    def simulator_running(self) -> bool:
        return self._sim_process is not None and self._sim_process.poll() is None

    # ========================================================= INSTANTÁNEA
    def _cached_fingerprint(self, path: Path):
        try:
            st = path.stat()
        except OSError:
            return None
        key = str(path)
        cached = self._fingerprint_cache.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
        fp = self._safe_fingerprint(path)
        if fp is not None:
            self._fingerprint_cache[key] = (st.st_mtime_ns, st.st_size, fp)
        return fp

    def scan_files(self) -> list[dict[str, Any]]:
        """Estado de cada archivo de workspace_demo/ para el dashboard."""
        documents = self.manifest.get("documents", {})
        canaries = self.manifest.get("canaries", {})
        files: list[dict[str, Any]] = []
        try:
            entries = sorted(os.scandir(self.workspace), key=lambda e: e.name)
        except OSError:
            return files
        for entry in entries:
            if not entry.is_file(follow_symlinks=False):
                continue
            name = entry.name
            fp = self._cached_fingerprint(Path(entry.path))
            if fp is None:
                continue
            original_name = strip_suspicious_extension(name)
            is_canary = original_name in canaries
            reference = canaries.get(original_name) or documents.get(original_name)
            if has_suspicious_extension(name) or fp.entropy > config.ENTROPY_THRESHOLD:
                status = "Cifrado"
            elif reference is None:
                status = "Desconocido"
            elif fp.sha256 == reference["sha256"]:
                status = "Íntegro"
            else:
                status = "Modificado"
            files.append({
                "name": name,
                "type": "CANARIO" if is_canary else "DOCUMENTO",
                "size": fp.size,
                "sha256": fp.sha256,
                "entropy": fp.entropy,
                "original_entropy": reference["entropy"] if reference else None,
                "status": status,
                "readonly": not (entry.stat(follow_symlinks=False).st_mode & stat.S_IWUSR),
            })
        return files

    def snapshot(self) -> dict[str, Any]:
        """Estado completo para el endpoint /api/status."""
        files = self.scan_files()
        canary_names = set(self.manifest.get("canaries", {}))
        present_canaries = [f for f in files if f["type"] == "CANARIO"]
        intact_canaries = [f for f in present_canaries
                           if f["status"] == "Íntegro" and f["name"] in canary_names]
        documents = [f for f in files if f["type"] == "DOCUMENTO"]
        protected = sum(1 for f in documents if f["status"] == "Íntegro")
        compromised_names = {strip_suspicious_extension(f["name"]) for f in files
                             if f["status"] in ("Cifrado", "Modificado")}
        avg_entropy = round(sum(f["entropy"] for f in files) / len(files), 3) if files else 0.0
        stats = self.forensics.stats()
        return {
            "state": self.state,
            "lockdown": self.lockdown,
            "monitoring": self.running,
            "workspace": str(self.workspace),
            "vault": str(self.vault),
            "threshold": config.ENTROPY_THRESHOLD,
            "warning": config.ENTROPY_WARNING,
            "edr_pid": os.getpid(),
            "simulator_running": self.simulator_running,
            "started_at": self.started_at,
            "server_time": now_iso(),
            "kpis": {
                "canaries_total": len(canary_names),
                "canaries_intact": len(intact_canaries),
                "avg_entropy": avg_entropy,
                "files_total": len(files),
                "documents_protected": protected,
                "documents_total": len(self.manifest.get("documents", {})),
                "compromised": len(compromised_names),
                "threats_blocked": stats["processes_killed"],
                "threats_session": self.threats_blocked,
                "incidents_total": stats["incidents"],
                "best_reaction_ms": stats["best_reaction_ms"],
            },
            "last_incident": self.last_incident,
            "files": files,
        }
