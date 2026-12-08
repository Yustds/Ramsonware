# 🛡️ CanaryShield EDR

**Sistema de Detección Temprana y Contención de Ransomware basado en Archivos Canario (Honeypots) y Análisis de Entropía de Shannon.**

Proyecto académico de Seguridad Informática. Es un aplicativo web local que vigila en tiempo real una carpeta de prueba, detecta el comportamiento típico de un ransomware (alteración de archivos señuelo, aumento brusco de la entropía y extensiones de cifrado), **termina el proceso atacante en milisegundos** y restaura los archivos desde una bóveda aislada verificando su integridad con SHA-256.

- 100 % offline: no usa CDNs, fuentes externas ni librerías de frontend. HTML5 + CSS3 puro + JavaScript Vanilla.
- Multiplataforma: Windows y Linux (también funciona en macOS).
- Solo escucha en `127.0.0.1:8000`.

---

## 1. Arquitectura

```text
canaryshield-edr/
├── README.md
├── requirements.txt
├── .gitignore
├── run.py                      # Punto de entrada: prepara el entorno, inicia Watchdog + Uvicorn (puerto 8000)
├── app/
│   ├── __init__.py
│   ├── main.py                 # Rutas FastAPI, endpoints REST, estáticos y plantilla
│   ├── config.py               # Rutas, umbral de entropía (7.50) y lista blanca de procesos protegidos
│   ├── entropy.py              # Entropía de Shannon y hashes SHA-256
│   ├── monitor.py              # Observador Watchdog, generador de canarios y Shadow Vault
│   ├── containment.py          # Búsqueda y terminación segura de procesos con psutil + bloqueo preventivo
│   └── forensics.py            # Registro forense en SQLite (eventos e incidentes)
├── static/
│   ├── css/styles.css          # Tema oscuro estilo SOC
│   └── js/app.js               # Polling cada 800 ms, KPIs, tabla, consola y acciones
├── templates/
│   └── index.html              # Dashboard SOC
└── simulator/
    └── ransomware_sim.py       # Simulador seguro (cifra SOLO workspace_demo/ con Fernet)
```

Carpetas que se generan automáticamente al ejecutar (ignoradas por Git):

| Carpeta | Contenido |
|---|---|
| `workspace_demo/` | 13 documentos de oficina (.csv, .txt, .json, .sql, .log) + 3 archivos canario. Es la **única** carpeta monitoreada y la única que el simulador puede tocar. |
| `shadow_vault/` | Copia aislada de los documentos legítimos y `manifest.json` con sus hashes SHA-256 y entropías originales. |
| `data/` | `forensics.db` (SQLite), salida del simulador y las claves Fernet de cada simulación. |

### Flujo de detección y respuesta

```text
 ransomware_sim.py ──escribe──▶ workspace_demo/!000_claves_bancarias.txt
                                        │  (evento del sistema de archivos)
                                        ▼
                       watchdog ──▶ monitor.analyze_event()
                                        │  reglas: canario / entropía > 7.50 / extensión
                                        ▼
                         ALERTA CRÍTICA ─▶ containment.contain()
                                        │  1) intérpretes Python que ejecutan ransomware_sim.py
                                        │  2) procesos con manejadores abiertos en workspace_demo/
                                        │  (nunca: el EDR, sus ancestros, ni procesos críticos del SO)
                                        ▼
                         proc.kill()  ─▶ tiempo de reacción en ms
                                        ▼
                     bloqueo preventivo (archivos íntegros → solo lectura)
                                        ▼
                   forensics.db  +  consola en vivo  +  dashboard en rojo
```

---

## 2. Instalación

Requisitos: **Python 3.10 o superior**.

### Windows (PowerShell)

```powershell
cd canaryshield-edr
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Linux / macOS

```bash
cd canaryshield-edr
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> Para usarlo sin internet en la sustentación, instale las dependencias una vez con conexión (o copie la carpeta `.venv`). Después todo funciona offline.

---

## 3. Ejecución

```bash
python run.py
```

Abra **http://127.0.0.1:8000** en el navegador.

Opciones:

| Opción | Descripción |
|---|---|
| `--port 8080` | Usa otro puerto. |
| `--open` | Abre el navegador automáticamente. |
| `--keep` | No regenera `workspace_demo/` al arrancar (conserva el estado anterior). |

Al arrancar, `run.py`:

1. Crea `workspace_demo/` con 13 documentos realistas de entropía 4.3 – 5.4 bits/byte.
2. Copia esos documentos a `shadow_vault/` y guarda sus hashes SHA-256 en `manifest.json`.
3. Inyecta los 3 archivos canario: `!000_claves_bancarias.txt`, `!001_nomina_confidencial.csv` y `zz_respaldo_llaves.json`.
4. Inicia el observador Watchdog y el servidor Uvicorn.

---

## 4. Guion para la sustentación en vivo

1. **Estado inicial**: el indicador superior muestra `PROTECCIÓN ACTIVA` en verde neón, 3/3 canarios intactos, entropía promedio ≈ 4.8 y todos los archivos `Íntegro` con barras verdes.
2. **Lanzar el ataque**: pulse **«Lanzar Simulación de Ataque»** (o ejecute en otra terminal `python simulator/ransomware_sim.py`).
3. **Detección**: el simulador recorre los archivos en orden alfabético; el primero es el canario `!000_claves_bancarias.txt`. En cuanto se modifica:
   - la cabecera cambia a `AMENAZA NEUTRALIZADA` en rojo pulsante;
   - la consola forense muestra la regla disparada, el PID, el ejecutable, la línea de comandos y el **tiempo de respuesta en ms**;
   - la tabla muestra el canario cifrado (entropía ≈ 7.95, barra roja, estado `Cifrado`) y el resto de archivos **a salvo**, marcados con 🔒 por el bloqueo preventivo.
4. **Restaurar**: pulse **«Restaurar Archivos desde Shadow Vault»**. Se eliminan los `.locked`, se reponen los documentos dañados, se verifica el 100 % de los hashes SHA-256 y se regeneran los canarios. El estado vuelve a `PROTECCIÓN ACTIVA`.
5. **Evidencia**: pulse **«Exportar Informe Forense»** para descargar en JSON todos los incidentes y eventos.

Pruebas adicionales que puede mostrar:

- **Regla de entropía sin canario**: con el EDR activo, desde otra terminal ejecute
  `python -c "import os,time; f=open('workspace_demo/clientes_2024.csv','r+b'); f.write(os.urandom(8000)); f.flush(); time.sleep(30)"`.
  El archivo supera 7.50 bits/byte y el proceso, que mantiene un manejador abierto sobre `workspace_demo/`, es terminado.
- **Canario manual**: edite y guarde `zz_respaldo_llaves.json` con cualquier editor: se genera una alerta crítica aunque no haya un proceso que terminar.
- **Confinamiento del simulador**: `python simulator/ransomware_sim.py --target C:\Users` (o `--target /home`) aborta con `ABORTADO POR SEGURIDAD`.

---

## 5. Fundamento técnico

### 5.1 Entropía de Shannon (`app/entropy.py`)

$$H(X) = -\sum_{i=0}^{255} P(x_i)\,\log_2 P(x_i)$$

donde $P(x_i)$ es la frecuencia relativa del byte $i$ dentro del archivo. El resultado está en el rango **0.00 – 8.00 bits/byte**.

| Tipo de contenido | Entropía típica |
|---|---|
| Texto, CSV, JSON, SQL, logs | 3.5 – 5.5 |
| Comprimidos (ZIP, PNG, JPG) | 7.0 – 7.9 |
| Datos cifrados (AES) | 7.9 – 8.0 |

El umbral de alerta es **7.50 bits/byte** (`app/config.py`). Los colores del dashboard son: verde < 6.5, amarillo 6.5 – 7.5, rojo > 7.5.

`analyze_file()` lee cada archivo una sola vez y calcula al mismo tiempo la entropía y el hash SHA-256.

### 5.2 Reglas de detección (`app/monitor.py`)

Watchdog intercepta eventos de **creación, modificación, renombrado y eliminación** en `workspace_demo/`. Se genera una **alerta CRÍTICA** cuando:

| Regla | Condición |
|---|---|
| `CANARIO MODIFICADO` | El hash SHA-256 de un canario ya no coincide con el original. |
| `CANARIO RENOMBRADO` / `CANARIO ELIMINADO` | Un canario se renombra o se borra. |
| `ENTROPÍA CRÍTICA` | Un archivo supera 7.50 bits/byte. |
| `EXTENSIÓN SOSPECHOSA` | Un archivo se crea o se renombra con `.locked`, `.enc` o `.crypt`. |

**¿Por qué esos nombres de canario?** La mayoría del ransomware recorre los directorios en orden alfabético. El carácter `!` ordena antes que dígitos y letras, y `zz_` queda al final, de modo que el atacante toca un canario **antes** que cualquier documento real, sin importar el sentido en que recorra la carpeta.

Los cambios que hace el propio EDR (reinicio y restauración) se ignoran durante un breve período de mantenimiento para no generar falsas alarmas.

### 5.3 Contención segura (`app/containment.py`)

Ante una alerta, el motor de contención:

1. **Pase rápido**: busca intérpretes de Python cuya línea de comandos ejecuta `ransomware_sim.py` y los termina con `psutil.Process.kill()`. Se limita a intérpretes para no confundir, por ejemplo, un editor que tenga abierto ese archivo.
2. **Pase profundo** (solo en la primera alerta): busca cualquier proceso, de Python o externo, con **manejadores abiertos sobre `workspace_demo/`** y lo termina. Tiene un tiempo máximo de 2 s.
3. Registra **PID, nombre, ruta del ejecutable, línea de comandos y tiempo de reacción en ms**, medido desde que llega el evento hasta que se ejecuta `kill()`.
4. Activa un **bloqueo preventivo**: los archivos que siguen íntegros pasan a solo lectura hasta que se restaura el entorno. Mientras el bloqueo esté activo no se permiten nuevas simulaciones desde la interfaz.

**Regla crítica de seguridad. Nunca se termina:**

- el propio proceso del EDR (`os.getpid()`);
- su proceso padre (`os.getppid()`) ni ningún otro ancestro (la terminal o el IDE que lo lanzó);
- los PIDs reservados del sistema (0, 1, 2 y 4);
- procesos críticos del sistema operativo: `explorer.exe`, `svchost.exe`, `wininit.exe`, `winlogon.exe`, `csrss.exe`, `lsass.exe`, `services.exe`, `systemd`, `init`, `launchd`, entre otros (lista completa en `PROTECTED_PROCESS_NAMES` de `app/config.py`).

Cada proceso omitido por la lista blanca queda registrado en la consola forense.

> ⚠️ El pase profundo terminará **cualquier** programa que tenga abierto un archivo de `workspace_demo/` en el momento del ataque (por ejemplo, Excel con un CSV abierto). No abra archivos de esa carpeta con programas importantes durante la demostración.

### 5.4 Shadow Vault y restauración

`shadow_vault/` guarda una copia de cada documento legítimo y un `manifest.json` con su SHA-256, su entropía y su tamaño. Al restaurar:

1. se quitan los permisos de solo lectura del bloqueo preventivo;
2. se eliminan los archivos `.locked`, `.enc` y `.crypt`, y cualquier archivo ajeno al manifiesto;
3. se copian desde la bóveda los documentos ausentes o con hash distinto;
4. se recalcula el SHA-256 de **todos** los documentos y se exige un 100 % de coincidencia;
5. se regeneran los canarios y se actualizan sus hashes de referencia.

### 5.5 Registro forense (`app/forensics.py`)

Base SQLite en `data/forensics.db`, con dos tablas:

- `events`: feed de la consola (marca de tiempo con milisegundos, nivel, categoría, mensaje y detalles en JSON).
- `incidents`: incidentes estructurados (marca de tiempo, regla, archivo, entropía, SHA-256, PID, proceso, ejecutable, línea de comandos, acción y tiempo de reacción en ms).

Se puede descargar todo desde el botón **«Exportar Informe Forense»** o en `GET /api/forensics/export`.

---

## 6. Simulador seguro (`simulator/ransomware_sim.py`)

```bash
python simulator/ransomware_sim.py              # pausa por defecto de 0.35 s
python simulator/ransomware_sim.py --delay 1.0  # más lento, para explicar paso a paso
```

- Cifra de verdad con `cryptography.fernet` (AES-128-CBC + HMAC-SHA256), reemplaza el contenido de cada archivo y lo renombra con `.locked`.
- Recorre los archivos en **orden alfabético** y hace una pausa de **0.35 s** entre cada uno, para que se vea en vivo cómo CanaryShield lo detiene tras el primer archivo (el canario `!000_...`) y salva el resto.
- Guarda la clave Fernet de cada sesión en `data/sim_keys/` con fines educativos.

**Nota técnica.** Un token Fernet se entrega codificado en Base64. Ese alfabeto de 64 símbolos limita la entropía a unos 6 bits/byte, por debajo del umbral. El simulador escribe el token en su forma **binaria** (Base64 decodificado), como haría un ransomware real, y así la entropía sube a ≈ 7.95 bits/byte.

**Garantías de confinamiento (cero riesgo para los archivos reales del equipo):**

1. La carpeta objetivo se calcula a partir de la ubicación del script (`<proyecto>/workspace_demo`). Con un `assert`, y además con una comprobación explícita que sigue activa con `python -O`, se exige que el objetivo resuelto a ruta absoluta sea **exactamente** esa carpeta.
2. Se aborta si el objetivo, `workspace_demo/` o la carpeta del proyecto es un enlace simbólico.
3. Solo se procesan archivos regulares del primer nivel. Los enlaces simbólicos se omiten, no se entra en subcarpetas y cada archivo se resuelve a ruta absoluta para comprobar que su carpeta padre es `workspace_demo/`. En Linux y macOS los archivos se abren con `O_NOFOLLOW`.
4. Límites de seguridad: 200 archivos y 20 MB por archivo como máximo.

---

## 7. API REST

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/` | Dashboard SOC |
| GET | `/api/status` | Estado, KPIs y tabla de archivos |
| GET | `/api/events?after=N` | Eventos nuevos de la consola (polling incremental) |
| GET | `/api/incidents` | Incidentes registrados |
| GET | `/api/forensics/export` | Informe forense completo (JSON) |
| POST | `/api/simulate` | Lanzar el simulador como subproceso |
| POST | `/api/restore` | Restaurar desde la Shadow Vault |
| POST | `/api/reset` | Reiniciar el entorno demo |
| GET | `/api/health` | Comprobación de vida |

Las peticiones POST solo se aceptan desde páginas servidas por `localhost`, para que ninguna web externa abierta en el navegador pueda dispararlas.

La documentación interactiva de FastAPI está en `http://127.0.0.1:8000/docs`.

---

## 8. Configuración (`app/config.py`)

| Parámetro | Valor por defecto | Descripción |
|---|---|---|
| `ENTROPY_THRESHOLD` | `7.50` | Umbral crítico de entropía (bits/byte). |
| `ENTROPY_WARNING` | `6.50` | Inicio de la franja amarilla. |
| `SUSPICIOUS_EXTENSIONS` | `.locked`, `.enc`, `.crypt` | Extensiones de ransomware. |
| `CANARY_FILES` | 3 archivos | Nombres de los honeypots. |
| `PROTECTED_PIDS` / `PROTECTED_PROCESS_NAMES` | ver archivo | Lista blanca de contención. |
| `HANDLE_SCAN_BUDGET_SECONDS` | `2.0` | Tiempo máximo del pase profundo. |
| `PORT` | `8000` | También con la variable de entorno `CANARYSHIELD_PORT`. |

---

## 9. Solución de problemas

| Síntoma | Solución |
|---|---|
| `Address already in use` | Otro programa usa el puerto 8000: `python run.py --port 8080`. |
| PowerShell no deja activar el entorno virtual | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| Un antivirus marca el simulador | Es esperable porque cifra archivos. Agregue una exclusión para la carpeta del proyecto durante la demostración. |
| `Acceso denegado al terminar PID` en la consola | El proceso pertenece a otro usuario o tiene más privilegios; ejecute el EDR con el mismo usuario que lanza el ataque. |
| Los archivos se quedan con 🔒 | Pulse «Restaurar desde Shadow Vault» o «Reiniciar Entorno Demo». |

---

## 10. Limitaciones y trabajo futuro

- Es una herramienta **didáctica**: vigila una sola carpeta y no reemplaza a un EDR comercial.
- Un ransomware real podría cifrar solo una parte de cada archivo (cifrado intermitente) para mantener la entropía baja; la regla de canarios cubre ese caso porque cualquier cambio en el hash dispara la alerta.
- En archivos muy pequeños (menos de ~500 bytes) la entropía máxima medible es menor de 8, por el tamaño de la muestra.
- Mejoras posibles: monitoreo recursivo de varias carpetas, suspensión del proceso (`suspend()`) antes del análisis, integración con el registro de eventos de Windows o syslog, y copias de la bóveda en un medio de solo escritura.

---

**Aviso:** el simulador se incluye exclusivamente con fines educativos y solo opera sobre los archivos de prueba que genera el propio proyecto.
