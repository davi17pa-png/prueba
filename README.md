# Investigador de Amenazas

Herramienta en Python que genera cada día un **boletín de amenazas en español**. Parte de las vulnerabilidades que se están explotando activamente y destaca las que afectan a los activos de la organización.

El boletín:

1. Consulta el catálogo **[CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**.
2. Se queda solo con los CVE **nuevos**, que no se reportaron en días anteriores.
3. Los completa con la descripción y la puntuación **CVSS** de la **[NVD](https://nvd.nist.gov/)**.
4. Los **cruza con el inventario** de activos y prioriza lo que nos afecta. También marca el uso en **ransomware** y destaca la **fecha límite** de corrección.
5. Indica cuántas **pruebas de concepto (PoC) públicas** existen para cada CVE, según [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) (CC0-1.0).
6. Opcionalmente, añade las familias de **malware** más activas según **[abuse.ch ThreatFox](https://threatfox.abuse.ch/)**.
7. **Monitorea fuentes abiertas (OSINT)**: medios especializados, la comunidad r/netsec y las víctimas recientes de ransomware. Cruza cada mención con KEV, con el inventario y con las palabras clave.
8. Genera un boletín en Markdown y un archivo de datos en JSON.

El flujo diario usa la biblioteca estándar de Python y **PyYAML**, que solo sirve para leer el registro de licencias `fuentes_datasets.yaml`; sin PyYAML, el boletín sale igual pero sin datasets. El **dashboard** opcional necesita Streamlit. No hace falta ninguna clave.

## Requisitos

- Python 3.12 o superior (probado con 3.12 y 3.14).
- `pip install pyyaml`, o `pip install -r requirements-flujo.txt`.
- Acceso a internet hacia `cisa.gov`, `services.nvd.nist.gov`, `raw.githubusercontent.com` (PoC-in-GitHub), `api.ransomware.live`, los feeds RSS de la sección OSINT y, si se usa, `threatfox-api.abuse.ch`.

## Ejecución manual

Desde la raíz del proyecto:

```bash
python3 main.py
```

El programa muestra el avance paso a paso y, al terminar, la ruta de los archivos generados:

```
[1/9] Descargando el catálogo CISA KEV...
[2/9] Buscando CVE no reportados...
[3/9] Consultando NVD (descripción y CVSS)...
[4/9] Cruzando con el inventario y priorizando...
[5/9] PoC públicos por CVE (PoC-in-GitHub)...
[6/9] Panorama de malware (abuse.ch)...
[7/9] Monitoreo de fuentes abiertas (OSINT)...
[8/9] Generando boletín y datos...
[9/9] Actualizando el historial y las menciones...
```

Opciones útiles:

| Comando | Qué hace |
|---|---|
| `python3 main.py` | Flujo diario completo: genera los reportes y actualiza el historial |
| `python3 main.py --simulacion` | Genera los reportes **sin** actualizar el historial ni las menciones |
| `python3 main.py --sin-osint` | Omite el monitoreo de fuentes abiertas |
| `python3 main.py --sin-datasets` | No consulta los PoC públicos por CVE |
| `python3 main.py --menciones RUTA` | Usa otro almacén de menciones (por defecto `database/menciones.json`) |
| `python3 main.py --estado RUTA` | Usa otro archivo de historial (ver "Probar una ejecución inicial") |
| `python3 main.py --salida CARPETA` | Guarda los reportes en otra carpeta |
| `python3 main.py --help` | Muestra todas las opciones |

Si no hay CVE nuevos ese día, el boletín se genera igualmente e indica que no hubo novedades.

## Dashboard (interfaz gráfica)

Interfaz web oscura, tipo centro de operaciones de seguridad (SOC), con estas secciones: panel principal, vulnerabilidades, inventario tecnológico, análisis de riesgos, ransomware, **foros y menciones**, **fuentes y licencias**, boletines diarios y exportaciones.

```bash
pip install -r requirements.txt   # instala Streamlit y PyYAML (solo la primera vez)
streamlit run app.py
```

En GitHub Codespaces, abra el puerto **8501** cuando aparezca el aviso.

- **Datos reales:** el dashboard muestra los resultados guardados y el inventario, sin modificarlo. Si existe `config/inventario.privado.json` (modo privado), usa ese inventario y `reports_privados/`; si no, el de ejemplo y `reports/`. Si todavía no hay datos, lo indica.
- **Ejecutar análisis:** el botón del menú lateral lanza el flujo real de `main.py`. Por defecto está marcado el **modo simulación**, que no actualiza el historial.
- **Fuentes de inteligencia:** en el panel principal, el botón **Comprobar conexión** de cada fuente hace una consulta real y mínima a CISA KEV, NVD o abuse.ch. abuse.ch solo se consulta si está definido `ABUSECH_AUTH_KEY`.
- **Tema oscuro:** se configura en `.streamlit/config.toml`.

## Dashboard web (GitHub Pages)

La carpeta `docs/` contiene un dashboard estático: `index.html`, `styles.css` y `app.js`. No usa librerías ni recursos externos. Muestra:

- **Tarjetas resumen:** total de vulnerabilidades, alertas que coinciden con el inventario, alertas con ransomware y activos vigilados.
- **Tabla interactiva:**
  - filtros por **severidad** y **tecnología afectada**, **búsqueda por CVE** y la opción "solo nuestro inventario";
  - columnas ordenables;
  - panel de detalle al pulsar una fila.
- **Boletín diario** del análisis seleccionado, con su descarga en `.md`.
- **Inventario** con el número de vulnerabilidades de cada activo.
- **Foros y menciones:**
  - menciones OSINT con filtros por **fuente**, **solo ransomware**, **solo Colombia/Latam**, **solo relacionados con inventario** y un **buscador**;
  - palabras clave resaltadas;
  - estado de cada fuente.
- **Fuentes y licencias:** registro de datasets con licencia, estado y atribuciones.

### Cómo obtiene los datos

GitHub Pages solo publica `docs/`, así que la web no puede leer directamente `reports/` ni `config/`. El comando `python3 -m modules.web` copia a `docs/data/` los **30 reportes más recientes**, el inventario **de ejemplo** (nunca el privado), las menciones OSINT (`database/menciones.json`) y las palabras clave. También exporta el registro de licencias a `fuentes.json` y crea el índice `docs/data/manifest.json`. La web siempre abre el más reciente y tiene un selector para ver los anteriores.

`docs/data/` se genera automáticamente y está en `.gitignore`.

### Verla en local

```bash
python3 -m modules.web                  # prepara docs/data/
python3 -m http.server -d docs 8000     # abra http://localhost:8000
```

Abrir `index.html` con doble clic no funciona: el navegador no permite leer los datos desde `file://`.

### Publicarla en GitHub Pages

1. En GitHub, abra **Settings → Pages → Build and deployment → Source** y elija **GitHub Actions**.
2. Lance el workflow a mano una vez: **Actions → Boletín diario de amenazas → Run workflow**.

A partir de ahí, el trabajo `web` del workflow publica la web **después de cada boletín diario**, con el último reporte. También la republica, sin generar un boletín, cuando cambian `docs/`, `reports/` o el inventario en `main`. La URL aparece en el resumen de la ejecución y en *Settings → Pages*.

> ⚠️ **Seguridad.** Un sitio de GitHub Pages es **público**, aunque el repositorio sea privado (salvo en GitHub Enterprise con *Pages* privadas). La web publica qué tecnologías usa la organización y qué vulnerabilidades sin corregir las afectan, lo que es información útil para un atacante. Con el inventario de ejemplo no hay problema. **Con un inventario real, no la publique en abierto**: úsela en local o en un alojamiento con control de acceso.

## Qué genera

En la carpeta **`reports/`**:

- **`boletin_AAAA-MM-DD.md`**: boletín para personas, con estas secciones:
  - resumen ejecutivo e indicadores del día;
  - 🚨 **alertas prioritarias** que afectan al inventario, con el detalle de cada una;
  - otras vulnerabilidades explotadas, con el uso en ransomware, el CVSS y la fecha límite;
  - número de PoC públicos de cada CVE;
  - panorama de malware (opcional);
  - **Foros y menciones (OSINT)**: menciones destacadas y estado de cada fuente;
  - notas de metodología.
- **`datos_amenazas_AAAA-MM-DD.json`**: los mismos datos en formato estructurado (`metadatos`, `resumen`, `vulnerabilidades` con `poc_publicos`, `malware`, `osint`, `datasets`, `linea_base`), listos para alimentar otros sistemas, como un catálogo de incidentes. El campo `metadatos.version_esquema` indica la versión del formato.

Si se ejecuta más de una vez el mismo día, los archivos nuevos se guardan como `_2`, `_3`… y no sobrescriben los anteriores.

## Primera ejecución vs. ejecuciones diarias

El archivo **`database/estado_procesados.json`** es la "memoria" del programa: guarda la lista de CVE ya reportados para no repetirlos.

```json
{
  "actualizado": "2026-12-17T14:36:00",
  "total": 1850,
  "cves_reportados": ["CVE-2002-0367", "CVE-2004-0210", "..."]
}
```

| | Primera ejecución (no existe el historial) | Ejecuciones siguientes (el historial existe) |
|---|---|---|
| **CVE analizados** | Solo los **5 más recientes** del catálogo, para probar rápido sin saturar NVD | Solo los incorporados al KEV **desde la última ejecución** |
| **Historial** | Se crea y registra **todo el catálogo** como conocido (*línea base*) | Se añaden los CVE incluidos en el boletín del día |
| **Extra en el boletín** | Sección "Línea base": cuántos CVE históricos del KEV afectan a cada activo del inventario. El detalle completo está en el JSON, campo `linea_base` | — |
| **Duración aproximada** | ~30 s | ~6 s por CVE nuevo (sin `NVD_API_KEY`) |

El historial **se actualiza solo al final**, después de generar los reportes. Si algo falla antes, esos CVE se vuelven a incluir en la siguiente ejecución en lugar de perderse.

Como protección, se consultan como máximo 50 CVE en NVD por ejecución (opción `--max-nvd`). Los que superen el límite aparecen en el boletín sin CVSS.

### Probar una ejecución inicial desde cero

**Opción A: reiniciar el historial.** Se pierde la memoria de lo ya reportado:

```bash
rm database/estado_procesados.json
python3 main.py
```

**Opción B: sin tocar el historial real.** Se usa un historial temporal y otra carpeta de salida:

```bash
python3 main.py --estado /tmp/estado_prueba.json --salida /tmp/reportes_prueba
```

Para repetir la opción B como primera ejecución, borre antes `/tmp/estado_prueba.json`.

## Activar la sección de malware (abuse.ch)

La sección "Panorama de malware" es **opcional**. Se activa solo si existe la variable de entorno **`ABUSECH_AUTH_KEY`**. Si no existe, o si abuse.ch falla, el boletín se genera igual y lo indica en una línea.

1. Cree una cuenta y obtenga un **Auth-Key gratuito** en <https://auth.abuse.ch/>. Desde el 21 de octubre de 2026, abuse.ch lo exige para su API y sus exportaciones.
2. Defínalo antes de ejecutar:

   ```bash
   export ABUSECH_AUTH_KEY="su-clave"
   python3 main.py
   ```

   Para probar solo esta sección: `python3 -m modules.abusech`

3. En GitHub Actions, guárdelo como secreto (ver la sección siguiente).

**No guarde las claves en el código ni en el repositorio.**

De forma opcional, **`NVD_API_KEY`** (gratis en <https://nvd.nist.gov/developers/request-an-api-key>) acelera las consultas a NVD: pausa de 1 s entre consultas en lugar de 6 s. Se configura igual.

## Ejecución diaria automática (GitHub Actions)

El workflow [`.github/workflows/diario.yml`](.github/workflows/diario.yml) ejecuta el boletín **una vez al día a las 11:00 UTC**. En cada ejecución:

1. Genera el boletín y los datos.
2. Los publica como *artifact* de la ejecución.
3. Hace **commit** de `reports/` y `database/estado_procesados.json` en el repositorio, para recordar al día siguiente qué ya se reportó.
4. Publica el dashboard web en GitHub Pages con el último reporte (ver "Dashboard web").

### Habilitar permisos de escritura

El workflow necesita permiso para hacer ese commit:

1. En GitHub, abra el repositorio → **Settings** → **Actions** → **General**.
2. En **Workflow permissions**, marque **Read and write permissions**.
3. Pulse **Save**.

Sin este permiso, el boletín se genera y se publica como *artifact*, pero el paso de commit falla y el historial no se conserva.

### Configurar los secretos (opcional)

1. **Settings** → **Secrets and variables** → **Actions** → **New repository secret**.
2. Cree `ABUSECH_AUTH_KEY` y/o `NVD_API_KEY` con su valor.

### Probarlo y programarlo

- **Ejecutarlo a mano:** pestaña **Actions** → **Boletín diario de amenazas** → **Run workflow**.
- **Cambiar la hora:** edite la línea `cron` del workflow, que está en UTC.
- **Requisito:** GitHub solo ejecuta los workflows programados que están en la **rama principal** del repositorio.

## Inventario

El repositorio es público, por eso hay dos inventarios (detalle en [docs_proyecto/01_arquitectura.md](docs_proyecto/01_arquitectura.md)):

| Archivo | ¿Se sube? | Uso |
|---|---|---|
| `config/inventario.ejemplo.json` | Sí | Ejemplo público. Lo usan GitHub Actions y GitHub Pages |
| `config/inventario.privado.json` | **Nunca** (`.gitignore`) | **Sus activos reales.** Es el que usted edita |

Para empezar con sus activos:

```bash
cp config/inventario.ejemplo.json config/inventario.privado.json   # y edítelo
```

Con el inventario privado, `main.py` y Streamlit trabajan en **modo privado** y guardan reportes, historial y menciones en `reports_privados/` y `database_privada/`, que tampoco se suben. Las palabras clave admiten lo mismo: `config/palabras_clave.privado.json` reemplaza a `config/palabras_clave.json`. No ponga IPs ni hostnames en ningún inventario: el cruce solo necesita fabricante y producto.

Formato:

```json
{
  "organizacion": "Mi organización",
  "activos": [
    { "id": "ACT-001", "fabricante": "Fortinet", "producto": "FortiOS",
      "version": "7.2.5", "categoria": "Firewall", "criticidad": "CRITICA" }
  ]
}
```

- `criticidad` admite `CRITICA`, `ALTA`, `MEDIA` o `BAJA`, y se usa para ordenar las alertas.
- El cruce se hace por **fabricante y nombre de producto**, sin distinguir mayúsculas ni tildes. Por ejemplo, el producto KEV "Windows" se asocia al activo "Windows Server".
- Es una aproximación: **no compara versiones** y puede no detectar productos que el KEV agrupa como "Multiple Products". Confirme siempre la versión afectada antes de actuar.

## Monitoreo OSINT (Foros y menciones)

En cada ejecución se consultan fuentes abiertas, gratuitas y sin clave. No se consulta la dark web, no se usan credenciales y no se esquivan bloqueos ni términos de uso.

| Fuente | Tipo | Verificación |
|---|---|---|
| BleepingComputer, The Hacker News, SecurityWeek (RSS) | Medio especializado | Fuente periodística |
| Reddit r/netsec (RSS público) | Comunidad | **Sin verificar** |
| ransomware.live (API pública v2) | Reclamos de grupos de ransomware | **Sin verificar** (lo publica el atacante) |
| abuse.ch ThreatFox y URLhaus | IOC recientes | Requieren Auth-Key desde 10/2026 y quedan registradas como no disponibles |

- **Por cada mención se guarda:** fecha, fuente, título, resumen corto, enlace, grupo atacante, víctima, sector, país, CVE y tecnologías mencionadas. Se deduplica por enlace normalizado.
- **No se guardan:** enlaces `.onion`, capturas ni textos de los atacantes. Los dominios de las víctimas se neutralizan (`acme[.]com`).
- **Etiquetas:** *Relacionado con inventario* (menciona tecnologías del inventario), *Relacionado con KEV* (cita un CVE del catálogo) y *Sin verificar* (comunidad o reclamos).
- **Si una fuente falla**, pide clave o bloquea, se registra en `logs/osint.log` y en el boletín, y el resto sigue. En Actions el log se publica como artifact.
- Las menciones de los últimos 14 días se guardan en `database/menciones.json`, con un máximo de 2000.

### Palabras clave

Edite **`config/palabras_clave.json`** con el nombre de la organización, países, sectores, fabricantes y productos. Las coincidencias se resaltan en el boletín y en la pestaña "Foros y menciones". Se buscan como palabra completa, sin distinguir mayúsculas ni tildes.

## Datasets y licencias

**`fuentes_datasets.yaml`** registra los datasets evaluados en Kaggle, Hugging Face y GitHub. Para cada uno guarda la licencia exacta verificada en su página oficial, el uso comercial, la atribución y el estado (*Aprobada*, *Rechazada* o *Pendiente*).

- **Regla estricta:** solo se aprueban MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0 y CC-BY-4.0 (con atribución). Se rechazan GPL, AGPL, LGPL, CC-BY-NC, CC-BY-SA, licencias propias y licencias no verificables.
- **Validador:** `python3 -m modules.licencias` falla si una fuente *Aprobada* tiene una licencia no permitida o le falta la atribución. Corre en cada ejecución de Actions antes de publicar.
- **Reverificar en línea:** `python3 -m modules.licencias --verificar-en-linea` compara el registro con las páginas oficiales, sin claves.
- **Integración automática:** solo entran al boletín los datasets de GitHub *Aprobados*, livianos (CSV/JSON) y actualizados seguido. Hoy el único es PoC-in-GitHub. Los de Kaggle y Hugging Face quedan como candidatos para clasificación o entrenamiento y no se descargan.
- Las atribuciones se muestran en la pestaña **"Fuentes y licencias"** de la web y de Streamlit.

## Pruebas

```bash
python3 -m unittest discover -s tests   # OSINT, licencias y datasets (sin red)
node --test tests/test_web.js           # funciones de la web (filtros, resaltado, licencias)
```

## Estructura del proyecto

```
main.py                 Flujo diario completo
app.py                  Dashboard Streamlit (streamlit run app.py)
docs/                   Dashboard web estático para GitHub Pages
modules/web.py          Publica los datos de la web en docs/data/
config/inventario.ejemplo.json  Inventario público de ejemplo (el real, inventario.privado.json, no se sube)
modules/cisa.py         Catálogo CISA KEV
modules/nvd.py          API 2.0 de NVD (descripción, CVSS, referencias)
modules/analyzer.py     Historial, cruce con inventario, ransomware, plazos y prioridad
modules/abusech.py      Familias de malware recientes (ThreatFox)
modules/reporter.py     Boletín Markdown y datos JSON
modules/osint.py        Monitoreo OSINT (RSS, Reddit, ransomware.live, abuse.ch)
modules/licencias.py    Validador del registro de licencias
modules/datasets.py     Integración de datasets aprobados (PoC-in-GitHub)
modules/configuracion.py  Modo público (ejemplo) o privado (inventario real)
docs_proyecto/          Mapeo del proyecto: arquitectura, base de datos, veredicto, entrenamiento, laboratorio y licencias
config/palabras_clave.json  Palabras clave a resaltar (editable)
fuentes_datasets.yaml   Registro de datasets y licencias
tests/                  Pruebas sin red (unittest y node --test)
database/               Historial de CVE reportados y menciones OSINT
logs/                   Log del monitoreo OSINT (no se sube al repositorio)
reports/                Boletines y datos generados
.github/workflows/      Ejecución diaria en GitHub Actions
```

Cada módulo se puede probar por separado, por ejemplo `python3 -m modules.cisa`, `python3 -m modules.nvd CVE-2021-44228` o `python3 -m modules.analyzer`.
