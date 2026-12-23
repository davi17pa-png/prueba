# Investigador de Amenazas

Herramienta en Python que genera cada día un **boletín de amenazas en español**. Parte de las vulnerabilidades que se están explotando activamente y destaca las que afectan a los activos de la organización.

El boletín:

1. Consulta el catálogo **[CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**.
2. Se queda solo con los CVE **nuevos**, que no se reportaron en días anteriores.
3. Los completa con la descripción y la puntuación **CVSS** de la **[NVD](https://nvd.nist.gov/)**.
4. Los **cruza con el inventario** de activos y prioriza lo que nos afecta. También marca el uso en **ransomware** y destaca la **fecha límite** de corrección.
5. Opcionalmente, añade las familias de **malware** más activas según **[abuse.ch ThreatFox](https://threatfox.abuse.ch/)**.
6. Genera un boletín en Markdown y un archivo de datos en JSON.

El flujo diario solo usa la biblioteca estándar de Python. El **dashboard** opcional necesita Streamlit.

## Requisitos

- Python 3.12 o superior (probado con 3.12 y 3.14).
- Acceso a internet hacia `cisa.gov`, `services.nvd.nist.gov` y, si se usa, `threatfox-api.abuse.ch`.

## Ejecución manual

Desde la raíz del proyecto:

```bash
python3 main.py
```

El programa muestra el avance paso a paso y, al terminar, la ruta de los archivos generados:

```
[1/7] Descargando el catálogo CISA KEV...
[2/7] Buscando CVE no reportados...
[3/7] Consultando NVD (descripción y CVSS)...
[4/7] Cruzando con el inventario y priorizando...
[5/7] Panorama de malware (abuse.ch)...
[6/7] Generando boletín y datos...
[7/7] Actualizando el historial...
```

Opciones útiles:

| Comando | Qué hace |
|---|---|
| `python3 main.py` | Flujo diario completo: genera los reportes y actualiza el historial |
| `python3 main.py --simulacion` | Genera los reportes **sin** actualizar el historial |
| `python3 main.py --estado RUTA` | Usa otro archivo de historial (ver "Probar una ejecución inicial") |
| `python3 main.py --salida CARPETA` | Guarda los reportes en otra carpeta |
| `python3 main.py --help` | Muestra todas las opciones |

Si no hay CVE nuevos ese día, el boletín se genera igualmente e indica que no hubo novedades.

## Dashboard (interfaz gráfica)

Interfaz web oscura, tipo centro de operaciones de seguridad (SOC), con estas secciones: panel principal, vulnerabilidades, inventario tecnológico, análisis de riesgos, ransomware, boletines diarios y exportaciones.

```bash
pip install -r requirements.txt   # instala Streamlit (solo la primera vez)
streamlit run app.py
```

En GitHub Codespaces, abra el puerto **8501** cuando aparezca el aviso.

- **Datos reales:** el dashboard muestra los resultados guardados en `reports/` y el inventario de `config/inventario.json`, sin modificarlo. Si todavía no hay datos, lo indica.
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

### Cómo obtiene los datos

GitHub Pages solo publica `docs/`, así que la web no puede leer directamente `reports/` ni `config/inventario.json`. El comando `python3 -m modules.web` copia los **30 reportes más recientes** y el inventario a `docs/data/`, y crea el índice `docs/data/manifest.json`. La web siempre abre el más reciente y tiene un selector para ver los anteriores.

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
  - panorama de malware (opcional);
  - notas de metodología.
- **`datos_amenazas_AAAA-MM-DD.json`**: los mismos datos en formato estructurado (`metadatos`, `resumen`, `vulnerabilidades`, `malware`, `linea_base`), listos para alimentar otros sistemas, como un catálogo de incidentes. El campo `metadatos.version_esquema` indica la versión del formato.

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

Los activos se definen en `config/inventario.json`:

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

## Estructura del proyecto

```
main.py                 Flujo diario completo
app.py                  Dashboard Streamlit (streamlit run app.py)
docs/                   Dashboard web estático para GitHub Pages
modules/web.py          Publica los datos de la web en docs/data/
config/inventario.json  Activos de la organización
modules/cisa.py         Catálogo CISA KEV
modules/nvd.py          API 2.0 de NVD (descripción, CVSS, referencias)
modules/analyzer.py     Historial, cruce con inventario, ransomware, plazos y prioridad
modules/abusech.py      Familias de malware recientes (ThreatFox)
modules/reporter.py     Boletín Markdown y datos JSON
database/               Historial de CVE reportados
reports/                Boletines y datos generados
.github/workflows/      Ejecución diaria en GitHub Actions
```

Cada módulo se puede probar por separado, por ejemplo `python3 -m modules.cisa`, `python3 -m modules.nvd CVE-2021-44228` o `python3 -m modules.analyzer`.
