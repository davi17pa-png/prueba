# 01 · Arquitectura

> **Estado:** documento de mapeo (Fase A). La separación de inventarios descrita en la sección 5 **ya está implementada** (Fase B). La base de datos y el motor de veredicto son **diseño**: todavía no existen en el código.

Documentos relacionados: [02 Base de datos](02_base_de_datos.md) · [03 Modelo de veredicto](03_modelo_veredicto.md) · [04 Entrenamiento](04_entrenamiento.md) · [05 Laboratorio](05_laboratorio.md) · [06 Fuentes y licencias](06_fuentes_licencias.md)

## 1. Objetivo

El Investigador de Amenazas debe responder una sola pregunta por cada vulnerabilidad o mención: **¿qué hago con esto?** La respuesta es un **veredicto único**, siempre acompañado de razones en lenguaje humano:

| Veredicto | Significado para el analista |
|---|---|
| 🔴 **ACTUAR YA** | Afecta a un activo propio y hay una señal fuerte (ransomware, CVSS crítico, plazo vencido o casi vencido), o la organización aparece nombrada como víctima. |
| 🟠 **REVISAR HOY** | Puede afectarnos: hay que confirmar versión, exposición o contexto antes de terminar el día. |
| 🟡 **MONITOREAR** | No nos afecta hoy, pero está cerca: fabricante vigilado, región, sector o rumor sin confirmar. |
| ⚪ **DESCARTAR / NO APLICA** | No tiene relación con la organización. |

Hoy la herramienta muestra varios indicadores sueltos: prioridad interna, insignias de ransomware, CVSS, plazo, PoC y etiquetas de menciones. El objetivo es **simplificar**: un veredicto que resume todo, con las razones y el detalle disponibles para quien quiera revisarlos.

## 2. Arquitectura actual (implementada)

```mermaid
flowchart LR
    subgraph Fuentes["Fuentes públicas, sin claves"]
        KEV["CISA KEV"]
        NVD["NVD API 2.0"]
        POC["PoC-in-GitHub<br/>(dataset aprobado)"]
        OSINT["RSS de medios · Reddit<br/>ransomware.live · abuse.ch"]
    end
    subgraph Flujo["main.py · 9 pasos"]
        CISA["modules/cisa.py"]
        NVDM["modules/nvd.py"]
        AN["modules/analyzer.py<br/>historial · cruce · prioridad"]
        DS["modules/datasets.py"]
        OS["modules/osint.py"]
        REP["modules/reporter.py"]
    end
    CONF["modules/configuracion.py<br/>inventario público o privado"]
    LIC["modules/licencias.py<br/>fuentes_datasets.yaml"]
    KEV --> CISA --> AN
    NVD --> NVDM --> AN
    POC --> DS
    LIC -.->|aprueba| DS
    OSINT --> OS
    CONF --> AN
    CONF --> OS
    AN --> DS --> REP
    OS --> REP
    REP --> OUT["reports/*.md y *.json<br/>database/*.json"]
    OUT --> WEB["modules/web.py → GitHub Pages (docs/)"]
    OUT --> ST["app.py · Streamlit (local)"]
```

| Pieza | Función | Dónde corre |
|---|---|---|
| `main.py` | Flujo diario completo (KEV → NVD → inventario → PoC → malware → OSINT → reportes → historial) | GitHub Actions a diario y en local |
| `modules/configuracion.py` | Decide qué inventario y qué carpetas usar (sección 5) | Todos |
| `modules/analyzer.py` | Historial de CVE ya reportados, cruce con el inventario, ransomware, plazos y orden de prioridad | Todos |
| `modules/osint.py` | Menciones en fuentes abiertas, deduplicación y etiquetas | Todos |
| `modules/datasets.py` + `modules/licencias.py` | Integra solo datasets con licencia aprobada | Todos |
| `modules/reporter.py` | Boletín Markdown y JSON | Todos |
| `docs/` + `modules/web.py` | Dashboard estático público | GitHub Pages |
| `app.py` | Dashboard de análisis local | Equipo del analista |

Hoy la información se guarda en archivos JSON: `database/estado_procesados.json`, `database/menciones.json` y `reports/datos_amenazas_*.json`.

## 3. Arquitectura objetivo (simplificada)

Cinco capas, cada una con una sola responsabilidad:

```mermaid
flowchart LR
    I["1. Ingesta<br/>fuentes en vivo y datasets aprobados"] --> N["2. Normalización<br/>mismo formato para todo"]
    N --> B[("3. Base de datos<br/>SQLite")]
    B --> V["4. Motor de veredicto<br/>cruce + puntaje + reglas"]
    V --> P["5. Presentación<br/>boletín · Pages · Streamlit · alertas"]
```

| Capa | Qué hace | Cambia respecto a hoy |
|---|---|---|
| Ingesta | Descarga cada fuente; si falla, lo registra y sigue | Igual que hoy. EPSS se suma cuando se verifiquen sus términos (ver 06) |
| Normalización | CVE en mayúsculas, fabricante/producto sin tildes, fechas ISO, país ISO-2, enlaces deduplicados | Se separa del código de cada fuente |
| Base de datos | Tablas `vulnerabilidades`, `menciones`, `inventario`, `veredictos` y `fuentes` (ver 02) | Reemplaza los JSON sueltos de `database/` |
| Motor de veredicto | Calcula el puntaje y aplica las reglas de decisión (ver 03) | **Nuevo.** Reemplaza `prioridad_interna` y las insignias sueltas |
| Presentación | Muestra el veredicto y sus razones primero, el detalle después | Las pestañas actuales se mantienen; se agrega la columna «Veredicto» |

Las fases siguientes van en este orden. Ninguna rompe el boletín, la pestaña «Foros y menciones», GitHub Pages ni Streamlit.

| Fase | Contenido | Estado |
|---|---|---|
| A | Mapeo en Markdown (`docs_proyecto/`) | ✅ Hecho |
| B | Separar el inventario público del privado | ✅ Hecho |
| C | Base de datos SQLite según [02](02_base_de_datos.md), alimentada en paralelo a los JSON actuales | Pendiente |
| D | Motor de veredicto por reglas (versión R1) según [03](03_modelo_veredicto.md) | Pendiente |
| E | Laboratorio automatizado según [05](05_laboratorio.md), ejecutado en GitHub Actions | Pendiente |
| F | Modelos de apoyo (ML) opcionales según [04](04_entrenamiento.md) | Futuro |

## 4. Dónde corre cada cosa

| Entorno | Inventario | Salidas | ¿Se publica? |
|---|---|---|---|
| **GitHub Actions** (diario) | `config/inventario.ejemplo.json` | `reports/`, `database/` | Sí: commit en el repositorio público y GitHub Pages |
| **Local, modo público** (sin inventario privado) | `config/inventario.ejemplo.json` | `reports/`, `database/` | Solo si usted hace commit |
| **Local, modo privado** (con inventario privado) | `config/inventario.privado.json` | `reports_privados/`, `database_privada/` | **Nunca**: todo está en `.gitignore` |

GitHub Pages **siempre** publica el inventario de ejemplo (`modules/web.py` no lee el privado). Su análisis real lo ve en **Streamlit**, en local.

## 5. Inventario público frente a inventario privado (Fase B)

El repositorio es **público**. Por eso el inventario está separado en dos archivos:

| Archivo | ¿Lo edito yo? | ¿Se sube a GitHub? | Para qué sirve |
|---|---|---|---|
| `config/inventario.privado.json` | ✅ **Sí, este es el suyo** | ❌ **Nunca** (`.gitignore`) | Sus activos reales. Activa el modo privado |
| `config/inventario.ejemplo.json` | Solo para cambiar el ejemplo | ✅ Sí | Ejemplo público. Lo usan Actions, Pages y quien clone el repositorio |
| `config/palabras_clave.privado.json` | ✅ Opcional | ❌ Nunca | Nombre real de la organización, sector y proveedores |
| `config/palabras_clave.json` | Solo para cambiar el ejemplo | ✅ Sí | Palabras clave públicas de ejemplo |

### Cómo empezar

```bash
cp config/inventario.ejemplo.json config/inventario.privado.json
# edite config/inventario.privado.json con sus activos
python3 main.py --simulacion     # debe decir «Modo privado: ...»
streamlit run app.py             # la barra lateral muestra «🔒 Modo privado»
```

### Cómo decide el programa (`modules/configuracion.py`)

1. Si existe `config/inventario.privado.json`, trabaja en **modo privado**: usa ese inventario y escribe reportes, historial y menciones en `reports_privados/` y `database_privada/`. Esas salidas nombran sus activos, por eso tampoco se suben.
2. Si no existe, trabaja en **modo público** con `config/inventario.ejemplo.json` y escribe en `reports/` y `database/`.
3. `config/palabras_clave.privado.json`, si existe, reemplaza a `config/palabras_clave.json`.
4. Si aparece un `config/inventario.json`, el nombre que se usaba antes, el programa avisa que hay que renombrarlo a `inventario.privado.json`. Ese nombre también está en `.gitignore`.

### Qué nunca va en ningún inventario

- Direcciones **IP**, **hostnames**, nombres de dominio internos, direcciones MAC o números de serie.
- Nombres de personas, correos, usuarios o contraseñas.
- Ubicaciones físicas o diagramas de red.

El cruce solo necesita **fabricante, producto, versión, categoría y criticidad**. Si quiere distinguir equipos, use identificadores neutros (`ACT-001`, `FW-SEDE-1`).

### Controles automáticos

- `.gitignore` excluye `config/*.privado.*`, `config/inventario.json`, `reports_privados/`, `database_privada/` y los archivos de base de datos (`*.sqlite`, `*.db`).
- El workflow de GitHub Actions **falla** si alguno de esos archivos llega al repositorio (paso «Verificar que no se suban datos privados»).
- La prueba `tests/test_configuracion.py` comprueba que git ignora esos archivos y que el inventario de ejemplo no tiene IPs ni hostnames.

Antes de hacer `git add`, revise `git status`: no debe aparecer ningún archivo `*.privado.*`.
