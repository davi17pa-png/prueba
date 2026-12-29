# 02 · Base de datos

> **Estado:** **diseño, no implementado.** Este documento define las tablas para la Fase C. Hoy los datos viven en archivos JSON (`database/estado_procesados.json`, `database/menciones.json` y `reports/datos_amenazas_*.json`).

Volver a [01 Arquitectura](01_arquitectura.md).

## 1. Decisiones

| Decisión | Motivo |
|---|---|
| **SQLite** (un archivo, biblioteca estándar de Python) | No requiere servidor ni claves y funciona igual en local y en GitHub Actions |
| **Dos bases físicas** | `database_privada/amenazas.sqlite` en modo privado (nunca se sube) y una base **temporal** en Actions, construida en cada ejecución con datos públicos y el inventario de ejemplo, que se descarta al terminar |
| Los JSON públicos se mantienen | El boletín, GitHub Pages y Streamlit siguen leyendo los JSON actuales hasta que la base esté probada |
| Fechas en texto ISO-8601 (UTC) | Legibles y ordenables en SQLite |
| Listas como JSON en columnas `TEXT` | Solo cuando no hace falta consultarlas por separado (por ejemplo, `razones`) |
| Sin columnas para IP, hostname, MAC, serie ni personas | El diseño impide guardar datos sensibles del inventario |

Las tablas principales son las cinco pedidas: `fuentes`, `vulnerabilidades`, `inventario`, `menciones` y `veredictos`. Tres tablas de relación (`vulnerabilidad_activo`, `mencion_cve` y `mencion_activo`) evitan repetir listas dentro de las filas.

## 2. Diagrama entidad-relación

```mermaid
erDiagram
    fuentes ||--o{ vulnerabilidades : "origen"
    fuentes ||--o{ menciones : "publica"
    vulnerabilidades ||--o{ vulnerabilidad_activo : "afecta"
    inventario ||--o{ vulnerabilidad_activo : "es afectado"
    menciones ||--o{ mencion_cve : "cita"
    menciones ||--o{ mencion_activo : "menciona"
    inventario ||--o{ mencion_activo : "es mencionado"
    vulnerabilidades ||--o{ veredictos : "recibe"
    menciones ||--o{ veredictos : "recibe"
    inventario ||--o{ veredictos : "activo principal"

    fuentes {
        TEXT id_fuente PK
        TEXT nombre
        TEXT tipo
        TEXT categoria
        TEXT url UK
        TEXT licencia_spdx
        TEXT estado_licencia
        TEXT nivel_confianza
    }
    vulnerabilidades {
        TEXT cve_id PK
        TEXT fabricante
        TEXT producto
        INTEGER en_kev
        TEXT fecha_limite
        INTEGER ransomware_conocido
        REAL cvss_puntuacion
        REAL epss
        INTEGER poc_cantidad
        TEXT id_fuente_origen FK
    }
    inventario {
        TEXT id_activo PK
        TEXT fabricante
        TEXT producto
        TEXT version
        TEXT criticidad
        TEXT origen
    }
    menciones {
        TEXT id_mencion PK
        TEXT id_fuente FK
        TEXT fecha
        TEXT titulo
        TEXT enlace UK
        TEXT grupo
        TEXT pais
        TEXT verificacion
    }
    veredictos {
        INTEGER id_veredicto PK
        TEXT cve_id FK
        TEXT id_mencion FK
        TEXT veredicto
        INTEGER puntaje
        TEXT razones
        TEXT version_reglas
        INTEGER vigente
    }
    vulnerabilidad_activo {
        TEXT cve_id PK
        TEXT id_activo PK
        TEXT tipo_coincidencia
    }
    mencion_cve {
        TEXT id_mencion PK
        TEXT cve_id PK
    }
    mencion_activo {
        TEXT id_mencion PK
        TEXT id_activo PK
    }
```

## 3. Tablas

En las tablas: **PK** = llave primaria, **FK** = llave foránea, **UK** = valor único y **NN** = obligatorio.

### 3.1 `fuentes`

Cada fuente en vivo o dataset del que entra información. Se carga desde `modules/osint.py` (fuentes en vivo) y desde `fuentes_datasets.yaml` (datasets).

| Campo | Tipo | Llave / restricción | Descripción |
|---|---|---|---|
| `id_fuente` | TEXT | **PK** | Identificador estable: `cisa_kev`, `nvd`, `bleepingcomputer`, `reddit_netsec`, `ransomware_live`, `poc_in_github`… |
| `nombre` | TEXT | NN | Nombre visible |
| `tipo` | TEXT | NN · `en_vivo` o `dataset` | Cómo se obtiene |
| `categoria` | TEXT | NN | `catalogo_oficial`, `enriquecimiento`, `medio`, `comunidad`, `reclamos`, `ioc` o `dataset` |
| `plataforma` | TEXT | — | `GitHub`, `Kaggle` o `Hugging Face` (solo datasets) |
| `url` | TEXT | NN · **UK** | Página o endpoint oficial |
| `licencia_spdx` | TEXT | — | Licencia SPDX (datasets) |
| `estado_licencia` | TEXT | NN · `Aprobada`, `Rechazada`, `Pendiente` o `no_aplica` | Copia del registro de licencias |
| `nivel_confianza` | TEXT | NN · `oficial`, `verificada` o `sin_verificar` | Lo usa el veredicto: «sin verificar» nunca produce ACTUAR YA por sí solo |
| `requiere_atribucion` | INTEGER | 0/1 | — |
| `texto_atribucion` | TEXT | — | Se muestra en «Fuentes y licencias» |
| `activa` | INTEGER | NN · 0/1 | Permite apagar una fuente sin borrarla |
| `ultima_consulta` | TEXT | — | Fecha y hora ISO de la última consulta |
| `ultimo_estado` | TEXT | `ok`, `error` u `omitido` | Resultado de la última consulta |
| `ultimo_mensaje` | TEXT | — | Motivo del fallo (por ejemplo, «requiere Auth-Key», «Reddit bloquea») |

### 3.2 `vulnerabilidades`

Una fila por CVE. Hoy se alimenta de CISA KEV, NVD y PoC-in-GitHub; EPSS se agregará cuando se verifiquen sus términos.

| Campo | Tipo | Llave / restricción | Descripción |
|---|---|---|---|
| `cve_id` | TEXT | **PK** · formato `CVE-AAAA-NNNN+` | Identificador |
| `fabricante` | TEXT | NN | `vendorProject` de CISA |
| `producto` | TEXT | NN | `product` de CISA |
| `nombre` | TEXT | — | `vulnerabilityName` |
| `descripcion` | TEXT | — | NVD en español si existe; si no, CISA |
| `idioma_descripcion` | TEXT | — | `es` o `en` |
| `en_kev` | INTEGER | NN · 0/1 | Explotación activa confirmada por CISA |
| `fecha_kev` | TEXT | — | `dateAdded` |
| `fecha_limite` | TEXT | — | `dueDate` de CISA |
| `accion_requerida` | TEXT | — | `requiredAction` de CISA |
| `ransomware_conocido` | INTEGER | NN · 0/1 | `knownRansomwareCampaignUse = Known` |
| `cvss_puntuacion` | REAL | 0–10 o NULL | NVD |
| `cvss_version` | TEXT | — | `3.1`, `4.0`… |
| `cvss_severidad` | TEXT | — | `CRITICAL`, `HIGH`… |
| `cvss_vector` | TEXT | — | Vector CVSS |
| `epss` | REAL | 0–1 o NULL | Probabilidad de explotación a 30 días (FIRST). Futuro |
| `epss_percentil` | REAL | 0–1 o NULL | Futuro |
| `epss_fecha` | TEXT | — | Fecha del cálculo EPSS |
| `poc_cantidad` | INTEGER | ≥ 0 o NULL | Repositorios con PoC (PoC-in-GitHub). NULL si no se consultó |
| `poc_estrellas_max` | INTEGER | — | Mayor cantidad de estrellas entre esos repositorios |
| `poc_ultima_actividad` | TEXT | — | Fecha ISO de la actividad más reciente |
| `id_fuente_origen` | TEXT | **FK** → `fuentes.id_fuente` | Normalmente `cisa_kev` |
| `primera_vez` | TEXT | NN | Primera vez que se vio. Reemplaza a `estado_procesados.json` |
| `actualizado` | TEXT | NN | Última actualización de cualquier campo |

Índices: `fecha_kev`, `fecha_limite` y `(fabricante, producto)`.

### 3.3 `inventario`

Copia del archivo de inventario activo. En modo privado es el inventario real; en Actions, el de ejemplo. **No tiene columnas para IP, hostname, MAC, número de serie ni personas.**

| Campo | Tipo | Llave / restricción | Descripción |
|---|---|---|---|
| `id_activo` | TEXT | **PK** | `ACT-001`, `FW-SEDE-1`… (identificador neutro) |
| `fabricante` | TEXT | NN | Igual que en el inventario JSON |
| `producto` | TEXT | NN | — |
| `version` | TEXT | — | `POR_DEFINIR` si no se conoce |
| `categoria` | TEXT | — | Firewall, correo… |
| `criticidad` | TEXT | NN · `CRITICA`, `ALTA`, `MEDIA` o `BAJA` | Peso en el veredicto |
| `expuesto_internet` | INTEGER | 0/1 o NULL | **Campo nuevo, opcional**: si el activo es accesible desde internet. Sin dirección: solo sí o no |
| `responsable_rol` | TEXT | — | Rol, nunca nombre de persona (por ejemplo, «Equipo de redes») |
| `activo` | INTEGER | NN · 0/1 | Permite retirar un activo sin borrar su historia |
| `origen` | TEXT | NN · `ejemplo` o `privado` | De qué archivo vino |
| `actualizado` | TEXT | NN | — |

### 3.4 `menciones`

Equivale a `database/menciones.json`. El `id_mencion` es el SHA-1 del enlace normalizado, igual que hoy.

| Campo | Tipo | Llave / restricción | Descripción |
|---|---|---|---|
| `id_mencion` | TEXT | **PK** | SHA-1 del enlace normalizado |
| `id_fuente` | TEXT | NN · **FK** → `fuentes.id_fuente` | — |
| `fecha` | TEXT | NN | Fecha de publicación (ISO, UTC) |
| `primera_vez` | TEXT | NN | Primera vez que se vio |
| `titulo` | TEXT | NN | — |
| `resumen` | TEXT | — | Máximo unos 300 caracteres, sin HTML |
| `enlace` | TEXT | NN · **UK** | Enlace normalizado (deduplicación). Nunca `.onion` |
| `grupo` | TEXT | — | Grupo atacante, si se identifica |
| `victima` | TEXT | — | Dominios neutralizados (`acme[.]com`) |
| `sector` | TEXT | — | — |
| `pais` | TEXT | — | ISO-2 (`CO`) |
| `region_latam` | INTEGER | NN · 0/1 | — |
| `es_ransomware` | INTEGER | NN · 0/1 | — |
| `verificacion` | TEXT | NN | `Medio especializado` o `Sin verificar` |
| `tecnologias` | TEXT | JSON | Tecnologías detectadas en el texto |
| `palabras_clave` | TEXT | JSON | Coincidencias con las palabras clave |

Índices: `fecha`, `pais` e `id_fuente`. Retención: 14 días (como hoy). Las menciones con un veredicto distinto de DESCARTAR se conservan 90 días.

### 3.5 `veredictos`

Un veredicto por objeto (vulnerabilidad **o** mención) y por cálculo. Se guarda la historia para poder calibrar (ver [04](04_entrenamiento.md)).

| Campo | Tipo | Llave / restricción | Descripción |
|---|---|---|---|
| `id_veredicto` | INTEGER | **PK** autoincremental | — |
| `cve_id` | TEXT | **FK** → `vulnerabilidades.cve_id` · NULL | Si el veredicto es de una vulnerabilidad |
| `id_mencion` | TEXT | **FK** → `menciones.id_mencion` · NULL | Si el veredicto es de una mención |
| — | — | `CHECK ((cve_id IS NULL) <> (id_mencion IS NULL))` | Exactamente uno de los dos |
| `veredicto` | TEXT | NN · `ACTUAR_YA`, `REVISAR_HOY`, `MONITOREAR` o `DESCARTAR` | — |
| `puntaje` | INTEGER | NN · 0–100 | Ordena dentro de cada veredicto |
| `razones` | TEXT | NN · JSON (lista de frases) | Explicación en lenguaje humano, la más decisiva primero |
| `factores` | TEXT | NN · JSON | Puntos de cada factor, para auditoría |
| `regla_aplicada` | TEXT | NN | `V1`…`V4` o `M1`…`M4` (ver 03) |
| `id_activo_principal` | TEXT | **FK** → `inventario.id_activo` · NULL | Activo más crítico afectado |
| `version_reglas` | TEXT | NN | `R1`, `R2`… Cambia en cada calibración |
| `fecha_calculo` | TEXT | NN | — |
| `vigente` | INTEGER | NN · 0/1 | Solo el último cálculo de cada objeto vale 1 |
| `revision_analista` | TEXT | `de_acuerdo` o `desacuerdo` · NULL | Opinión del analista |
| `veredicto_analista` | TEXT | Mismos valores que `veredicto` · NULL | Lo que el analista habría decidido |
| `comentario_analista` | TEXT | — | Sin datos personales |

Índices únicos parciales: `(cve_id) WHERE vigente = 1` y `(id_mencion) WHERE vigente = 1`.

### 3.6 Tablas de relación

| Tabla | Campos | Llaves | Descripción |
|---|---|---|---|
| `vulnerabilidad_activo` | `cve_id`, `id_activo`, `motivo`, `tipo_coincidencia` | PK (`cve_id`, `id_activo`) · FK a `vulnerabilidades` e `inventario` | `tipo_coincidencia`: `exacta`, `amplia` (por ejemplo, «Windows» → «Windows Server») o `por_nombre` |
| `mencion_cve` | `id_mencion`, `cve_id` | PK (`id_mencion`, `cve_id`) · FK a `menciones` | `cve_id` **sin FK obligatoria**: una noticia puede citar un CVE que no está en KEV |
| `mencion_activo` | `id_mencion`, `id_activo`, `motivo` | PK (`id_mencion`, `id_activo`) · FK a `menciones` e `inventario` | Menciones que nombran tecnología del inventario |

## 4. Correspondencia con los datos actuales

| Hoy (JSON) | Mañana (tabla) |
|---|---|
| `database/estado_procesados.json` → `cves_reportados` | `vulnerabilidades.primera_vez` |
| `reports/datos_amenazas_*.json` → `vulnerabilidades[]` | `vulnerabilidades` + `vulnerabilidad_activo` |
| `… → prioridad_interna` | `veredictos.veredicto` |
| `… → poc_publicos` | `vulnerabilidades.poc_*` |
| `database/menciones.json` → `menciones[]` | `menciones` + `mencion_cve` + `mencion_activo` |
| `… → estado_fuentes[]` | `fuentes.ultimo_*` |
| `config/inventario.*.json` | `inventario` (se recarga en cada ejecución; el JSON sigue siendo la fuente de verdad) |
| `fuentes_datasets.yaml` | `fuentes` (tipo `dataset`) |

## 5. Plan de implementación (Fase C, pendiente)

1. Crear `modules/base_datos.py` con el esquema de este documento (`CREATE TABLE IF NOT EXISTS`) y migraciones numeradas.
2. Escribir en la base **además** de los JSON, sin quitar nada.
3. Comparar durante unos días los conteos de la base con los JSON.
4. Agregar `*.sqlite` y `*.db` a `.gitignore` (ya están) y usar una base temporal en Actions.
5. Solo entonces, hacer que el boletín, Streamlit y la web lean de la base.
