# 03 · Modelo de veredicto

> **Estado:** **diseño, no implementado.** Describe la versión de reglas **R1** que se construirá en la Fase D. Hoy el boletín ordena por `prioridad_interna` («CRÍTICA - EN INVENTARIO» o «INFORMATIVA / EXTERNA»), ransomware, plazo y CVSS, pero todavía no emite un veredicto.
>
> **No es un modelo entrenado.** El «modelo» son reglas transparentes y puntos fijos, escritos en este documento. Cualquiera puede recalcular un veredicto a mano. Ver [04 Entrenamiento](04_entrenamiento.md).

Volver a [01 Arquitectura](01_arquitectura.md).

## 1. Qué produce

Para cada **vulnerabilidad** (CVE) y cada **mención** (noticia, publicación o reclamo de ransomware) produce:

| Salida | Ejemplo |
|---|---|
| **Veredicto único** | 🔴 ACTUAR YA · 🟠 REVISAR HOY · 🟡 MONITOREAR · ⚪ DESCARTAR / NO APLICA |
| **Razones** (2 a 5 frases, la más decisiva primero) | «Afecta a ACT-001 (Fortinet FortiOS, criticidad CRÍTICA).» «CISA confirma que se usa en campañas de ransomware.» |
| **Siguiente paso** | «Aplicar el parche o la mitigación indicada por CISA hoy y confirmar la versión en el activo.» |
| **Puntaje 0–100** | Ordena dentro de cada veredicto. **No es una probabilidad** |
| **Regla aplicada y versión** | `V1` · `R1`, para auditar y calibrar |

## 2. Diagrama de flujo

```mermaid
flowchart TD
    subgraph F["1 · Fuentes"]
        direction LR
        VIVO["Fuentes en vivo<br/>CISA KEV · NVD · EPSS (futuro)<br/>RSS de medios · Reddit · ransomware.live"]
        DATA["Datasets aprobados<br/>PoC-in-GitHub (CC0-1.0)"]
    end
    LIC{{"fuentes_datasets.yaml<br/>¿licencia Aprobada?"}}
    LIC -.->|"solo si sí"| DATA

    VIVO --> NORM
    DATA --> NORM
    NORM["2 · Normalizar<br/>CVE en mayúsculas · fabricante y producto sin tildes<br/>fechas ISO · país ISO-2 · enlace deduplicado<br/>.onion y datos del atacante descartados"]
    NORM --> BD[("3 · Base de datos<br/>vulnerabilidades · menciones · fuentes")]

    INV[("Inventario<br/>privado o de ejemplo")] --> CRUCE
    PC[("Palabras clave<br/>organización · sector · país · fabricantes")] --> CRUCE
    BD --> CRUCE["4 · Cruce con inventario<br/>fabricante + producto · tipo de coincidencia<br/>palabras clave · CVE del KEV"]

    CRUCE --> PUNTAJE["5 · Puntaje 0–100<br/>inventario · criticidad · KEV · CVSS · EPSS<br/>ransomware · vencimiento · PoC · menciones"]
    PUNTAJE --> REGLAS{"6 · Reglas de decisión<br/>en orden, gana la primera"}

    REGLAS -->|"inventario + señal fuerte<br/>u organización nombrada"| A["🔴 ACTUAR YA"]
    REGLAS -->|"inventario sin señal fuerte<br/>o víctima de nuestro sector en Colombia"| H["🟠 REVISAR HOY"]
    REGLAS -->|"fabricante vigilado, región<br/>o rumor sin verificar"| M["🟡 MONITOREAR"]
    REGLAS -->|"sin relación con la organización"| D["⚪ DESCARTAR / NO APLICA"]

    A --> RAZ
    H --> RAZ
    M --> RAZ
    D --> RAZ
    RAZ["7 · Veredicto + razones en lenguaje humano<br/>+ siguiente paso · tabla veredictos"]
    RAZ --> UI["8 · Interfaz y alerta<br/>boletín · GitHub Pages · Streamlit<br/>alerta solo para ACTUAR YA"]
```

## 3. Entradas

| Entrada | Origen | Si falta |
|---|---|---|
| Explotación activa (KEV) | CISA KEV | Hoy todas las vulnerabilidades analizadas vienen del KEV |
| CVSS | NVD | Factor = 0 y razón «Sin CVSS de NVD todavía» |
| EPSS | FIRST (futuro; términos de uso por verificar, ver [06](06_fuentes_licencias.md)) | Factor = 0. **No** se muestra ninguna razón inventada |
| Ransomware conocido | CISA (`knownRansomwareCampaignUse`) | — |
| Fecha límite | CISA (`dueDate`) | Factor = 0 |
| PoC públicos | PoC-in-GitHub (dataset aprobado) | Factor = 0 y razón «PoC no consultado» |
| Menciones recientes | `menciones` (14 días) | — |
| Coincidencia con el inventario | Cruce actual de `modules/analyzer.py` (fabricante + producto) | — |
| Criticidad del activo | Inventario | Peso 0 |
| Palabras clave | `config/palabras_clave*.json` | — |

## 4. Vulnerabilidades

### 4.1 Puntaje (R1)

| Factor | Condición | Puntos |
|---|---|---|
| Inventario | Coincide con al menos un activo | +30 |
| Criticidad del activo más crítico | CRÍTICA / ALTA / MEDIA / BAJA | +10 / +6 / +3 / 0 |
| Explotación activa | Está en CISA KEV | +20 |
| CVSS | ≥ 9.0 / 7.0–8.9 / 4.0–6.9 / sin dato | +15 / +10 / +5 / 0 |
| EPSS (futuro) | ≥ 0.50 / 0.10–0.49 | +10 / +5 |
| Ransomware | CISA lo marca como «Known» | +10 |
| Fecha límite | Vencida o ≤ 7 días / 8–30 días | +10 / +5 |
| PoC públicos | ≥ 1 repositorio | +5 |
| Menciones (14 días) | En medio especializado / solo comunidad o reclamos | +5 / +2 |

La suma se recorta a **100**. El puntaje **solo ordena y explica**: el veredicto lo deciden las reglas.

### 4.2 Reglas de decisión (en orden; gana la primera que se cumple)

| Regla | Condición | Veredicto |
|---|---|---|
| **V1** | Coincide con el inventario **y** hay al menos una señal fuerte: ransomware conocido, CVSS ≥ 9.0, fecha límite vencida o a 7 días o menos, o EPSS ≥ 0.50 | 🔴 **ACTUAR YA** |
| **V2** | Coincide con el inventario (cualquier otro caso, incluidas las coincidencias amplias o sin CVSS) | 🟠 **REVISAR HOY** |
| **V3** | No coincide, pero el fabricante está en el inventario o en `fabricantes` de las palabras clave, **o** hay menciones del CVE en Colombia o Latinoamérica en los últimos 14 días | 🟡 **MONITOREAR** |
| **V4** | Ninguna de las anteriores | ⚪ **DESCARTAR / NO APLICA** |

## 5. Menciones

### 5.1 Puntaje (R1)

| Factor | Condición | Puntos |
|---|---|---|
| Organización | Nombra a la organización (palabra clave `organizacion`) | +50 |
| KEV | Cita un CVE del catálogo KEV | +20 |
| Inventario | Menciona fabricante o producto de un activo | +20 |
| Sector | Coincide con `sectores` | +15 |
| País | Colombia / resto de Latinoamérica | +10 / +5 |
| Ransomware | Habla de ransomware o es un reclamo de ransomware | +10 |
| Fuente | Medio especializado (verificada) | +5 |

### 5.2 Reglas de decisión

| Regla | Condición | Veredicto |
|---|---|---|
| **M1** | Nombra a la **organización** como víctima o afectada. Es la **única excepción** a «sin verificar»: se actúa para confirmar o descartar un posible incidente | 🔴 **ACTUAR YA** |
| **M2** | Cita un CVE del KEV que afecta al inventario, **o** es una víctima de ransomware en **Colombia del mismo sector**, **o** una fuente verificada describe explotación de una tecnología del inventario | 🟠 **REVISAR HOY** |
| **M3** | Menciona tecnología del inventario o un fabricante vigilado sin confirmación, **o** es una víctima en Colombia o Latinoamérica de otro sector | 🟡 **MONITOREAR** |
| **M4** | Ninguna de las anteriores | ⚪ **DESCARTAR / NO APLICA** |

Cuando una mención cita un CVE del KEV, el veredicto **de la vulnerabilidad** manda. La mención remite a él («Ver veredicto de CVE-…»).

## 6. Reglas de seguridad (valen para todas las versiones)

1. **Lo no verificado no escala solo.** Una mención de comunidad o un reclamo de ransomware nunca llega a ACTUAR YA, salvo la regla M1.
2. **La falta de datos no baja el veredicto.** Si hay coincidencia con el inventario, una vulnerabilidad sin CVSS, sin EPSS o sin PoC queda como mínimo en REVISAR HOY.
3. **Ninguna razón se inventa.** Cada frase sale de un dato con fuente. Si un dato no se consultó, se dice: «Sin CVSS de NVD todavía».
4. **El veredicto se recalcula** en cada ejecución. Si cambia (por ejemplo, CISA marca ransomware), el boletín indica «Antes: REVISAR HOY → Ahora: ACTUAR YA» y el motivo.
5. **Un modelo de ML nunca decide ACTUAR YA solo.** Si en el futuro se usa uno (ver 04), solo aporta un factor con peso limitado y su propia razón.

## 7. Razones en lenguaje humano

Cada factor que suma puntos o decide la regla genera una frase. El orden es: primero la regla decisiva, después lo más grave y al final los datos faltantes.

| Factor | Frase (plantilla) |
|---|---|
| Inventario exacto | «Afecta a {id} ({fabricante} {producto}, criticidad {criticidad}).» |
| Inventario amplio | «Puede afectar a {id} ({producto}): la coincidencia es amplia («{producto_kev}»), confirme la versión.» |
| KEV | «CISA confirma que se está explotando activamente.» |
| Ransomware | «CISA confirma que se usa en campañas de ransomware.» |
| CVSS | «Severidad {severidad} (CVSS {puntuación}).» |
| Plazo | «La fecha límite de CISA vence en {n} días ({fecha}).» o «La fecha límite de CISA venció hace {n} días.» |
| PoC | «Hay {n} pruebas de concepto públicas (PoC-in-GitHub).» |
| Sin relación | «No coincide con ningún activo del inventario ni con los fabricantes vigilados.» |
| Fabricante vigilado | «{fabricante} está en el inventario, pero {producto} no: confirme que no se use.» |
| Sin verificar | «Fuente sin verificar ({fuente}): {motivo}.» |
| Organización nombrada | «La publicación nombra a {organización} como víctima.» |
| Sector y país | «La víctima es del mismo sector ({sector}) y país ({país}).» |
| Dato faltante | «Sin CVSS de NVD todavía.» |

**Siguiente paso** según el veredicto:

| Veredicto | Siguiente paso |
|---|---|
| ACTUAR YA | «Aplicar el parche o la mitigación indicada por CISA hoy y confirmar la versión en el activo.» En una mención M1: «Activar el procedimiento de respuesta a incidentes y verificar el reclamo.» |
| REVISAR HOY | «Confirmar la versión y la exposición del activo antes del cierre del día.» |
| MONITOREAR | «Vigilar. El veredicto se reevalúa en cada ejecución.» |
| DESCARTAR / NO APLICA | «No requiere acción.» |

## 8. Ejemplo completo

CVE ficticio del laboratorio (caso 1 de [05](05_laboratorio.md)): Fortinet FortiOS, en KEV, CVSS 9.8, ransomware conocido, vence en 5 días, 3 PoC y una noticia en BleepingComputer.

| Factor | Puntos |
|---|---|
| Inventario (ACT-001) | 30 |
| Criticidad CRÍTICA | 10 |
| KEV | 20 |
| CVSS 9.8 | 15 |
| Ransomware | 10 |
| Vence en 5 días | 10 |
| PoC | 5 |
| Mención en medio | 5 |
| **Total** | 105 → **100** |

**Regla V1 → 🔴 ACTUAR YA**

1. Afecta a ACT-001 (Fortinet FortiOS, criticidad CRÍTICA).
2. CISA confirma que se usa en campañas de ransomware.
3. Severidad crítica (CVSS 9.8).
4. La fecha límite de CISA vence en 5 días.
5. Hay 3 pruebas de concepto públicas (PoC-in-GitHub).

**Siguiente paso:** aplicar el parche o la mitigación indicada por CISA hoy y confirmar la versión en el activo.

## 9. Presentación

- **Boletín:** al principio, una sección «Veredictos del día» con las filas ACTUAR YA y REVISAR HOY. Lo demás queda en las secciones actuales.
- **GitHub Pages y Streamlit:** una columna «Veredicto» con color, filtro por veredicto y las razones en el panel de detalle. Las pestañas actuales («Foros y menciones», «Fuentes y licencias», etc.) se mantienen.
- **Alerta:** solo ACTUAR YA. Primero en el boletín y como aviso del workflow; más adelante, por un canal que se defina sin secretos en el repositorio.
