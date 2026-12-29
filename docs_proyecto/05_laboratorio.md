# 05 · Mini laboratorio de veredictos

> **Estado:** **diseño, no implementado.** Define los casos que debe superar el motor de veredicto R1 ([03](03_modelo_veredicto.md)) antes de usarse en el boletín (Fase E).

Volver a [01 Arquitectura](01_arquitectura.md).

## 1. Para qué sirve

- **Antes de publicar:** demuestra que las reglas dan el veredicto esperado en situaciones conocidas.
- **Al cambiar reglas:** funciona como prueba de regresión. Si una calibración ([04](04_entrenamiento.md)) cambia un caso, tiene que ser a propósito.
- **Para explicar la herramienta:** cada caso muestra, con datos inventados, cómo se llega a cada veredicto.

## 2. Condiciones del laboratorio

| Condición | Valor |
|---|---|
| Red | **Sin red**: todas las entradas están en los archivos del caso |
| Inventario | `config/inventario.ejemplo.json` (público). **Nunca** el inventario privado |
| Palabras clave del laboratorio | `organizacion`: «Organizacion de ejemplo» · `paises`: Colombia · `sectores`: «Financiero» · `fabricantes`: Fortinet, Microsoft, VMware · `productos`: FortiOS, FortiGate, Exchange Server, vCenter Server, Windows Server |
| Fecha de referencia («hoy») | **2099-01-10** |
| Identificadores | CVE **ficticios** `CVE-2099-NNNN`, para no confundirlos con CVE reales. Grupos y víctimas inventados |
| Versión de reglas | R1 |

Inventario de ejemplo usado: ACT-001 Fortinet FortiOS (CRÍTICA) · ACT-002 Microsoft Exchange Server (ALTA) · ACT-003 VMware vCenter Server (ALTA) · ACT-004 Microsoft Windows Server (ALTA).

## 3. Resumen de casos

| # | Caso | Tipo | Veredicto esperado | Regla | Puntaje |
|---|---|---|---|---|---|
| 1 | Crítico + ransomware + inventario | Vulnerabilidad | 🔴 ACTUAR YA | V1 | 100 |
| 2 | Crítico sin inventario | Vulnerabilidad | ⚪ DESCARTAR / NO APLICA | V4 | 45 |
| 2b | Crítico sin inventario, pero de un fabricante vigilado | Vulnerabilidad | 🟡 MONITOREAR | V3 | 35 |
| 3 | Mención sin verificar | Mención | 🟡 MONITOREAR | M3 | 20 |
| 4 | No aplica | Vulnerabilidad | ⚪ DESCARTAR / NO APLICA | V4 | 25 |
| 5 | Víctima de ransomware en Colombia y de nuestro sector | Mención | 🟠 REVISAR HOY | M2 | 35 |
| 6 | Inventario con coincidencia amplia y sin CVSS | Vulnerabilidad | 🟠 REVISAR HOY | V2 | 61 |
| 7 | La organización aparece como víctima | Mención | 🔴 ACTUAR YA | M1 | 85 |
| 8 | Noticia verificada que cita un CVE del caso 1 | Mención | 🟠 REVISAR HOY (remite al caso 1) | M2 | 55 |

Los casos 1 a 5 cubren los cinco pedidos. Los casos 2b, 6, 7 y 8 cubren los límites de las reglas.

## 4. Casos en detalle

### Caso 1 · Crítico + ransomware + inventario → 🔴 ACTUAR YA

**Entrada:** `CVE-2099-0001`, Fortinet FortiOS. Está en KEV, tiene CVSS 9.8, ransomware «Known» y fecha límite 2099-01-15 (5 días). Hay 3 PoC públicos y 1 noticia en BleepingComputer.

| Factor | Puntos |
|---|---|
| Inventario (ACT-001) | 30 |
| Criticidad CRÍTICA | 10 |
| KEV | 20 |
| CVSS 9.8 | 15 |
| Ransomware | 10 |
| Vence en 5 días | 10 |
| PoC | 5 |
| Medio | 5 |
| **Total** | 105 → **100** |

**Regla:** V1, porque hay inventario y señal fuerte (ransomware, CVSS ≥ 9 y plazo de 7 días o menos).

**Razones esperadas:**
1. «Afecta a ACT-001 (Fortinet FortiOS, criticidad CRÍTICA).»
2. «CISA confirma que se usa en campañas de ransomware.»
3. «Severidad crítica (CVSS 9.8).»
4. «La fecha límite de CISA vence en 5 días.»
5. «Hay 3 pruebas de concepto públicas.»

**Siguiente paso:** aplicar el parche o la mitigación de CISA hoy.

### Caso 2 · Crítico sin inventario → ⚪ DESCARTAR / NO APLICA

**Entrada:** `CVE-2099-0002`, Ivanti Connect Secure. Está en KEV, tiene CVSS 9.8, ransomware «Unknown» y fecha límite 2099-01-30 (20 días). Hay 1 PoC y ninguna mención.

| Factor | Puntos |
|---|---|
| KEV | 20 |
| CVSS 9.8 | 15 |
| Vence en 20 días | 5 |
| PoC | 5 |
| **Total** | **45** |

**Regla:** V4. Ivanti no está en el inventario ni en los fabricantes vigilados.

**Razones esperadas:**
1. «No coincide con ningún activo del inventario ni con los fabricantes vigilados.»
2. «Es crítica (CVSS 9.8) y se explota activamente, pero no aplica a la organización.»

**Qué demuestra:** un CVSS alto **no basta** para alertar si no nos afecta.

### Caso 2b · Crítico sin inventario de un fabricante vigilado → 🟡 MONITOREAR

**Entrada:** `CVE-2099-0003`, VMware Workstation. Está en KEV, tiene CVSS 7.8, ransomware «Unknown» y fecha límite 2099-01-25 (15 días). Hay 0 PoC.

| Factor | Puntos |
|---|---|
| KEV | 20 |
| CVSS 7.8 | 10 |
| Vence en 15 días | 5 |
| **Total** | **35** |

**Regla:** V3. VMware está en el inventario (ACT-003 vCenter Server), pero Workstation no.

**Razones esperadas:**
1. «VMware está en el inventario, pero Workstation no: confirme que no se use.»
2. «CISA confirma que se está explotando activamente.»

### Caso 3 · Mención sin verificar → 🟡 MONITOREAR

**Entrada:** una publicación de Reddit r/netsec del 2099-01-09: «Rumores de un 0-day en FortiGate SSL-VPN explotado activamente». No cita CVE. Tecnologías detectadas: Fortinet y FortiGate. Activo relacionado: ACT-001. Verificación: **Sin verificar**.

| Factor | Puntos |
|---|---|
| Inventario | 20 |
| **Total** | **20** |

**Regla:** M3. M2 no aplica porque la fuente no está verificada, y por la regla de seguridad 1 no puede escalar sola.

**Razones esperadas:**
1. «Menciona Fortinet FortiGate, relacionado con ACT-001 del inventario.»
2. «Fuente sin verificar (Reddit r/netsec): publicación de la comunidad.»
3. «No cita CVE ni hay confirmación de CISA o del fabricante.»

**Qué demuestra:** un rumor nunca produce ACTUAR YA. Si después aparece un CVE en el KEV, el caso pasa a la vulnerabilidad correspondiente.

### Caso 4 · No aplica → ⚪ DESCARTAR / NO APLICA

**Entrada:** `CVE-2099-0004`, Acme PrintServe. Está en KEV, tiene CVSS 5.3, ransomware «Unknown» y fecha límite 2099-02-24 (45 días). Hay 0 PoC y ninguna mención.

| Factor | Puntos |
|---|---|
| KEV | 20 |
| CVSS 5.3 | 5 |
| **Total** | **25** |

**Regla:** V4.

**Razones esperadas:**
1. «No coincide con ningún activo del inventario ni con los fabricantes vigilados.»

**Siguiente paso:** no requiere acción.

### Caso 5 · Víctima de ransomware en Colombia y de nuestro sector → 🟠 REVISAR HOY

**Entrada:** un reclamo en ransomware.live del 2099-01-09. Grupo: «grupo-lab». Víctima: «Banco Ficticio S.A.». País: CO. Sector: Financiero. Verificación: **Sin verificar** (es un reclamo del atacante).

| Factor | Puntos |
|---|---|
| Sector Financiero | 15 |
| Colombia | 10 |
| Ransomware | 10 |
| **Total** | **35** |

**Regla:** M2, porque es una víctima en Colombia del mismo sector.

**Razones esperadas:**
1. «La víctima es del mismo sector (Financiero) y país (Colombia).»
2. «El grupo grupo-lab está atacando organizaciones similares: revise sus IOC y técnicas conocidas.»
3. «Fuente sin verificar (ransomware.live): es un reclamo publicado por el atacante.»

**Siguiente paso:** confirmar exposición y relación con terceros (¿es proveedor o socio?) antes del cierre del día.

### Caso 6 · Inventario con coincidencia amplia y sin CVSS → 🟠 REVISAR HOY

**Entrada:** `CVE-2099-0006`, Microsoft Windows. Está en KEV y la coincidencia es **amplia** con ACT-004 Windows Server (ALTA). No tiene CVSS (NVD aún no lo publica). Ransomware «Unknown». Fecha límite 2099-02-04 (25 días). Hay 0 PoC.

| Factor | Puntos |
|---|---|
| Inventario | 30 |
| Criticidad ALTA | 6 |
| KEV | 20 |
| CVSS (sin dato) | 0 |
| Vence en 25 días | 5 |
| **Total** | **61** |

**Regla:** V2. Hay inventario, pero ninguna señal fuerte. Por la regla de seguridad 2, la falta de CVSS no lo baja de REVISAR HOY.

**Razones esperadas:**
1. «Puede afectar a ACT-004 (Windows Server): la coincidencia es amplia («Windows»), confirme la versión.»
2. «CISA confirma que se está explotando activamente.»
3. «Sin CVSS de NVD todavía.»

### Caso 7 · La organización aparece como víctima → 🔴 ACTUAR YA

**Entrada:** un reclamo en ransomware.live del 2099-01-10. Grupo: «grupo-lab». Víctima: **«Organizacion de ejemplo»**. País: CO. Sector: Financiero. Verificación: **Sin verificar**.

| Factor | Puntos |
|---|---|
| Organización | 50 |
| Sector | 15 |
| Colombia | 10 |
| Ransomware | 10 |
| **Total** | **85** |

**Regla:** M1, la única excepción a «sin verificar».

**Razones esperadas:**
1. «La publicación nombra a Organizacion de ejemplo como víctima.»
2. «Fuente sin verificar (ransomware.live): hay que confirmar el reclamo.»

**Siguiente paso:** activar el procedimiento de respuesta a incidentes y verificar el reclamo.

### Caso 8 · Noticia verificada que cita un CVE del caso 1 → 🟠 REVISAR HOY

**Entrada:** una noticia de BleepingComputer del 2099-01-09: «Ransomware explota CVE-2099-0001 en FortiOS». Cita CVE-2099-0001, que está en KEV. Activo relacionado: ACT-001. Verificación: medio especializado.

| Factor | Puntos |
|---|---|
| KEV | 20 |
| Inventario | 20 |
| Ransomware | 10 |
| Medio | 5 |
| **Total** | **55** |

**Regla:** M2.

**Razones esperadas:**
1. «Cita CVE-2099-0001, que afecta a ACT-001: ver su veredicto (ACTUAR YA).»
2. «Fuente verificada (BleepingComputer).»

**Qué demuestra:** la mención no duplica la alerta. El veredicto de la vulnerabilidad manda.

## 5. Formato de un caso (para la Fase E)

Cada caso será un archivo `laboratorio/casos/caso_NN_<nombre>.json`:

```json
{
  "caso": "01_critico_ransomware_inventario",
  "tipo": "vulnerabilidad",
  "hoy": "2099-01-10",
  "entrada": {
    "cveID": "CVE-2099-0001",
    "vendorProject": "Fortinet",
    "product": "FortiOS",
    "knownRansomwareCampaignUse": "Known",
    "dueDate": "2099-01-15",
    "cvss_puntuacion": 9.8,
    "poc_cantidad": 3,
    "menciones": [{"fuente": "BleepingComputer", "verificacion": "Medio especializado"}]
  },
  "esperado": {
    "veredicto": "ACTUAR_YA",
    "regla": "V1",
    "puntaje": 100,
    "razones_contienen": ["ACT-001", "ransomware", "CVSS 9.8", "5 días"]
  }
}
```

## 6. Criterios de aceptación

| Criterio | Exigencia |
|---|---|
| Veredicto | Exacto en el **100 %** de los casos |
| Regla aplicada | Exacta |
| Puntaje | Exacto (R1 es determinista) |
| Razones | Contienen todas las frases de `razones_contienen`, y ninguna menciona un dato que no esté en la entrada |
| Ejecución | `python3 -m modules.laboratorio` (futuro), sin red, en menos de 1 segundo |
| Integración | Paso de GitHub Actions antes de generar el boletín. Si un caso falla, no se publica (igual que las pruebas actuales) |

## 7. Cómo agregar un caso

1. Describa la situación real que lo motiva, sin datos de la organización ni del inventario privado.
2. Use CVE `CVE-2099-NNNN` y nombres inventados.
3. Calcule el puntaje y la regla a mano con [03](03_modelo_veredicto.md) y escríbalos en «esperado».
4. Agregue la fila a la tabla de la sección 3.
