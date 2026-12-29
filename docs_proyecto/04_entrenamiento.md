# 04 · Entrenamiento y calibración

> **Estado:** **diseño.** Hoy **no existe ningún modelo entrenado** en el proyecto.

Volver a [01 Arquitectura](01_arquitectura.md) · Reglas en [03 Modelo de veredicto](03_modelo_veredicto.md).

## 1. Qué NO es todavía

Para que nadie se confunda al leer el boletín:

| Afirmación | ¿Es cierta hoy? |
|---|---|
| «El veredicto lo da un modelo de inteligencia artificial» | ❌ No. Lo dan **reglas fijas** (versión R1), escritas en [03](03_modelo_veredicto.md) |
| «El puntaje es la probabilidad de que me ataquen» | ❌ No. Es una **suma de puntos** para ordenar. No está calibrado como probabilidad |
| «El sistema aprende solo con cada boletín» | ❌ No. Las reglas cambian solo cuando una persona las revisa y publica una versión nueva |
| «EPSS es un modelo nuestro» | ❌ No. EPSS es un modelo externo de FIRST. Nosotros solo leeríamos su resultado (y todavía no se consulta) |
| «Un PoC público prueba que la vulnerabilidad es explotable en mi activo» | ❌ No. Indica que hay código público. Puede ser falso, incompleto o no aplicar a su versión |
| «Los datasets de Kaggle y Hugging Face ya se usan» | ❌ No. Están **registrados como candidatos** en `fuentes_datasets.yaml`. No se descargan |

## 2. Fase inicial: reglas transparentes, calibradas a mano

### 2.1 Con respecto a qué se calibra

En esta fase **no se entrena nada**. «Calibrar» quiere decir **ajustar puntos y umbrales** de las reglas para que el veredicto coincida con lo que decidiría un analista. Las señales son:

| Señal | Uso en R1 | Por qué |
|---|---|---|
| **CISA KEV** | +20 y base del universo de vulnerabilidades | Explotación activa confirmada por una autoridad |
| **CVSS** (NVD) | +5 / +10 / +15. Regla V1 si ≥ 9.0 | Severidad técnica estándar |
| **EPSS** (FIRST, futuro) | +5 / +10. Regla V1 si ≥ 0.50 | Probabilidad de explotación a 30 días, calculada por FIRST |
| **Ransomware** (CISA) | +10. Regla V1 | Impacto de negocio máximo |
| **Vencimiento** (CISA `dueDate`) | +5 / +10. Regla V1 si está vencida o a 7 días o menos | Urgencia operativa |
| **Menciones** (OSINT, 14 días) | +2 / +5. Reglas V3, M2 y M3 | Actividad reciente y contexto regional |
| **PoC públicos** (PoC-in-GitHub) | +5 | Facilita la explotación |
| **Cruce con el inventario** | +30 y criticidad +3 a +10. Condición de V1 y V2 | Sin activo afectado, no es urgente para la organización |

### 2.2 Contra qué se mide

| Referencia | Cómo se usa | Meta R1 |
|---|---|---|
| **Laboratorio** ([05](05_laboratorio.md)) | Casos con veredicto esperado. Funcionan como pruebas de regresión: si un cambio de reglas rompe un caso, no se publica | 100 % de los casos |
| **Revisión del analista** | En la tabla `veredictos` el analista marca `de_acuerdo` o `desacuerdo` y su veredicto (ver [02](02_base_de_datos.md)) | ≥ 90 % de acuerdo en ACTUAR YA y REVISAR HOY |
| **Omisiones** | Vulnerabilidades del inventario que el analista subió a ACTUAR YA y las reglas no | **0** |
| **Carga diaria** | Cantidad de ACTUAR YA por día | Pocas y atendibles; si son demasiadas, las reglas no distinguen |
| **Retrospectiva** | CVE que CISA marcó después como ransomware o que aparecieron en menciones de la región: ¿qué veredicto tenían antes? | Revisión mensual |

### 2.3 Procedimiento para cambiar las reglas

1. Proponer el cambio en [03](03_modelo_veredicto.md) con su motivo («demasiados ACTUAR YA por coincidencias amplias»).
2. Crear una versión nueva (`R1` → `R2`). Las versiones anteriores no se editan.
3. Ejecutar el laboratorio. Si un caso cambia de veredicto, debe ser a propósito, y se actualiza el caso con la justificación.
4. Recalcular los veredictos de los últimos 30 días con R2, en paralelo, y comparar con R1 y con las revisiones del analista.
5. Publicar. Cada veredicto guarda su `version_reglas`, así que siempre se sabe con qué reglas se calculó.

## 3. Fase futura: modelos de apoyo (ML)

Solo se considera cuando las reglas estén estables y haya suficientes revisiones del analista. Un modelo **nunca reemplaza las reglas**: aporta un factor con peso limitado y su propia razón («El clasificador estima que es phishing: 0,92»), y nunca decide ACTUAR YA solo.

### 3.1 Licencias permitidas (regla estricta)

Solo datasets de **Kaggle, Hugging Face o GitHub** que estén **Aprobados** en `fuentes_datasets.yaml` y validados por `python3 -m modules.licencias`:

| Permitidas | Prohibidas |
|---|---|
| MIT · Apache-2.0 · BSD-2-Clause · BSD-3-Clause · CC0-1.0 · CC-BY-4.0 (con atribución) | **GPL · AGPL**, LGPL, CC-BY-NC, CC-BY-SA, ODbL, licencias propias, sin licencia o no verificable |

Tampoco se copia código GPL o AGPL dentro del proyecto. Si un dataset compila otros (como `ealvaradob/phishing-dataset`), hay que verificar la licencia de **cada origen**: ese caso se rechazó porque incluye una fuente LGPL.

### 3.2 Usos candidatos y datasets ya evaluados

| Uso futuro | Para qué sirve en el veredicto | Datasets candidatos (estado en `fuentes_datasets.yaml`) |
|---|---|---|
| Extraer entidades de menciones (grupo, malware, víctima, sector) | Mejora el cruce de menciones (reglas M2 y M3) | `mrmoor/cyber-threat-intelligence` (HF, CC-BY-4.0, Aprobada) |
| Relacionar CVE con técnicas ATT&CK | Una razón adicional: «Permite acceso inicial» | `CIRCL/vulnerability-attack-techniques` (HF, CC-BY-4.0, Aprobada) |
| Estimar la severidad de un CVE sin CVSS | Evita el «sin dato» mientras NVD lo publica (con un peso menor que el CVSS real) | `CIRCL/vulnerability-scores` (HF, CC-BY-4.0, Aprobada), `stasvinokur/cve-and-cwe-dataset-1999-2025` (HF, CC0-1.0, Aprobada), `andrewkronser/cve-…` (Kaggle, CC0-1.0, Aprobada) |
| Clasificar URL de phishing (si se agregan IOC) | Factor para menciones con URL | `pirocheto/phishing-url` (HF, CC-BY-4.0), `sid321axn/malicious-urls-dataset` (Kaggle, CC0-1.0), `shashwatwork/web-page-phishing-detection-dataset` (Kaggle, CC-BY-4.0), todos Aprobados |
| Normalizar alias de grupos de ransomware | Que «LockBit 3.0» y «lockbit3» sean el mismo grupo | `MISP/misp-galaxy` (GitHub, CC0-1.0, Aprobada) |

### 3.3 Condiciones para entrenar

1. **Datos fuera del repositorio.** Los datasets se descargan en local o en un entorno aparte, nunca en `git`. El repositorio solo guarda el registro de licencias.
2. **Atribución.** Cada modelo tiene una ficha (`docs_proyecto/modelos/<nombre>.md`) con los datasets, sus licencias, el texto de atribución y la fecha de verificación.
3. **Evaluación separada.** Se entrena con una parte de los datos y se mide con otra. Se informan precisión y exhaustividad, no solo exactitud.
4. **Explicación.** Cada predicción que entra al veredicto produce una frase. Si no se puede explicar, no entra.
5. **Reversible.** Apagar el modelo deja las reglas R funcionando igual.
6. **Revisión de licencias** antes de cada reentrenamiento: `python3 -m modules.licencias --verificar-en-linea`.
