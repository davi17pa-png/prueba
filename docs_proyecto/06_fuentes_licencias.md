# 06 · Fuentes y licencias

> **Estado:** las fuentes en vivo y el registro de licencias **están implementados**. Este documento los resume. La fuente de verdad es [`fuentes_datasets.yaml`](../fuentes_datasets.yaml), que valida `modules/licencias.py`.

Volver a [01 Arquitectura](01_arquitectura.md).

## 1. Reglas generales

1. **Solo fuentes públicas, gratuitas y sin clave.** Nada de dark web, credenciales ni saltar bloqueos o términos de uso. Si una fuente bloquea o pide clave, se registra y se sigue con las demás.
2. **Licencia estricta para datasets.** Solo se aprueban MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0 y CC-BY-4.0 (esta con atribución).
3. **Se rechaza:** GPL, AGPL, LGPL, CC-BY-NC, CC-BY-SA, ODbL, licencias propias, sin licencia o no verificable. Tampoco se copia código GPL o AGPL dentro del proyecto.
4. **Nada grande ni sensible en el repositorio.** No se suben datasets, IP, hostnames ni el inventario real (ver [01 §5](01_arquitectura.md#5-inventario-público-frente-a-inventario-privado-fase-b)).
5. **Atribución visible.** Las atribuciones se muestran en la pestaña «Fuentes y licencias» de GitHub Pages y de Streamlit.

## 2. Fuentes en vivo

| Fuente | Uso | Condiciones | Confianza en el veredicto | Estado al 29/12/2026 |
|---|---|---|---|---|
| CISA KEV | Base del boletín: explotación activa, ransomware y fecha límite | Dominio público (CC0-1.0). No implica respaldo de CISA | Oficial | ✅ Funciona |
| NIST NVD API 2.0 | Descripción y CVSS | Aviso obligatorio: «This product uses data from the NVD API but is not endorsed or certified by the NVD.» | Oficial | ✅ Funciona |
| BleepingComputer (RSS) | Noticias | RSS público; se guarda título, resumen corto y enlace | Verificada (medio) | ✅ Funciona |
| The Hacker News (RSS) | Noticias | Ídem | Verificada (medio) | ✅ Funciona |
| SecurityWeek (RSS) | Noticias | Ídem | Verificada (medio) | ✅ Funciona |
| Reddit r/netsec (RSS) | Comunidad | Reddit restringe el acceso automatizado; no se esquiva | **Sin verificar** | ❌ Bloqueado (404, 429 o pide iniciar sesión) |
| ransomware.live (API v2) | Víctimas recientes de ransomware | API pública sin autenticación y con límite de uso. No se guardan capturas, `.onion` ni textos del atacante | **Sin verificar** (reclamos del atacante) | ✅ Funciona |
| abuse.ch ThreatFox y URLhaus | IOC recientes | Exigen un Auth-Key gratuito desde el 21/10/2026 | Verificada | ❌ Requieren clave (401/410) |
| **EPSS (FIRST)**, propuesta | Probabilidad de explotación ([03](03_modelo_veredicto.md)) | API pública sin clave. **Términos de uso y atribución por verificar** en la página oficial de FIRST antes de integrarla | Oficial (modelo externo) | ⏳ Pendiente: no se consulta |

## 3. Datasets evaluados (resumen)

Verificados en la página oficial de cada plataforma el **29/12/2026**: **36 datasets**, de los cuales **18 están aprobados**, **2 pendientes** y **16 rechazados**.

| Integración | Datasets |
|---|---|
| **En el boletín diario** (GitHub, Aprobada, liviana, JSON, actualización diaria) | `nomi-sec/PoC-in-GitHub` (CC0-1.0): número de PoC públicos por CVE, sin enlazar exploits |
| **Ya en vivo por API oficial** | `cisagov/kev-data` (CC0-1.0), el mismo catálogo que consume `modules/cisa.py` |
| **Candidatos para entrenamiento** (no se descargan; ver [04](04_entrenamiento.md)) | `CIRCL/vulnerability-attack-techniques`, `CIRCL/vulnerability-scores`, `mrmoor/cyber-threat-intelligence`, `pirocheto/phishing-url` (HF, CC-BY-4.0); `stasvinokur/cve-and-cwe-dataset-1999-2025` (HF, CC0-1.0); `github/advisory-database` (GitHub, CC-BY-4.0); `MISP/misp-galaxy` (GitHub, CC0-1.0); 5 de Kaggle (CC0-1.0, CC-BY-4.0, Apache-2.0 y MIT) |
| **Aprobados pero no integrados** | `trickest/cve` (formato Markdown), `nuclei-templates` (plantillas de escaneo), `Phishing.Database` y `maltrail` (contienen hostnames e IP) |
| **Pendientes** | `MISP/misp-warninglists` (licencia distinta por lista), `agentdatafeed/ransomware-claims` (procedencia por verificar) |
| **Rechazados** (ejemplos) | GPL/LGPL: `zefang-liu/phishing-email-dataset`, `subhajournal/phishingemails` · NC/SA: `threatcluster/…`, `krooz0/…`, `naserabdullahalam/…` · Licencia propia: `cvelistV5`, `mitre/cti` · Sin licencia: `fkie-cad/nvd-json-data-feeds`, `CIRCL/vulnerability`, `UNSW-NB15` · Conflicto de origen: `ealvaradob/phishing-dataset` (incluye una fuente LGPL) |

La tabla completa, con la URL de cada licencia, el uso comercial y el texto de atribución, está en `fuentes_datasets.yaml` y en la pestaña «Fuentes y licencias».

## 4. Cómo se hace cumplir

| Control | Dónde |
|---|---|
| El validador falla si una fuente **Aprobada** tiene una licencia no permitida, si el texto de la licencia la contradice (GPL, NC, SA…) o si falta la atribución en CC-BY | `python3 -m modules.licencias` (paso de GitHub Actions antes de publicar) |
| La lista de licencias permitidas está fija en el código: el YAML no puede ampliarla | `modules/licencias.py` → `PERMITIDAS` |
| La integración automática exige `Aprobada` + `integracion: automatica` + CSV/JSON. Kaggle y Hugging Face además necesitan `liviano: true` y `datos_actuales: true` | `validar()` y `aprobada_para_integracion()` |
| Falla cerrado: sin PyYAML, o con un registro inválido, no se integra ningún dataset y el boletín sale igual con un aviso | `modules/datasets.py` |
| Reverificación contra las páginas oficiales, sin claves | `python3 -m modules.licencias --verificar-en-linea` |

## 5. Cómo agregar una fuente o dataset

1. Confirme que es **pública y sin clave**, y que sus términos permiten el uso automatizado.
2. Abra la **página oficial** y anote la licencia exacta, su URL y la fecha. Para GitHub sirve la API `repos/{owner}/{repo}/license`; si dice `NOASSERTION`, lea el archivo LICENSE. Para Hugging Face, la tarjeta del dataset. Para Kaggle, el campo «License» de la página.
3. Si el dataset **compila otros**, verifique cada origen.
4. Agregue la entrada a `fuentes_datasets.yaml` con todos los campos. Escriba `"sí"` y `"no"` **entre comillas**: en YAML un `no` sin comillas se convierte en falso.
5. Ejecute `python3 -m modules.licencias` y `python3 -m unittest discover -s tests`.
6. Si es una fuente en vivo, agréguela en `modules/osint.py` con su nivel de confianza y, si corresponde, en `fuentes_en_vivo` del YAML con su atribución.
