"""
Módulo de consulta de la API pública v2 de NVD (National Vulnerability Database).

Permite consultar un CVE individual y enriquecer las vulnerabilidades del
catálogo CISA KEV (ver modules/cisa.py) con su descripción, puntuación CVSS,
severidad, vector y referencias principales.

Límites de velocidad de NVD:
    - Sin API key: 5 peticiones cada 30 segundos (pausa de 6 s entre peticiones).
    - Con API key: 50 peticiones cada 30 segundos.
La API key puede pasarse como argumento o en la variable de entorno NVD_API_KEY.

Solo usa la biblioteca estándar de Python.
"""

import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

# URL base de la API de CVEs de NVD, versión 2.0
URL_NVD_CVES = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Tiempo máximo de espera de cada petición HTTP, en segundos
TIEMPO_ESPERA = 30

# Pausa entre peticiones sin API key (5 peticiones / 30 s) y con API key
PAUSA_SIN_API_KEY = 6
PAUSA_CON_API_KEY = 1

# Espera antes de reintentar cuando NVD indica que se superó el límite
ESPERA_TRAS_LIMITE = 30

# Variable de entorno de la que se lee la API key si no se pasa como argumento
VARIABLE_API_KEY = "NVD_API_KEY"

# Número máximo de referencias que se devuelven por CVE
MAX_REFERENCIAS = 5

# Etiquetas de NVD que marcan una referencia como prioritaria, en orden
ETIQUETAS_PRIORITARIAS = (
    "Vendor Advisory",
    "Patch",
    "Mitigation",
    "US Government Resource",
    "Exploit",
    "Third Party Advisory",
)

# Métricas CVSS en orden de preferencia: v3.1, luego v3.0 y por último v2.0
METRICAS_CVSS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

# Formato válido de un identificador CVE (ej. CVE-2021-44228)
PATRON_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class ErrorNVD(Exception):
    """Error al consultar o interpretar la respuesta de la API de NVD."""


class CVENoEncontrado(ErrorNVD):
    """El CVE no existe en NVD o su identificador no es válido."""


class LimiteNVDExcedido(ErrorNVD):
    """NVD rechazó la petición por superar el límite de velocidad."""


def _obtener_api_key(api_key):
    """Devuelve la API key indicada o la de la variable de entorno NVD_API_KEY."""
    return api_key or os.environ.get(VARIABLE_API_KEY) or None


def _realizar_peticion(parametros, api_key=None, tiempo_espera=TIEMPO_ESPERA):
    """
    Realiza una petición GET a la API de NVD y devuelve el JSON decodificado.

    Raises:
        CVENoEncontrado: Si NVD responde 404.
        LimiteNVDExcedido: Si NVD responde 403 o 429 (límite de velocidad).
        ErrorNVD: Ante otros errores HTTP, de conexión, de tiempo o de JSON.
    """
    url = f"{URL_NVD_CVES}?{urllib.parse.urlencode(parametros)}"
    cabeceras = {
        "User-Agent": "investigador-amenazas/1.0",
        "Accept": "application/json",
    }
    if api_key:
        cabeceras["apiKey"] = api_key

    peticion = urllib.request.Request(url, headers=cabeceras)

    # 1. Consulta HTTP con manejo de errores de red y de respuesta
    try:
        with urllib.request.urlopen(peticion, timeout=tiempo_espera) as respuesta:
            contenido = respuesta.read()
    except urllib.error.HTTPError as error:
        # NVD explica el motivo del error en la cabecera "message"
        detalle = error.headers.get("message") if error.headers else None
        detalle = detalle or error.reason
        if error.code == 404 and "apikey" in str(detalle).lower():
            # NVD también responde 404 cuando la API key no es válida
            raise ErrorNVD(f"API key de NVD no válida: {detalle}") from error
        if error.code == 404:
            raise CVENoEncontrado(f"NVD respondió 404: {detalle}") from error
        if error.code in (403, 429):
            # NVD usa 403 y 429 para indicar que se superó el límite
            raise LimiteNVDExcedido(
                f"NVD rechazó la petición por límite de velocidad "
                f"(HTTP {error.code}): {detalle}"
            ) from error
        raise ErrorNVD(f"NVD respondió con error HTTP {error.code}: {detalle}") from error
    except urllib.error.URLError as error:
        # urllib puede envolver el tiempo agotado dentro de un URLError
        if isinstance(error.reason, (TimeoutError, socket.timeout)):
            raise ErrorNVD(
                f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar NVD"
            ) from error
        # Fallo de conexión: DNS, red no disponible, certificado TLS, etc.
        raise ErrorNVD(f"No se pudo conectar con NVD: {error.reason}") from error
    except (TimeoutError, socket.timeout) as error:
        # Se superó el tiempo máximo de espera durante la lectura
        raise ErrorNVD(
            f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar NVD"
        ) from error

    # 2. Decodificación del JSON
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ErrorNVD(f"La respuesta de NVD no es un JSON válido: {error}") from error

    if not isinstance(datos, dict):
        raise ErrorNVD("La respuesta de NVD no tiene la estructura esperada")
    return datos


def _extraer_descripcion(cve):
    """
    Devuelve (descripción, idioma): primero en español y, si no existe,
    en inglés. Si no hay ninguna de las dos, devuelve ("", "").
    """
    descripciones = {
        d.get("lang"): d.get("value", "")
        for d in cve.get("descriptions", [])
        if isinstance(d, dict)
    }
    for idioma in ("es", "en"):
        if descripciones.get(idioma):
            return descripciones[idioma], idioma
    return "", ""


def _extraer_cvss(cve):
    """
    Devuelve la métrica CVSS preferida del CVE como diccionario con las
    claves version, puntuacion, severidad y vector.

    Orden de preferencia: v3.1, v3.0 y v2.0. Dentro de cada versión se
    prefiere la evaluación primaria (la de NVD) sobre las secundarias.
    Si el CVE no tiene métricas, todos los valores son None.
    """
    metricas = cve.get("metrics", {}) or {}
    for clave in METRICAS_CVSS:
        lista = [m for m in metricas.get(clave, []) if isinstance(m, dict)]
        if not lista:
            continue
        # Evaluación primaria primero; si no existe, la primera disponible
        metrica = next((m for m in lista if m.get("type") == "Primary"), lista[0])
        datos_cvss = metrica.get("cvssData", {}) or {}
        return {
            "version": datos_cvss.get("version"),
            "puntuacion": datos_cvss.get("baseScore"),
            # En v3.x la severidad está en cvssData; en v2.0, en la métrica
            "severidad": datos_cvss.get("baseSeverity") or metrica.get("baseSeverity"),
            "vector": datos_cvss.get("vectorString"),
        }
    return {"version": None, "puntuacion": None, "severidad": None, "vector": None}


def _extraer_referencias(cve, maximo=MAX_REFERENCIAS):
    """
    Devuelve hasta `maximo` referencias del CVE, priorizando las que tienen
    etiquetas relevantes (aviso del fabricante, parche, mitigación, etc.).
    """
    referencias = [r for r in cve.get("references", []) if isinstance(r, dict)]

    def prioridad(referencia):
        # Menor valor = mayor prioridad; sin etiqueta prioritaria va al final
        etiquetas = referencia.get("tags", []) or []
        posiciones = [
            ETIQUETAS_PRIORITARIAS.index(e)
            for e in etiquetas
            if e in ETIQUETAS_PRIORITARIAS
        ]
        return min(posiciones, default=len(ETIQUETAS_PRIORITARIAS))

    # sorted es estable: a igual prioridad se mantiene el orden de NVD
    seleccionadas = []
    urls_vistas = set()
    for r in sorted(referencias, key=prioridad):
        # NVD repite la misma URL cuando la reportan varias fuentes
        url = r.get("url", "")
        if not url or url in urls_vistas:
            continue
        urls_vistas.add(url)
        seleccionadas.append(
            {
                "url": url,
                "fuente": r.get("source", ""),
                "etiquetas": r.get("tags", []) or [],
            }
        )
        if len(seleccionadas) >= maximo:
            break
    return seleccionadas


def consultar_cve_nvd(cve_id, api_key=None, tiempo_espera=TIEMPO_ESPERA):
    """
    Consulta un CVE individual en la API v2 de NVD.

    Args:
        cve_id (str): Identificador del CVE, por ejemplo "CVE-2021-44228".
        api_key (str, opcional): API key de NVD. Si se omite, se usa la
            variable de entorno NVD_API_KEY, si existe.
        tiempo_espera (int | float): Segundos máximos de espera (30 por defecto).

    Returns:
        dict: Con las claves:
            cveID, descripcion, idioma_descripcion ("es" o "en"),
            cvss_version, cvss_puntuacion, cvss_severidad
            (CRITICAL, HIGH, MEDIUM, LOW), cvss_vector, referencias
            (lista de {url, fuente, etiquetas}), publicado,
            ultima_modificacion y estado.
        Los campos CVSS valen None si NVD aún no ha evaluado el CVE.

    Raises:
        CVENoEncontrado: Si el identificador no es válido o el CVE no existe.
        LimiteNVDExcedido: Si NVD rechaza la petición por límite de velocidad.
        ErrorNVD: Ante errores de conexión, tiempo de espera, HTTP o JSON.
    """
    # Normalizar y validar el identificador antes de consultar
    cve_id = (cve_id or "").strip().upper()
    if not PATRON_CVE.match(cve_id):
        raise CVENoEncontrado(f"Identificador CVE no válido: {cve_id!r}")

    datos = _realizar_peticion(
        {"cveId": cve_id}, _obtener_api_key(api_key), tiempo_espera
    )

    # NVD responde 200 con una lista vacía cuando el CVE no existe
    resultados = datos.get("vulnerabilities")
    if not isinstance(resultados, list):
        raise ErrorNVD("La respuesta de NVD no contiene la lista 'vulnerabilities'")
    if not resultados:
        raise CVENoEncontrado(f"{cve_id} no existe en NVD")

    cve = resultados[0].get("cve", {}) if isinstance(resultados[0], dict) else {}
    descripcion, idioma = _extraer_descripcion(cve)
    cvss = _extraer_cvss(cve)

    return {
        "cveID": cve.get("id", cve_id),
        "descripcion": descripcion,
        "idioma_descripcion": idioma,
        "cvss_version": cvss["version"],
        "cvss_puntuacion": cvss["puntuacion"],
        "cvss_severidad": cvss["severidad"],
        "cvss_vector": cvss["vector"],
        "referencias": _extraer_referencias(cve),
        "publicado": cve.get("published", ""),
        "ultima_modificacion": cve.get("lastModified", ""),
        "estado": cve.get("vulnStatus", ""),
    }


def enriquecer_con_nvd(
    vulnerabilidades,
    api_key=None,
    pausa=None,
    tiempo_espera=TIEMPO_ESPERA,
    mostrar_progreso=False,
):
    """
    Añade los datos de NVD a cada vulnerabilidad de una lista de CISA KEV.

    Consulta los CVE uno a uno, con una pausa entre peticiones para respetar
    el límite de velocidad de NVD. Si NVD indica que se superó el límite,
    espera 30 segundos y reintenta ese CVE una sola vez. Un error en un CVE
    no detiene el proceso: se registra en el campo "nvd_error".

    La lista original no se modifica: se devuelven copias de cada entrada.

    Args:
        vulnerabilidades (list[dict]): Entradas con la clave "cveID", por
            ejemplo las devueltas por modules.cisa.obtener_catalogo_cisa().
        api_key (str, opcional): API key de NVD. Si se omite, se usa la
            variable de entorno NVD_API_KEY, si existe.
        pausa (int | float, opcional): Segundos entre peticiones. Por
            defecto 6 sin API key y 1 con API key.
        tiempo_espera (int | float): Segundos máximos de espera por petición.
        mostrar_progreso (bool): Si es True, imprime el avance por pantalla.

    Returns:
        list[dict]: Copia de cada vulnerabilidad con dos claves nuevas:
            "nvd": dict devuelto por consultar_cve_nvd(), o None si falló.
            "nvd_error": mensaje de error, o None si la consulta fue bien.
    """
    api_key = _obtener_api_key(api_key)
    if pausa is None:
        pausa = PAUSA_CON_API_KEY if api_key else PAUSA_SIN_API_KEY

    enriquecidas = []
    total = len(vulnerabilidades)
    for indice, vulnerabilidad in enumerate(vulnerabilidades, start=1):
        # Pausa entre peticiones (no antes de la primera)
        if indice > 1:
            time.sleep(pausa)

        copia = dict(vulnerabilidad)
        cve_id = copia.get("cveID", "")
        copia["nvd"] = None
        copia["nvd_error"] = None

        # Un intento normal y, si se supera el límite, un único reintento
        for intento in (1, 2):
            try:
                copia["nvd"] = consultar_cve_nvd(cve_id, api_key, tiempo_espera)
                copia["nvd_error"] = None
                break
            except LimiteNVDExcedido as error:
                copia["nvd_error"] = str(error)
                if intento == 1:
                    if mostrar_progreso:
                        print(
                            f"  Límite de NVD superado; esperando "
                            f"{ESPERA_TRAS_LIMITE} s para reintentar..."
                        )
                    time.sleep(ESPERA_TRAS_LIMITE)
            except ErrorNVD as error:
                copia["nvd_error"] = str(error)
                break

        if mostrar_progreso:
            estado = "OK" if copia["nvd"] else f"ERROR: {copia['nvd_error']}"
            print(f"  [{indice}/{total}] {cve_id}: {estado}")

        enriquecidas.append(copia)

    return enriquecidas


def _imprimir_cve(datos):
    """Muestra por pantalla un resumen legible de un CVE consultado."""
    print(f"CVE:          {datos['cveID']}")
    print(f"Estado:       {datos['estado']}")
    print(f"Publicado:    {datos['publicado']}")
    print(
        f"CVSS:         {datos['cvss_puntuacion']} ({datos['cvss_severidad']}) "
        f"v{datos['cvss_version']}"
    )
    print(f"Vector:       {datos['cvss_vector']}")
    print(f"Descripción ({datos['idioma_descripcion']}): {datos['descripcion'][:300]}")
    print("Referencias:")
    for referencia in datos["referencias"]:
        etiquetas = ", ".join(referencia["etiquetas"]) or "sin etiquetas"
        print(f"  - {referencia['url']}  [{etiquetas}]")


if __name__ == "__main__":
    # Prueba rápida desde terminal:
    #   python3 -m modules.nvd                       -> consulta CVE-2021-44228
    #   python3 -m modules.nvd CVE-2023-4966         -> consulta ese CVE
    #   python3 -m modules.nvd CVE-A CVE-B ...       -> prueba enriquecer_con_nvd
    import sys

    ids = sys.argv[1:] or ["CVE-2021-44228"]

    if len(ids) == 1:
        try:
            _imprimir_cve(consultar_cve_nvd(ids[0]))
        except ErrorNVD as error:
            print(f"Error: {error}")
            raise SystemExit(1)
    else:
        print(f"Enriqueciendo {len(ids)} CVE con NVD...")
        resultado = enriquecer_con_nvd(
            [{"cveID": i} for i in ids], mostrar_progreso=True
        )
        for vuln in resultado:
            nvd = vuln["nvd"]
            if nvd:
                print(
                    f"{vuln['cveID']:<18} {nvd['cvss_puntuacion']} "
                    f"{nvd['cvss_severidad']} (v{nvd['cvss_version']})"
                )
            else:
                print(f"{vuln['cveID']:<18} ERROR: {vuln['nvd_error']}")
