"""
Módulo de consulta de familias de malware recientes en abuse.ch (ThreatFox).

Sección complementaria del boletín diario: obtiene los indicadores de
compromiso (IOC) reportados en los últimos días en ThreatFox y los agrupa por
familia de malware para mostrar las más activas.

Acceso:
    Desde el 21 de octubre de 2026, abuse.ch exige un Auth-Key para sus
    exportaciones y su API. El Auth-Key es GRATUITO y se obtiene en
    https://auth.abuse.ch/. Este módulo lo lee del argumento auth_key o de la
    variable de entorno ABUSECH_AUTH_KEY. Sin Auth-Key, la función principal
    devuelve una lista vacía y registra un aviso, sin detener el programa.

Fuente: API de ThreatFox (consulta "get_iocs"), documentada en
https://threatfox.abuse.ch/api/

Solo usa la biblioteca estándar de Python.
"""

import json
import logging
import os
import re
import socket
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime

# Registro de avisos del módulo (el programa principal decide si mostrarlos)
registro = logging.getLogger(__name__)

# URL de la API de ThreatFox
URL_THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"

# Tiempo máximo de espera de la consulta HTTP, en segundos
TIEMPO_ESPERA = 30

# Variable de entorno con el Auth-Key gratuito de abuse.ch
VARIABLE_AUTH_KEY = "ABUSECH_AUTH_KEY"

# Días hacia atrás que se consultan (la API admite de 1 a 7)
DIAS_POR_DEFECTO = 1
DIAS_MAXIMOS = 7

# Número de familias que se devuelven por defecto
TOP_POR_DEFECTO = 10

# Nombre que ThreatFox usa para IOC sin familia identificada
FAMILIA_DESCONOCIDA = "unknown malware"

# Traducción de los tipos de amenaza de ThreatFox (tipo de indicador)
TIPOS_AMENAZA = {
    "botnet_cc": "Servidor C&C de botnet",
    "payload_delivery": "Distribución de payload",
    "payload": "Payload (muestra de malware)",
    "cc_skimming": "Skimming de tarjetas",
}

# Etiquetas o palabras del nombre que indican la categoría de la familia.
# Solo se usan coincidencias exactas de palabra, para no deducir de más.
CATEGORIAS = {
    "rat": "RAT",
    "stealer": "Stealer",
    "infostealer": "Stealer",
    "loader": "Loader",
    "downloader": "Loader",
    "dropper": "Loader",
    "ransomware": "Ransomware",
    "botnet": "Botnet",
    "backdoor": "Backdoor",
    "banker": "Troyano bancario",
    "banking": "Troyano bancario",
    "miner": "Minero de criptomonedas",
    "cryptominer": "Minero de criptomonedas",
    "keylogger": "Keylogger",
    "wiper": "Wiper",
}

# Formato de fechas de ThreatFox (ej. "2026-12-17 08:15:02 UTC")
FORMATO_FECHA = "%Y-%m-%d %H:%M:%S UTC"


class ErrorAbuseCH(Exception):
    """Error al consultar o interpretar la respuesta de abuse.ch."""


def _obtener_auth_key(auth_key):
    """Devuelve el Auth-Key indicado o el de la variable ABUSECH_AUTH_KEY."""
    return (auth_key or os.environ.get(VARIABLE_AUTH_KEY) or "").strip() or None


def consultar_threatfox(
    auth_key=None, dias=DIAS_POR_DEFECTO, tiempo_espera=TIEMPO_ESPERA, url=URL_THREATFOX_API
):
    """
    Descarga los IOC reportados en ThreatFox en los últimos días.

    Args:
        auth_key (str, opcional): Auth-Key gratuito de abuse.ch. Si se omite,
            se usa la variable de entorno ABUSECH_AUTH_KEY.
        dias (int): Días hacia atrás que se consultan, de 1 a 7.
        tiempo_espera (int | float): Segundos máximos de espera (30 por defecto).
        url (str): URL de la API (configurable para pruebas).

    Returns:
        list[dict]: IOC tal como los devuelve ThreatFox. Lista vacía si no
        hay resultados en el periodo.

    Raises:
        ErrorAbuseCH: Si falta el Auth-Key, es inválido, hay un fallo de red,
        se agota el tiempo de espera o la respuesta no es válida.
        ValueError: Si dias está fuera del rango 1-7.
    """
    if not isinstance(dias, int) or not 1 <= dias <= DIAS_MAXIMOS:
        raise ValueError(f"dias debe ser un entero entre 1 y {DIAS_MAXIMOS}: {dias!r}")

    auth_key = _obtener_auth_key(auth_key)
    if not auth_key:
        raise ErrorAbuseCH(
            "Falta el Auth-Key de abuse.ch. Es gratuito: obténgalo en "
            f"https://auth.abuse.ch/ y defina la variable de entorno {VARIABLE_AUTH_KEY}"
        )

    cuerpo = json.dumps({"query": "get_iocs", "days": dias}).encode("utf-8")
    peticion = urllib.request.Request(
        url,
        data=cuerpo,
        method="POST",
        headers={
            "User-Agent": "investigador-amenazas/1.0",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Auth-Key": auth_key,
        },
    )

    # 1. Consulta HTTP con manejo de errores de red y de respuesta
    try:
        with urllib.request.urlopen(peticion, timeout=tiempo_espera) as respuesta:
            # status es None en URLs sin HTTP (file:, data:), útiles para pruebas
            if respuesta.status not in (200, None):
                raise ErrorAbuseCH(f"Respuesta HTTP inesperada de ThreatFox: {respuesta.status}")
            contenido = respuesta.read()
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise ErrorAbuseCH(
                f"ThreatFox rechazó el Auth-Key (HTTP {error.code}). "
                "Compruebe que sea válido en https://auth.abuse.ch/"
            ) from error
        raise ErrorAbuseCH(
            f"ThreatFox respondió con error HTTP {error.code}: {error.reason}"
        ) from error
    except urllib.error.URLError as error:
        # urllib puede envolver el tiempo agotado dentro de un URLError
        if isinstance(error.reason, (TimeoutError, socket.timeout)):
            raise ErrorAbuseCH(
                f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar ThreatFox"
            ) from error
        raise ErrorAbuseCH(f"No se pudo conectar con ThreatFox: {error.reason}") from error
    except (TimeoutError, socket.timeout) as error:
        raise ErrorAbuseCH(
            f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar ThreatFox"
        ) from error

    # 2. Decodificación del JSON
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ErrorAbuseCH(f"La respuesta de ThreatFox no es un JSON válido: {error}") from error

    # 3. Validación: {"query_status": "ok", "data": [...]}
    if not isinstance(datos, dict):
        raise ErrorAbuseCH("La respuesta de ThreatFox no tiene la estructura esperada")
    estado = datos.get("query_status")
    if estado == "no_result":
        return []
    if estado != "ok":
        raise ErrorAbuseCH(f"ThreatFox devolvió el estado de consulta {estado!r}")
    if not isinstance(datos.get("data"), list):
        raise ErrorAbuseCH("La respuesta de ThreatFox no contiene la lista 'data'")

    return [ioc for ioc in datos["data"] if isinstance(ioc, dict)]


def _convertir_fecha(valor):
    """Convierte una fecha de ThreatFox a datetime; None si no es válida."""
    if not isinstance(valor, str) or not valor.strip():
        return None
    try:
        return datetime.strptime(valor.strip(), FORMATO_FECHA)
    except ValueError:
        return None


def _categorias_de(ioc):
    """
    Devuelve las categorías (RAT, Stealer, Loader...) que se deducen de las
    etiquetas del IOC y de las palabras del nombre de la familia.
    """
    palabras = set()
    for etiqueta in ioc.get("tags") or []:
        palabras.add(str(etiqueta).strip().lower())
    palabras.update(re.findall(r"[a-z0-9]+", str(ioc.get("malware_printable", "")).lower()))
    return {CATEGORIAS[p] for p in palabras if p in CATEGORIAS}


def agrupar_familias(iocs, top=TOP_POR_DEFECTO, incluir_desconocidas=False):
    """
    Agrupa los IOC por familia de malware y devuelve las más activas.

    Args:
        iocs (list[dict]): IOC devueltos por consultar_threatfox().
        top (int | None): Número máximo de familias (None = todas).
        incluir_desconocidas (bool): Si es False, se descartan los IOC
            marcados por ThreatFox como "Unknown malware".

    Returns:
        list[dict]: Familias ordenadas por cantidad de indicadores (mayor
        primero; a igualdad, la vista más recientemente). Cada una con:
            familia (str): nombre (malware_printable),
            cantidad_indicadores (int): IOC recientes asociados,
            categoria (str): categoría más frecuente según etiquetas y
                nombre, o "No especificada",
            tipo_amenaza_principal (str): tipo de indicador más frecuente
                (ej. "Servidor C&C de botnet"),
            tipos_amenaza (dict): cantidad de IOC por tipo de amenaza,
            ultima_vista (str): fecha más reciente vista (AAAA-MM-DD HH:MM UTC),
            etiquetas (list[str]): hasta 5 etiquetas más frecuentes,
            malpedia (str): enlace a la ficha en Malpedia, si existe.
    """
    grupos = {}
    for ioc in iocs:
        familia = str(ioc.get("malware_printable") or ioc.get("malware") or "").strip()
        if not familia:
            continue
        if not incluir_desconocidas and familia.lower() == FAMILIA_DESCONOCIDA:
            continue

        grupo = grupos.setdefault(familia, {
            "cantidad": 0,
            "tipos": Counter(),
            "categorias": Counter(),
            "etiquetas": Counter(),
            "ultima": None,
            "malpedia": "",
        })
        grupo["cantidad"] += 1

        tipo = ioc.get("threat_type") or ""
        descripcion = TIPOS_AMENAZA.get(tipo) or ioc.get("threat_type_desc") or tipo or "Desconocido"
        grupo["tipos"][descripcion] += 1
        grupo["categorias"].update(_categorias_de(ioc))
        grupo["etiquetas"].update(str(e) for e in (ioc.get("tags") or []) if e)

        # Última vez vista: last_seen si existe; si no, first_seen
        for campo in ("last_seen", "first_seen"):
            fecha = _convertir_fecha(ioc.get(campo))
            if fecha and (grupo["ultima"] is None or fecha > grupo["ultima"]):
                grupo["ultima"] = fecha

        if not grupo["malpedia"] and ioc.get("malware_malpedia"):
            grupo["malpedia"] = str(ioc["malware_malpedia"])

    familias = []
    for nombre, grupo in grupos.items():
        familias.append({
            "familia": nombre,
            "cantidad_indicadores": grupo["cantidad"],
            "categoria": (
                grupo["categorias"].most_common(1)[0][0]
                if grupo["categorias"] else "No especificada"
            ),
            "tipo_amenaza_principal": grupo["tipos"].most_common(1)[0][0],
            "tipos_amenaza": dict(grupo["tipos"].most_common()),
            "ultima_vista": grupo["ultima"].strftime("%Y-%m-%d %H:%M UTC") if grupo["ultima"] else "",
            "etiquetas": [e for e, _ in grupo["etiquetas"].most_common(5)],
            "malpedia": grupo["malpedia"],
            "_ultima": grupo["ultima"] or datetime.min,
        })

    # Más indicadores primero; a igualdad, la vista más recientemente
    # (dos ordenaciones estables: primero el criterio secundario)
    familias.sort(key=lambda f: f["_ultima"], reverse=True)
    familias.sort(key=lambda f: f["cantidad_indicadores"], reverse=True)
    for familia in familias:
        del familia["_ultima"]

    return familias[:top] if top else familias


def obtener_familias_recientes(
    auth_key=None, dias=DIAS_POR_DEFECTO, top=TOP_POR_DEFECTO, tiempo_espera=TIEMPO_ESPERA
):
    """
    Obtiene las familias de malware más activas de ThreatFox para el boletín.

    Nunca lanza excepciones: si falta el Auth-Key, el servicio falla o tarda
    demasiado, registra un aviso (logging) y devuelve una lista vacía, para
    no interrumpir el programa principal.

    Args:
        auth_key (str, opcional): Auth-Key gratuito de abuse.ch; por defecto,
            el de la variable de entorno ABUSECH_AUTH_KEY.
        dias (int): Días hacia atrás que se consultan (1 a 7).
        top (int): Número de familias que se devuelven (10 por defecto).
        tiempo_espera (int | float): Segundos máximos de espera.

    Returns:
        list[dict]: Resultado de agrupar_familias(), o [] si hubo un error.
    """
    try:
        iocs = consultar_threatfox(auth_key, dias, tiempo_espera)
        return agrupar_familias(iocs, top)
    except (ErrorAbuseCH, ValueError) as error:
        registro.warning("Sección de malware omitida: %s", error)
        return []
    except Exception as error:  # Red de seguridad: el boletín debe seguir
        registro.warning("Error inesperado al consultar abuse.ch: %r", error)
        return []


if __name__ == "__main__":
    # Prueba rápida desde terminal:
    #   ABUSECH_AUTH_KEY=su-clave python3 -m modules.abusech [días]
    import sys

    logging.basicConfig(level=logging.WARNING, format="Aviso: %(message)s")
    dias = int(sys.argv[1]) if len(sys.argv) > 1 else DIAS_POR_DEFECTO

    familias = obtener_familias_recientes(dias=dias)
    if not familias:
        print("No se obtuvieron familias de malware (ver aviso anterior).")
        raise SystemExit(1)

    print(f"Top {len(familias)} familias de malware en ThreatFox (últimos {dias} día(s)):\n")
    print(f"{'#':<3}{'FAMILIA':<26}{'IOC':>5}  {'CATEGORÍA':<20}{'TIPO PRINCIPAL':<30}ÚLTIMA VISTA")
    for i, f in enumerate(familias, 1):
        print(
            f"{i:<3}{f['familia']:<26.26}{f['cantidad_indicadores']:>5}  "
            f"{f['categoria']:<20.20}{f['tipo_amenaza_principal']:<30.30}{f['ultima_vista']}"
        )
