"""
Integración automática de datasets aprobados (Fase 3).

Solo se integran datasets de GitHub que en fuentes_datasets.yaml estén
"Aprobada", con integracion "automatica", livianos (CSV/JSON) y actualizados
seguido. Hoy cumple los requisitos uno solo:

    PoC-in-GitHub (nomi-sec, CC0-1.0): cuántos repositorios públicos con
    pruebas de concepto (PoC) existen para cada CVE analizado en el día.

Se descarga solo el archivo JSON de cada CVE (pocos KB) desde
raw.githubusercontent.com, sin claves. Se guarda el conteo, la mayor
cantidad de estrellas y la última actividad. Nunca se guardan los enlaces a
los exploits ni su código.

Falla cerrado: si el registro de licencias no se puede leer o no aprueba la
fuente, no se consulta nada. Si la consulta falla, el boletín sale igual.
"""

import json
import re
import time
import urllib.error
import urllib.request

try:
    from modules import licencias
except ImportError:  # pragma: no cover - ejecución directa
    import licencias

URL_POC = "https://github.com/nomi-sec/PoC-in-GitHub"
URL_POC_RAW = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{anio}/{cve}.json"
URL_POC_ARCHIVO = "https://github.com/nomi-sec/PoC-in-GitHub/blob/master/{anio}/{cve}.json"
ATRIBUCION_POC = "PoC-in-GitHub (nomi-sec, CC0-1.0)"
AGENTE = "investigador-amenazas/1.0 (+https://github.com/davi17pa-png/prueba)"
TIEMPO_ESPERA = 15
TAMANO_MAXIMO = 3 * 1024 * 1024
MAX_CONSULTAS = 60
PAUSA = 0.2
PATRON_CVE = re.compile(r"^CVE-(\d{4})-\d{4,}$")


class ErrorDataset(Exception):
    """Fallo al consultar un dataset."""


def _descargar_json(url):
    """Descarga un JSON pequeño. Devuelve None si no existe (404)."""
    peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(peticion, timeout=TIEMPO_ESPERA) as respuesta:
            cuerpo = respuesta.read(TAMANO_MAXIMO + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise ErrorDataset(f"HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise ErrorDataset(f"sin conexión ({error})") from error
    if len(cuerpo) > TAMANO_MAXIMO:
        raise ErrorDataset("respuesta demasiado grande")
    try:
        return json.loads(cuerpo)
    except ValueError as error:
        raise ErrorDataset("JSON inválido") from error


def resumir_poc(cve, repositorios):
    """Resumen de los PoC de un CVE, sin enlaces a los exploits."""
    validos = [r for r in repositorios or [] if isinstance(r, dict)]
    m = PATRON_CVE.match(str(cve or ""))
    actividad = sorted((str(r.get("pushed_at") or "")[:10] for r in validos if r.get("pushed_at")), reverse=True)
    return {
        "cantidad": len(validos),
        "estrellas_max": max((int(r.get("stargazers_count") or 0) for r in validos), default=0),
        "ultima_actividad": actividad[0] if actividad else None,
        "fuente": URL_POC_ARCHIVO.format(anio=m.group(1), cve=cve) if validos and m else None,
    }


def consultar_poc(cve):
    """PoC públicos de un CVE. Lanza ErrorDataset si la consulta falla."""
    cve = str(cve or "").strip().upper()
    m = PATRON_CVE.match(cve)
    if not m:
        raise ErrorDataset(f"identificador inválido {cve!r}")
    datos = _descargar_json(URL_POC_RAW.format(anio=m.group(1), cve=cve))
    if datos is None:
        return resumir_poc(cve, [])
    if not isinstance(datos, list):
        raise ErrorDataset("formato inesperado")
    return resumir_poc(cve, datos)


def fuente_aprobada(url=URL_POC):
    """(aprobada, motivo). Lee y valida fuentes_datasets.yaml."""
    try:
        registro = licencias.cargar()
    except licencias.ErrorRegistro as error:
        return False, str(error)
    errores = licencias.validar(registro)
    if errores:
        return False, f"el registro de licencias no es válido ({len(errores)} errores)"
    if not licencias.aprobada_para_integracion(registro, url):
        return False, "la fuente no está Aprobada con integración automática en fuentes_datasets.yaml"
    return True, ""


def enriquecer_con_poc(vulnerabilidades, max_consultas=MAX_CONSULTAS, pausa=PAUSA, consultar=consultar_poc,
                       verificar_licencia=fuente_aprobada):
    """
    Agrega "poc_publicos" a cada vulnerabilidad (copias; no modifica la entrada).

    Returns:
        tuple(list, dict): (vulnerabilidades, estado) con estado
        {"estado": "ok"|"omitido"|"error", "mensaje", "consultados", "con_poc", "fuente"}.
    """
    resultado = [dict(v) for v in vulnerabilidades]
    estado = {"estado": "omitido", "mensaje": "", "consultados": 0, "con_poc": 0, "fallidos": 0,
              "fuente": ATRIBUCION_POC}
    aprobada, motivo = verificar_licencia()
    if not aprobada:
        estado["mensaje"] = f"PoC-in-GitHub no se integró: {motivo}"
        return resultado, estado
    ultimo_error = ""
    for i, v in enumerate(resultado):
        if i >= max_consultas:
            break
        try:
            v["poc_publicos"] = consultar(v.get("cveID"))
        except ErrorDataset as error:
            estado["fallidos"] += 1
            ultimo_error = str(error)
            continue
        estado["consultados"] += 1
        estado["con_poc"] += 1 if v["poc_publicos"]["cantidad"] else 0
        if pausa:
            time.sleep(pausa)
    if estado["consultados"] == 0 and estado["fallidos"]:
        estado.update(estado="error", mensaje=f"PoC-in-GitHub no disponible: {ultimo_error}")
    else:
        estado["estado"] = "ok"
        estado["mensaje"] = (f"{estado['con_poc']} de {estado['consultados']} CVE tienen PoC públicos"
                             + (f"; {estado['fallidos']} consultas fallaron ({ultimo_error})" if estado["fallidos"] else ""))
    return resultado, estado


if __name__ == "__main__":
    for prueba in ("CVE-2024-3400", "CVE-2021-44228", "CVE-2020-99999999"):
        try:
            print(prueba, consultar_poc(prueba))
        except ErrorDataset as error:
            print(prueba, "ERROR", error)
    print("Licencia:", fuente_aprobada())
