"""
Registro y validación de licencias de datasets (fuentes_datasets.yaml).

Regla estricta: una fuente solo puede estar "Aprobada" si su licencia es
MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0 o CC-BY-4.0 (esta con
texto de atribución). GPL, AGPL, LGPL, CC-BY-NC, CC-BY-SA, licencias propias,
sin licencia o no verificables se rechazan.

Uso:
    python3 -m modules.licencias                       # valida (código 1 si hay errores)
    python3 -m modules.licencias --verificar-en-linea  # además, compara con las páginas oficiales

Requiere PyYAML solo para leer el YAML. El flujo diario funciona sin él:
en ese caso no integra datasets (falla cerrado) y lo avisa.
"""

import json
import re
import sys
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
RUTA_REGISTRO = RAIZ / "fuentes_datasets.yaml"

# Lista cerrada: el YAML no puede ampliarla
PERMITIDAS = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "CC-BY-4.0"})
ESTADOS = ("Aprobada", "Rechazada", "Pendiente")
PLATAFORMAS = ("GitHub", "Hugging Face", "Kaggle")
INTEGRACIONES = ("automatica", "en_vivo", "candidato_entrenamiento", "ninguna")
SI_NO = ("sí", "no")
CAMPOS_OBLIGATORIOS = ("nombre", "plataforma", "url", "tipo_dato", "licencia", "licencia_spdx", "url_licencia",
                       "fecha_verificacion", "uso_comercial", "exige_atribucion", "texto_atribucion", "estado",
                       "integracion")
# Señales de licencias prohibidas en el texto exacto de la licencia
PATRON_PROHIBIDA = re.compile(r"\b(A?GPL|LGPL|GNU)\b|NC\b|-NC|SA\b|-SA|NonCommercial|ShareAlike|NoDerivatives",
                              re.IGNORECASE)

# Equivalencias de los nombres que muestran las plataformas → SPDX
EQUIVALENCIAS = {
    "mit": "MIT", "apache-2.0": "Apache-2.0", "apache 2.0": "Apache-2.0", "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause", "cc0-1.0": "CC0-1.0", "cc0: public domain": "CC0-1.0",
    "cc-by-4.0": "CC-BY-4.0", "attribution 4.0 international (cc by 4.0)": "CC-BY-4.0",
    "cc by-sa 4.0": "CC-BY-SA-4.0", "cc-by-sa-4.0": "CC-BY-SA-4.0", "cc-by-nc-4.0": "CC-BY-NC-4.0",
    "cc by-nc-sa 4.0": "CC-BY-NC-SA-4.0", "cc-by-nc-sa-4.0": "CC-BY-NC-SA-4.0",
    "lgpl-3.0": "LGPL-3.0", "gnu lesser general public license 3.0": "LGPL-3.0", "unlicense": "Unlicense",
    "gpl 3": "GPL-3.0", "gnu affero general public license 3.0": "AGPL-3.0",
}

AGENTE = "investigador-amenazas/1.0 (+https://github.com/davi17pa-png/prueba)"


class ErrorRegistro(Exception):
    """No se pudo leer el registro de licencias."""


def cargar(ruta=RUTA_REGISTRO):
    """Lee el YAML. Lanza ErrorRegistro si falta PyYAML o el archivo es inválido."""
    try:
        import yaml
    except ImportError as error:
        raise ErrorRegistro("falta PyYAML (pip install pyyaml) para leer fuentes_datasets.yaml") from error
    try:
        with open(ruta, encoding="utf-8") as archivo:
            datos = yaml.safe_load(archivo)
    except OSError as error:
        raise ErrorRegistro(f"no se pudo abrir {ruta}: {error}") from error
    except yaml.YAMLError as error:
        raise ErrorRegistro(f"YAML inválido en {ruta}: {error}") from error
    if not isinstance(datos, dict) or not isinstance(datos.get("datasets"), list):
        raise ErrorRegistro(f"{ruta} debe tener una lista 'datasets'")
    return datos


def _texto(valor):
    return "" if valor is None else str(valor).strip()


def validar(registro):
    """Devuelve la lista de errores (vacía si el registro cumple la regla)."""
    errores = []
    extra = set(registro.get("permitidas") or []) - PERMITIDAS
    if extra:
        errores.append(f"'permitidas' no puede ampliar la lista cerrada: {sorted(extra)}")

    urls = {}
    for i, d in enumerate(registro.get("datasets") or [], 1):
        if not isinstance(d, dict):
            errores.append(f"dataset #{i}: debe ser un objeto")
            continue
        nombre = _texto(d.get("nombre")) or f"#{i}"
        e = lambda mensaje: errores.append(f"{nombre}: {mensaje}")  # noqa: E731

        faltan = [c for c in CAMPOS_OBLIGATORIOS if c not in d or (d[c] is None and c != "texto_atribucion")]
        if faltan:
            e(f"faltan campos {faltan}")
        estado = d.get("estado")
        if estado not in ESTADOS:
            e(f"estado inválido {estado!r} (use {', '.join(ESTADOS)})")
        if d.get("plataforma") not in PLATAFORMAS:
            e(f"plataforma inválida {d.get('plataforma')!r}")
        if d.get("integracion") not in INTEGRACIONES:
            e(f"integracion inválida {d.get('integracion')!r}")
        for campo in ("uso_comercial", "exige_atribucion"):
            if d.get(campo) not in SI_NO:
                e(f"{campo} debe ser 'sí' o 'no'")
        url = _texto(d.get("url"))
        if not url.startswith("https://"):
            e("url debe empezar por https://")
        elif url in urls:
            e(f"url duplicada (también en {urls[url]})")
        urls[url] = nombre
        fecha = d.get("fecha_verificacion")
        if not isinstance(fecha, date):
            try:
                date.fromisoformat(_texto(fecha))
            except ValueError:
                e("fecha_verificacion debe ser AAAA-MM-DD")

        integracion = d.get("integracion")
        if estado == "Aprobada":
            spdx = _texto(d.get("licencia_spdx"))
            if spdx not in PERMITIDAS:
                e(f"está Aprobada con una licencia no permitida ({spdx or 'vacía'})")
            if PATRON_PROHIBIDA.search(_texto(d.get("licencia"))):
                e(f"está Aprobada pero el texto de la licencia indica una no permitida: {d.get('licencia')!r}")
            if not _texto(d.get("url_licencia")).startswith(("https://", "http://")):
                e("está Aprobada sin url_licencia verificable")
            if d.get("uso_comercial") != "sí":
                e("está Aprobada pero no permite uso comercial")
            if spdx == "CC-BY-4.0" and d.get("exige_atribucion") != "sí":
                e("CC-BY-4.0 exige atribución (exige_atribucion: sí)")
            if d.get("exige_atribucion") == "sí" and not _texto(d.get("texto_atribucion")):
                e("está Aprobada y exige atribución, pero no tiene texto_atribucion")
        if integracion in ("automatica", "en_vivo") and estado != "Aprobada":
            e(f"integracion '{integracion}' solo se permite en fuentes Aprobadas")
        if integracion == "automatica":
            if not re.search(r"\b(CSV|JSON)\b", _texto(d.get("formato")), re.IGNORECASE):
                e("integracion automatica requiere formato CSV o JSON")
            if d.get("plataforma") != "GitHub" and not (d.get("liviano") is True and d.get("datos_actuales") is True):
                e("Kaggle/Hugging Face solo se integran si son livianos y con datos actuales "
                  "(liviano: true, datos_actuales: true)")
    return errores


def aprobada_para_integracion(registro, url):
    """True si la fuente con esa URL está Aprobada con integración automática y el registro es válido."""
    if validar(registro):
        return False
    return any(d.get("url") == url and d.get("estado") == "Aprobada" and d.get("integracion") == "automatica"
               for d in registro["datasets"])


def resumen(registro):
    """Conteos por estado y por plataforma."""
    datasets = registro.get("datasets") or []
    return {
        "total": len(datasets),
        "por_estado": {e: sum(1 for d in datasets if d.get("estado") == e) for e in ESTADOS},
        "por_plataforma": {p: sum(1 for d in datasets if d.get("plataforma") == p) for p in PLATAFORMAS},
        "integradas": [d["nombre"] for d in datasets if d.get("integracion") == "automatica"],
    }


def exportar(registro):
    """Versión JSON del registro para la web y Streamlit (fechas como texto)."""
    def limpio(d):
        return {k: (v.isoformat() if isinstance(v, date) else v) for k, v in d.items()}
    return {
        "version": 1,
        "permitidas": sorted(PERMITIDAS),
        "validacion": validar(registro),
        "resumen": resumen(registro),
        "datasets": [limpio(d) for d in registro.get("datasets") or [] if isinstance(d, dict)],
        "fuentes_en_vivo": [limpio(f) for f in registro.get("fuentes_en_vivo") or [] if isinstance(f, dict)],
    }


# --------------------------------------------------------------------------
# Verificación en línea (opcional, sin claves)
# --------------------------------------------------------------------------

def _descargar(url, como_json=True):
    peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/json, text/html"})
    with urllib.request.urlopen(peticion, timeout=25) as respuesta:
        cuerpo = respuesta.read(3 * 1024 * 1024).decode("utf-8", "replace")
    return json.loads(cuerpo) if como_json else cuerpo


def licencia_publicada(dataset):
    """Licencia que muestra hoy la página oficial (texto), o lanza una excepción."""
    url = dataset["url"].rstrip("/")
    plataforma = dataset["plataforma"]
    if plataforma == "GitHub":
        repo = "/".join(url.split("/")[3:5])
        try:
            return (_descargar(f"https://api.github.com/repos/{repo}/license").get("license") or {}).get("spdx_id")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return "NONE"
            raise
    if plataforma == "Hugging Face":
        ident = "/".join(url.split("/")[4:6])
        return (_descargar(f"https://huggingface.co/api/datasets/{ident}").get("cardData") or {}).get("license")
    if plataforma == "Kaggle":
        pagina = _descargar(url, como_json=False)
        m = re.search(r'"license":\{"@type":"CreativeWork","name":"([^"]+)"', pagina)
        return m.group(1) if m else None
    raise ValueError(f"plataforma desconocida {plataforma}")


def verificar_en_linea(registro):
    """Compara la licencia SPDX registrada con la publicada. Devuelve filas de resultado."""
    filas = []
    for d in registro["datasets"]:
        try:
            publicada = licencia_publicada(d)
        except Exception as error:  # noqa: BLE001 - se informa y se sigue
            filas.append((d["nombre"], d["licencia_spdx"], f"error: {error}", None))
            continue
        normalizada = EQUIVALENCIAS.get(str(publicada or "").lower(), publicada)
        registrada = d["licencia_spdx"]
        comparable = registrada in EQUIVALENCIAS.values() and normalizada in EQUIVALENCIAS.values()
        filas.append((d["nombre"], registrada, publicada, (normalizada == registrada) if comparable else None))
    return filas


def principal(argumentos):
    try:
        registro = cargar()
    except ErrorRegistro as error:
        print(f"ERROR: {error}")
        return 2
    errores = validar(registro)
    r = resumen(registro)
    print(f"{RUTA_REGISTRO.name}: {r['total']} fuentes · " +
          " · ".join(f"{k}: {v}" for k, v in r["por_estado"].items()))
    if "--verificar-en-linea" in argumentos:
        print("\nVerificación en las páginas oficiales:")
        for nombre, registrada, publicada, coincide in verificar_en_linea(registro):
            marca = {True: "OK ", False: "DIFERENTE", None: "revisar"}[coincide]
            print(f"  [{marca}] {nombre}: registrada {registrada} · publicada {publicada}")
            if coincide is False:
                errores.append(f"{nombre}: la licencia publicada ({publicada}) no coincide con {registrada}")
    if errores:
        print("\nLa validación FALLÓ:")
        for error in errores:
            print(f"  - {error}")
        return 1
    print("Validación correcta: ninguna fuente Aprobada tiene una licencia no permitida.")
    return 0


if __name__ == "__main__":
    sys.exit(principal(sys.argv[1:]))
