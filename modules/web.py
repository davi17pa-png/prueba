"""
Publicador de datos para el dashboard web estático (docs/, GitHub Pages).

GitHub Pages solo publica la carpeta docs/, así que la web no puede leer
directamente reports/ ni config/. Este módulo copia a
docs/data/ los últimos reportes generados por main.py y el inventario, y
crea un índice (manifest.json) que la web lee para saber qué hay disponible:

    docs/data/manifest.json
    docs/data/inventario.json         (SIEMPRE el de ejemplo: config/inventario.ejemplo.json)
    docs/data/reportes/datos_amenazas_AAAA-MM-DD.json
    docs/data/reportes/boletin_AAAA-MM-DD.md
    docs/data/menciones.json          (monitoreo OSINT, de database/menciones.json)
    docs/data/palabras_clave.json     (de config/palabras_clave.json)
    docs/data/fuentes.json            (registro de licencias, de fuentes_datasets.yaml)

Uso:
    python3 -m modules.web                 # publica los últimos 30 reportes
    python3 -m modules.web --max 7         # solo los últimos 7

docs/data/ se regenera siempre desde cero; no se edita a mano.
Solo usa la biblioteca estándar de Python.
"""

import argparse
import json
import re
import shutil
from datetime import datetime
from pathlib import Path

try:  # se ejecuta como módulo (python3 -m modules.web) o importado desde la raíz
    from modules import licencias
except ImportError:  # pragma: no cover
    import licencias

RAIZ = Path(__file__).resolve().parent.parent
CARPETA_REPORTES = RAIZ / "reports"
# La web es pública: usa solo datos públicos, nunca el inventario privado
# (config/inventario.privado.json) ni sus salidas (reports_privados/).
RUTA_INVENTARIO = RAIZ / "config" / "inventario.ejemplo.json"
RUTA_MENCIONES = RAIZ / "database" / "menciones.json"
RUTA_PALABRAS_CLAVE = RAIZ / "config" / "palabras_clave.json"
CARPETA_DATOS_WEB = RAIZ / "docs" / "data"

# Reportes que se publican como máximo (los más recientes)
MAX_REPORTES = 30

# Nombres de los archivos generados por modules/reporter.py
PATRON_DATOS = re.compile(r"^datos_amenazas_(\d{4}-\d{2}-\d{2})(?:_(\d+))?\.json$")


class ErrorPublicacion(Exception):
    """Error al preparar los datos de la web."""


def listar_reportes(carpeta=CARPETA_REPORTES):
    """
    Lista los reportes de datos, del más reciente al más antiguo.

    Returns:
        list[dict]: fecha, numero, ruta_datos y ruta_boletin (o None).
    """
    carpeta = Path(carpeta)
    if not carpeta.is_dir():
        return []
    reportes = []
    for ruta in carpeta.glob("datos_amenazas_*.json"):
        coincidencia = PATRON_DATOS.match(ruta.name)
        if not coincidencia:
            continue
        fecha, numero = coincidencia.group(1), int(coincidencia.group(2) or 1)
        sufijo = f"_{numero}" if numero > 1 else ""
        boletin = carpeta / f"boletin_{fecha}{sufijo}.md"
        reportes.append({
            "fecha": fecha,
            "numero": numero,
            "ruta_datos": ruta,
            "ruta_boletin": boletin if boletin.exists() else None,
        })
    return sorted(reportes, key=lambda r: (r["fecha"], r["numero"]), reverse=True)


def _leer_json(ruta):
    """Lee un JSON y lanza ErrorPublicacion si no es válido."""
    try:
        with open(ruta, encoding="utf-8") as archivo:
            return json.load(archivo)
    except (OSError, ValueError) as error:
        raise ErrorPublicacion(f"No se pudo leer {ruta}: {error}") from error


def publicar(
    carpeta_reportes=CARPETA_REPORTES,
    ruta_inventario=RUTA_INVENTARIO,
    destino=CARPETA_DATOS_WEB,
    max_reportes=MAX_REPORTES,
    ruta_menciones=RUTA_MENCIONES,
    ruta_palabras_clave=RUTA_PALABRAS_CLAVE,
    ruta_registro=licencias.RUTA_REGISTRO,
):
    """
    Regenera docs/data/ con los últimos reportes y el inventario.

    Los reportes con formato inválido se omiten (y se informa en el índice),
    para que un archivo dañado no deje la web sin datos.

    Args:
        carpeta_reportes (Path): Carpeta con los reportes de main.py.
        ruta_inventario (Path): Inventario de activos (solo se copia).
        destino (Path): Carpeta de datos de la web (se reemplaza entera).
        max_reportes (int): Número máximo de reportes publicados.

    Returns:
        dict: El índice publicado (manifest.json).

    Raises:
        ErrorPublicacion: Si el inventario no es válido o no se puede escribir.
    """
    destino = Path(destino)
    inventario = _leer_json(ruta_inventario)
    if not isinstance(inventario, dict) or not isinstance(inventario.get("activos"), list):
        raise ErrorPublicacion(f"{ruta_inventario} no tiene la lista 'activos'")

    # Se prepara en una carpeta temporal y luego se reemplaza la anterior,
    # para no dejar la web a medias si algo falla
    temporal = destino.with_name(destino.name + ".tmp")
    shutil.rmtree(temporal, ignore_errors=True)
    (temporal / "reportes").mkdir(parents=True)

    publicados, omitidos = [], []
    for reporte in listar_reportes(carpeta_reportes):
        if len(publicados) >= max_reportes:
            break
        try:
            datos = _leer_json(reporte["ruta_datos"])
            if not isinstance(datos, dict) or not isinstance(datos.get("vulnerabilidades"), list):
                raise ErrorPublicacion("falta la lista 'vulnerabilidades'")
        except ErrorPublicacion as error:
            omitidos.append(f"{reporte['ruta_datos'].name}: {error}")
            continue

        shutil.copy2(reporte["ruta_datos"], temporal / "reportes" / reporte["ruta_datos"].name)
        boletin = None
        if reporte["ruta_boletin"]:
            shutil.copy2(reporte["ruta_boletin"], temporal / "reportes" / reporte["ruta_boletin"].name)
            boletin = f"reportes/{reporte['ruta_boletin'].name}"

        metadatos = datos.get("metadatos") or {}
        publicados.append({
            "fecha": reporte["fecha"],
            "numero": reporte["numero"],
            "generado": metadatos.get("generado"),
            "simulacion": bool(metadatos.get("simulacion")),
            "primera_ejecucion": bool(metadatos.get("primera_ejecucion")),
            "datos": f"reportes/{reporte['ruta_datos'].name}",
            "boletin": boletin,
            "resumen": datos.get("resumen") or {},
        })

    shutil.copy2(ruta_inventario, temporal / "inventario.json")

    # Menciones OSINT y palabras clave (opcionales: la web indica si faltan)
    menciones = None
    if Path(ruta_menciones).exists():
        try:
            datos_menciones = _leer_json(ruta_menciones)
            if isinstance(datos_menciones, dict) and isinstance(datos_menciones.get("menciones"), list):
                shutil.copy2(ruta_menciones, temporal / "menciones.json")
                menciones = "menciones.json"
            else:
                omitidos.append(f"{Path(ruta_menciones).name}: falta la lista 'menciones'")
        except ErrorPublicacion as error:
            omitidos.append(f"{Path(ruta_menciones).name}: {error}")
    palabras_clave = None
    if Path(ruta_palabras_clave).exists():
        shutil.copy2(ruta_palabras_clave, temporal / "palabras_clave.json")
        palabras_clave = "palabras_clave.json"

    # Registro de fuentes y licencias (requiere PyYAML; sin él, la web lo indica)
    fuentes = None
    try:
        with open(temporal / "fuentes.json", "w", encoding="utf-8") as archivo:
            json.dump(licencias.exportar(licencias.cargar(ruta_registro)), archivo, ensure_ascii=False, indent=1)
        fuentes = "fuentes.json"
    except licencias.ErrorRegistro as error:
        (temporal / "fuentes.json").unlink(missing_ok=True)
        omitidos.append(f"fuentes_datasets.yaml: {error}")
    manifiesto = {
        "version": 1,
        "publicado": datetime.now().isoformat(timespec="seconds"),
        "organizacion": inventario.get("organizacion", ""),
        "reportes": publicados,
        "menciones": menciones,
        "palabras_clave": palabras_clave,
        "fuentes": fuentes,
        "omitidos": omitidos,
    }
    with open(temporal / "manifest.json", "w", encoding="utf-8") as archivo:
        json.dump(manifiesto, archivo, ensure_ascii=False, indent=2)

    try:
        shutil.rmtree(destino, ignore_errors=True)
        temporal.rename(destino)
    except OSError as error:
        raise ErrorPublicacion(f"No se pudo escribir {destino}: {error}") from error
    return manifiesto


def main():
    """Punto de entrada por línea de comandos."""
    parser = argparse.ArgumentParser(description="Publica los datos del dashboard web en docs/data/.")
    parser.add_argument("--max", type=int, default=MAX_REPORTES,
                        help=f"número máximo de reportes publicados (por defecto: {MAX_REPORTES})")
    argumentos = parser.parse_args()
    try:
        manifiesto = publicar(max_reportes=argumentos.max)
    except ErrorPublicacion as error:
        print(f"Error: {error}")
        return 1
    print(f"Publicados {len(manifiesto['reportes'])} reporte(s) en {CARPETA_DATOS_WEB}")
    for aviso in manifiesto["omitidos"]:
        print(f"  Omitido: {aviso}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
