#!/usr/bin/env python3
"""
Investigador de Amenazas: flujo diario.

Pasos:
    1. Descarga el catálogo CISA KEV (modules/cisa.py).
    2. Detecta los CVE no reportados aún, según el historial en database/
       (modules/analyzer.py). En la primera ejecución analiza solo los 5 más
       recientes y registra el resto del catálogo como línea base.
    3. Enriquece los CVE nuevos con descripción y CVSS de NVD (modules/nvd.py).
    4. Cruza con el inventario (config/inventario.privado.json si existe; si no,
       config/inventario.ejemplo.json), clasifica ransomware y fecha límite
       y ordena por prioridad (modules/analyzer.py).
    5. PoC públicos por CVE desde PoC-in-GitHub (modules/datasets.py), solo si
       fuentes_datasets.yaml lo tiene Aprobado con integración automática.
    6. Opcional: familias de malware de abuse.ch ThreatFox, solo si existe la
       variable de entorno ABUSECH_AUTH_KEY (modules/abusech.py).
    7. Monitoreo OSINT de fuentes abiertas (medios, comunidad, ransomware.live
       e IOC de abuse.ch) cruzado con KEV, inventario y palabras clave
       (modules/osint.py). Si una fuente falla, se registra y se sigue.
    8. Genera el boletín en Markdown y los datos en JSON en reports/
       (modules/reporter.py).
    9. Actualiza el historial y el almacén de menciones, solo después de
       generar los reportes, para no perder datos si algo falla antes.

Uso:
    python3 main.py                 # ejecución normal
    python3 main.py --simulacion    # no modifica el historial ni las menciones
    python3 main.py --sin-osint     # omite el monitoreo de fuentes abiertas
    python3 main.py --help          # todas las opciones

Variables de entorno opcionales:
    NVD_API_KEY       API key de NVD (consultas más rápidas).
    ABUSECH_AUTH_KEY  Auth-Key gratuito de abuse.ch (activa la sección de malware).
"""

import argparse
import json
import logging
import os
import sys
from datetime import date, datetime
from pathlib import Path

from modules import abusech, analyzer, cisa, configuracion, datasets, nvd, osint, reporter

RAIZ = Path(__file__).resolve().parent

# Rutas del proyecto. Con config/inventario.privado.json (modo privado) las
# salidas van a reports_privados/ y database_privada/, que no se suben.
RUTA_INVENTARIO = configuracion.ruta_inventario(RAIZ)
RUTA_ESTADO = configuracion.ruta_historial(RAIZ)
RUTA_MENCIONES = configuracion.ruta_menciones(RAIZ)
CARPETA_REPORTES = configuracion.carpeta_reportes(RAIZ)

# CVE que se analizan en la primera ejecución (sin historial previo)
MAX_PRIMERA_EJECUCION = 5

# Máximo de CVE que se consultan en NVD por ejecución. Los que superen el
# límite se incluyen en el boletín sin datos de CVSS. Evita ejecuciones de
# horas si, por ejemplo, se pierde el historial.
MAX_CONSULTAS_NVD = 50

# Días de actividad de malware que se consultan en ThreatFox
DIAS_MALWARE = 1


def _paso(numero, texto):
    """Muestra el avance del flujo por pantalla."""
    print(f"[{numero}/9] {texto}", flush=True)


def _nombre_organizacion(ruta_inventario):
    """Nombre de la organización del inventario (solo lectura)."""
    try:
        with open(ruta_inventario, encoding="utf-8") as archivo:
            return json.load(archivo).get("organizacion", "")
    except (OSError, ValueError, AttributeError):
        return ""


def _consultar_malware(avisos):
    """
    Consulta abuse.ch solo si hay Auth-Key. Nunca interrumpe el flujo:
    devuelve el estado de la sección para el boletín.
    """
    if not (os.environ.get(abusech.VARIABLE_AUTH_KEY) or "").strip():
        print(f"      Omitido: no está definida {abusech.VARIABLE_AUTH_KEY}.")
        return {
            "estado": "omitido",
            "mensaje": f"no se configuró la variable de entorno {abusech.VARIABLE_AUTH_KEY}",
            "dias": DIAS_MALWARE,
            "familias": [],
        }
    try:
        iocs = abusech.consultar_threatfox(dias=DIAS_MALWARE)
        familias = abusech.agrupar_familias(iocs, top=abusech.TOP_POR_DEFECTO)
        print(f"      {len(familias)} familias de malware a partir de {len(iocs)} IOC.")
        return {"estado": "ok", "mensaje": "", "dias": DIAS_MALWARE, "familias": familias}
    except Exception as error:  # La sección es opcional: nunca detiene el boletín
        print(f"      No disponible: {error}")
        avisos.append(f"Sección de malware no disponible: {error}")
        return {"estado": "error", "mensaje": str(error), "dias": DIAS_MALWARE, "familias": []}


def _monitorear_osint(activo, catalogo, activos, ruta_menciones, simulacion, avisos):
    """
    Ejecuta modules/osint.py sin poder interrumpir el boletín.

    El almacén de menciones se guarda en el paso 8 (tras los reportes), así
    que aquí siempre se llama con guardar=False.
    """
    if not activo:
        print("      Omitido (--sin-osint).")
        return {"estado": "omitido", "mensaje": "monitoreo OSINT desactivado en esta ejecución"}
    try:
        resultado = osint.monitorear(catalogo, activos, ruta_almacen=ruta_menciones, guardar=False)
    except Exception as error:  # El monitoreo es complementario: nunca detiene el boletín
        print(f"      No disponible: {error!r}")
        avisos.append(f"Monitoreo OSINT no disponible: {error!r}")
        return {"estado": "error", "mensaje": repr(error)}
    for fuente in resultado["estado_fuentes"]:
        detalle = f"{fuente['menciones']} menciones" if fuente["estado"] == "ok" else fuente["mensaje"]
        print(f"      [{'OK' if fuente['estado'] == 'ok' else 'FALLO'}] {fuente['nombre']}: {detalle}")
    fallidas = [f["nombre"] for f in resultado["estado_fuentes"] if f["estado"] != "ok"]
    if fallidas:
        avisos.append(f"Fuentes OSINT no disponibles hoy: {', '.join(fallidas)} (detalle en logs/osint.log).")
    resumen = resultado["resumen"]
    print(f"      {resumen['menciones_nuevas']} menciones nuevas; "
          f"{resumen['nuevas_relacionadas_inventario']} relacionadas con el inventario, "
          f"{resumen['nuevas_relacionadas_kev']} con KEV.")
    return dict(resultado, estado="ok")


def ejecutar(
    simulacion=False,
    carpeta_salida=CARPETA_REPORTES,
    ruta_estado=RUTA_ESTADO,
    ruta_inventario=RUTA_INVENTARIO,
    max_consultas_nvd=MAX_CONSULTAS_NVD,
    ruta_menciones=RUTA_MENCIONES,
    con_osint=True,
    con_datasets=True,
):
    """
    Ejecuta el flujo diario completo.

    Args:
        simulacion (bool): Si es True, no se modifica el historial.
        carpeta_salida (Path): Carpeta donde se guardan los reportes.
        ruta_estado (Path): Historial de CVE ya reportados.
        ruta_inventario (Path): Inventario de activos.
        max_consultas_nvd (int): Máximo de CVE consultados en NVD.
        ruta_menciones (Path): Almacén de menciones OSINT.
        con_osint (bool): Si es False, se omite el monitoreo de fuentes abiertas.
        con_datasets (bool): Si es False, no se consultan los PoC públicos por CVE.

    Returns:
        tuple[Path, Path]: Rutas del boletín y del archivo de datos.

    Raises:
        cisa.ErrorCISA: Si no se puede obtener el catálogo KEV.
        analyzer.ErrorAnalisis: Si el inventario o el historial no se pueden leer.
    """
    hoy = date.today()
    avisos = []

    # 1. Catálogo CISA KEV
    _paso(1, "Descargando el catálogo CISA KEV...")
    catalogo = cisa.obtener_catalogo_cisa()
    print(f"      {len(catalogo)} vulnerabilidades en el catálogo.")

    # 2. Novedades según el historial (sin modificarlo todavía)
    _paso(2, "Buscando CVE no reportados...")
    activos = analyzer.cargar_inventario(ruta_inventario)  # validar antes de seguir
    primera_ejecucion = not Path(ruta_estado).exists()
    reportados = analyzer.cargar_estado(ruta_estado)
    nuevas = analyzer.filtrar_no_reportados(catalogo, ruta_estado, solo_simulacion=True)
    nuevas_detectadas = len(nuevas)
    if primera_ejecucion:
        nuevas = sorted(nuevas, key=lambda v: v.get("dateAdded", ""), reverse=True)
        nuevas = nuevas[:MAX_PRIMERA_EJECUCION]
        print(
            f"      Primera ejecución: se analizan las {len(nuevas)} más recientes; "
            f"el resto del catálogo queda como línea base."
        )
    else:
        print(f"      {len(nuevas)} CVE nuevos desde el último boletín.")

    # 3. Enriquecimiento con NVD (con pausas para respetar su límite)
    _paso(3, "Consultando NVD (descripción y CVSS)...")
    a_consultar, sin_consultar = nuevas[:max_consultas_nvd], nuevas[max_consultas_nvd:]
    enriquecidas = nvd.enriquecer_con_nvd(a_consultar, mostrar_progreso=True)
    if sin_consultar:
        avisos.append(
            f"{len(sin_consultar)} CVE superaron el máximo de {max_consultas_nvd} "
            "consultas a NVD por ejecución y se muestran sin CVSS."
        )
        enriquecidas += [
            dict(v, nvd=None, nvd_error="No consultado (límite de consultas por ejecución)")
            for v in sin_consultar
        ]
    errores_nvd = [v["cveID"] for v in enriquecidas[: len(a_consultar)] if v.get("nvd_error")]
    if errores_nvd:
        avisos.append(f"NVD no devolvió datos para: {', '.join(errores_nvd)}.")

    # 4. Cruce con inventario, ransomware, fecha límite y prioridad
    _paso(4, "Cruzando con el inventario y priorizando...")
    analizadas = analyzer.cruzar_con_inventario(enriquecidas, activos)
    analizadas = analyzer.clasificar_ransomware_y_plazos(analizadas, hoy)
    analizadas = analyzer.ordenar_por_prioridad(analizadas)
    print(
        f"      {sum(v['afecta_inventario'] for v in analizadas)} afectan al inventario, "
        f"{sum(v['uso_ransomware'] for v in analizadas)} vinculadas a ransomware."
    )

    # En la primera ejecución, exposición histórica del inventario en el KEV
    linea_base = None
    if primera_ejecucion:
        ya_analizadas = {v["cveID"] for v in analizadas}
        historicas = analyzer.cruzar_con_inventario(
            [v for v in catalogo if v["cveID"] not in ya_analizadas], activos
        )
        historicas = [v for v in historicas if v["afecta_inventario"]]
        historicas = analyzer.clasificar_ransomware_y_plazos(historicas, hoy)
        linea_base = analyzer.ordenar_por_prioridad(historicas)
        print(f"      Línea base: {len(linea_base)} CVE históricos afectan al inventario.")

    # 5. Datasets aprobados: PoC públicos por CVE (nunca detiene el boletín)
    _paso(5, "PoC públicos por CVE (PoC-in-GitHub)...")
    datasets_estado = None
    if con_datasets:
        analizadas, datasets_estado = datasets.enriquecer_con_poc(analizadas)
        print(f"      {datasets_estado['mensaje']}.")
        if datasets_estado["estado"] != "ok":
            avisos.append(datasets_estado["mensaje"] + ".")
    else:
        print("      Omitido (--sin-datasets).")

    # 6. Panorama de malware (opcional)
    _paso(6, "Panorama de malware (abuse.ch)...")
    malware = _consultar_malware(avisos)

    # 7. Monitoreo OSINT (nunca detiene el boletín)
    _paso(7, "Monitoreo de fuentes abiertas (OSINT)...")
    resultado_osint = _monitorear_osint(con_osint, catalogo, activos, ruta_menciones, simulacion, avisos)

    # 8. Reportes
    _paso(8, "Generando boletín y datos...")
    contexto = {
        "fecha": hoy,
        "generado": datetime.now(),
        "organizacion": _nombre_organizacion(ruta_inventario),
        "primera_ejecucion": primera_ejecucion,
        "simulacion": simulacion,
        "total_catalogo": len(catalogo),
        "nuevas_detectadas": nuevas_detectadas,
        "vulnerabilidades": analizadas,
        "malware": malware,
        "osint": resultado_osint,
        "datasets": datasets_estado,
        "linea_base": linea_base,
        "avisos": avisos,
    }
    ruta_md, ruta_json = reporter.guardar_reportes(contexto, carpeta_salida)
    print(f"      Boletín: {ruta_md}")
    print(f"      Datos:   {ruta_json}")

    # 9. Historial: solo tras generar los reportes
    if simulacion:
        _paso(9, "Modo simulación: el historial y las menciones no se modifican.")
    else:
        _paso(9, "Actualizando el historial y las menciones...")
        if resultado_osint and resultado_osint.get("estado") == "ok":
            osint.guardar_almacen(resultado_osint["menciones"], resultado_osint["estado_fuentes"], ruta_menciones)
            print(f"      {len(resultado_osint['menciones'])} menciones en {ruta_menciones}.")
        # En la primera ejecución se registra todo el catálogo como conocido;
        # después, solo los CVE incluidos en este boletín
        procesados = catalogo if primera_ejecucion else nuevas
        ids = {str(v.get("cveID", "")).strip().upper() for v in procesados if v.get("cveID")}
        analyzer.guardar_estado(reportados | ids, ruta_estado)
        print(f"      {len(reportados | ids)} CVE en el historial ({ruta_estado}).")

    return ruta_md, ruta_json


def main():
    """Punto de entrada por línea de comandos."""
    parser = argparse.ArgumentParser(description="Investigador de Amenazas: boletín diario.")
    parser.add_argument(
        "--simulacion", action="store_true",
        help="genera los reportes sin modificar el historial de CVE reportados",
    )
    parser.add_argument(
        "--salida", type=Path, default=CARPETA_REPORTES,
        help=f"carpeta de salida de los reportes (por defecto: {CARPETA_REPORTES.name}/)",
    )
    parser.add_argument(
        "--estado", type=Path, default=RUTA_ESTADO,
        help=f"ruta del historial de CVE reportados (por defecto: {RUTA_ESTADO.relative_to(RAIZ)})",
    )
    parser.add_argument(
        "--max-nvd", type=int, default=MAX_CONSULTAS_NVD,
        help=f"máximo de CVE consultados en NVD por ejecución (por defecto: {MAX_CONSULTAS_NVD})",
    )
    parser.add_argument(
        "--sin-osint", action="store_true",
        help="omite el monitoreo de fuentes abiertas (medios, Reddit, ransomware.live, abuse.ch)",
    )
    parser.add_argument(
        "--sin-datasets", action="store_true",
        help="omite la consulta de PoC públicos por CVE (PoC-in-GitHub)",
    )
    parser.add_argument(
        "--menciones", type=Path, default=RUTA_MENCIONES,
        help=f"almacén de menciones OSINT (por defecto: {RUTA_MENCIONES.relative_to(RAIZ)})",
    )
    argumentos = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="Aviso: %(message)s")
    print(f"Investigador de Amenazas · {datetime.now():%Y-%m-%d %H:%M}")
    print(f"{configuracion.descripcion(RAIZ)}\n")
    for aviso in configuracion.avisos(RAIZ):
        print(f"Aviso: {aviso}\n")

    try:
        ejecutar(
            simulacion=argumentos.simulacion,
            carpeta_salida=argumentos.salida,
            ruta_estado=argumentos.estado,
            max_consultas_nvd=argumentos.max_nvd,
            ruta_menciones=argumentos.menciones,
            con_osint=not argumentos.sin_osint,
            con_datasets=not argumentos.sin_datasets,
        )
    except (cisa.ErrorCISA, analyzer.ErrorAnalisis) as error:
        print(f"\nError: {error}", file=sys.stderr)
        return 1

    print("\nListo.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
