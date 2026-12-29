"""
Módulo de análisis, filtrado y priorización de vulnerabilidades.

Trabaja sobre las vulnerabilidades del catálogo CISA KEV (modules/cisa.py),
opcionalmente enriquecidas con NVD (modules/nvd.py), y:

    1. Detecta las novedades: descarta los CVE ya reportados en ejecuciones
       anteriores, usando un historial en JSON (database/estado_procesados.json).
    2. Cruza cada vulnerabilidad con los activos del inventario (ver modules/configuracion.py).
    3. Normaliza el uso en ransomware y calcula los días hasta la fecha límite.
    4. Ordena el resultado por prioridad.

La función analizar_vulnerabilidades() encadena los cuatro pasos.
Ninguna función modifica la lista recibida: todas trabajan sobre copias.
El inventario solo se lee; nunca se modifica.

Solo usa la biblioteca estándar de Python.
"""

import json
import os
import re
import tempfile
import unicodedata
from datetime import date, datetime
from pathlib import Path

try:  # importado desde la raíz o ejecutado como python3 -m modules.<módulo>
    from modules import configuracion
except ImportError:  # pragma: no cover
    import configuracion

# Raíz del proyecto (carpeta que contiene modules/), para que las rutas por
# defecto funcionen sin importar desde dónde se ejecute el programa
RAIZ_PROYECTO = Path(__file__).resolve().parent.parent

# Rutas por defecto del inventario y del historial de CVE reportados
RUTA_INVENTARIO = configuracion.ruta_inventario(RAIZ_PROYECTO)
RUTA_ESTADO = configuracion.ruta_historial(RAIZ_PROYECTO)

# Etiquetas de prioridad interna
PRIORIDAD_EN_INVENTARIO = "CRÍTICA - EN INVENTARIO"
PRIORIDAD_EXTERNA = "INFORMATIVA / EXTERNA"

# Indicadores de uso en campañas de ransomware
RANSOMWARE_SI = "SÍ (Uso confirmado en Ransomware)"
RANSOMWARE_NO = "No reportado"

# Peso de cada nivel de criticidad del inventario (mayor = más crítico).
# Las claves están normalizadas: en mayúsculas y sin tildes.
PESO_CRITICIDAD = {"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BAJA": 1}

# Palabras que por sí solas no identifican un producto concreto. Un producto
# del KEV formado solo por ellas (ej. "Multiple Products") no se considera
# coincidencia con un activo del inventario.
PALABRAS_GENERICAS = {
    "multiple", "products", "product", "and", "server", "client", "the",
    "for", "of", "suite", "platform", "software", "services", "service",
}

# Formato de fecha de CISA (AAAA-MM-DD)
FORMATO_FECHA = "%Y-%m-%d"


class ErrorAnalisis(Exception):
    """Error al leer el inventario o el historial de CVE reportados."""


# ---------------------------------------------------------------------------
# Utilidades internas
# ---------------------------------------------------------------------------

def _normalizar(texto):
    """Pasa un texto a mayúsculas y le quita las tildes (ej. 'Crítica' -> 'CRITICA')."""
    texto = unicodedata.normalize("NFKD", str(texto or ""))
    return "".join(c for c in texto if not unicodedata.combining(c)).upper().strip()


def _palabras(texto):
    """Devuelve el conjunto de palabras de un texto, en minúsculas y sin tildes."""
    return set(re.findall(r"[a-z0-9]+", _normalizar(texto).lower()))


def _convertir_fecha(valor):
    """Convierte un texto AAAA-MM-DD o un date a date; None si no es válido."""
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str) and valor.strip():
        try:
            return datetime.strptime(valor.strip(), FORMATO_FECHA).date()
        except ValueError:
            return None
    return None


def _obtener_cvss(vulnerabilidad):
    """
    Devuelve la puntuación CVSS de una vulnerabilidad, o None si no la tiene.

    La busca en los datos de NVD (clave "nvd", ver modules/nvd.py) y, si no
    están, en una clave "cvss_puntuacion" directa.
    """
    nvd = vulnerabilidad.get("nvd")
    puntuacion = nvd.get("cvss_puntuacion") if isinstance(nvd, dict) else None
    if puntuacion is None:
        puntuacion = vulnerabilidad.get("cvss_puntuacion")
    return puntuacion if isinstance(puntuacion, (int, float)) else None


def _leer_json(ruta, descripcion):
    """Lee un archivo JSON y lanza ErrorAnalisis si no se puede leer."""
    try:
        with open(ruta, encoding="utf-8") as archivo:
            return json.load(archivo)
    except json.JSONDecodeError as error:
        raise ErrorAnalisis(f"El {descripcion} ({ruta}) no es un JSON válido: {error}") from error
    except OSError as error:
        raise ErrorAnalisis(f"No se pudo leer el {descripcion} ({ruta}): {error}") from error


# ---------------------------------------------------------------------------
# 1. Detección de novedades (historial de CVE ya reportados)
# ---------------------------------------------------------------------------

def cargar_estado(ruta_estado=RUTA_ESTADO):
    """
    Lee el historial de CVE ya reportados.

    Args:
        ruta_estado (str | Path): Ruta del archivo JSON del historial.

    Returns:
        set[str]: Identificadores CVE reportados. Vacío si el archivo aún
        no existe (primera ejecución).

    Raises:
        ErrorAnalisis: Si el archivo existe pero está dañado. No se trata como
        vacío para no volver a reportar todo ni sobrescribir el historial.
    """
    ruta_estado = Path(ruta_estado)
    if not ruta_estado.exists():
        return set()

    datos = _leer_json(ruta_estado, "historial de CVE reportados")
    if not isinstance(datos, dict) or not isinstance(datos.get("cves_reportados"), list):
        raise ErrorAnalisis(
            f"El historial {ruta_estado} no tiene la lista 'cves_reportados' esperada"
        )
    return {str(cve).strip().upper() for cve in datos["cves_reportados"] if cve}


def guardar_estado(cve_ids, ruta_estado=RUTA_ESTADO):
    """
    Guarda el historial de CVE reportados, creando la carpeta si no existe.

    La escritura es atómica (archivo temporal + reemplazo), de modo que un
    fallo a mitad de escritura no deja el historial dañado.

    Args:
        cve_ids (Iterable[str]): Todos los CVE reportados hasta ahora.
        ruta_estado (str | Path): Ruta del archivo JSON del historial.

    Raises:
        ErrorAnalisis: Si no se puede escribir el archivo.
    """
    ruta_estado = Path(ruta_estado)
    contenido = {
        "actualizado": datetime.now().isoformat(timespec="seconds"),
        "total": len(set(cve_ids)),
        "cves_reportados": sorted(set(cve_ids)),
    }
    try:
        ruta_estado.parent.mkdir(parents=True, exist_ok=True)
        descriptor, ruta_temporal = tempfile.mkstemp(
            dir=ruta_estado.parent, prefix=".estado_", suffix=".tmp"
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
                json.dump(contenido, archivo, ensure_ascii=False, indent=2)
            # mkstemp crea el archivo solo legible por su dueño (0600);
            # se usan los permisos habituales de un archivo de datos
            os.chmod(ruta_temporal, 0o644)
            os.replace(ruta_temporal, ruta_estado)
        except BaseException:
            # Si algo falla, se borra el temporal y se conserva el historial
            if os.path.exists(ruta_temporal):
                os.remove(ruta_temporal)
            raise
    except OSError as error:
        raise ErrorAnalisis(f"No se pudo guardar el historial ({ruta_estado}): {error}") from error


def filtrar_no_reportados(vulnerabilidades, ruta_estado=RUTA_ESTADO, solo_simulacion=False):
    """
    Devuelve solo las vulnerabilidades cuyo CVE no se reportó antes.

    Compara cada cveID con el historial y, salvo en modo simulación, añade
    los CVE nuevos al historial para que no se repitan en la próxima
    ejecución. Si un CVE aparece varias veces en la lista, se devuelve una vez.

    Args:
        vulnerabilidades (list[dict]): Entradas con la clave "cveID".
        ruta_estado (str | Path): Ruta del historial JSON.
        solo_simulacion (bool): Si es True, no modifica el historial
            (útil para pruebas).

    Returns:
        list[dict]: Las vulnerabilidades nuevas, en el orden recibido.

    Raises:
        ErrorAnalisis: Si el historial está dañado o no se puede guardar.
    """
    reportados = cargar_estado(ruta_estado)
    nuevas = []
    vistos = set()

    for vulnerabilidad in vulnerabilidades:
        cve_id = str(vulnerabilidad.get("cveID", "")).strip().upper()
        if not cve_id or cve_id in reportados or cve_id in vistos:
            continue
        vistos.add(cve_id)
        nuevas.append(vulnerabilidad)

    # Solo se escribe si hay novedades y no es una simulación
    if vistos and not solo_simulacion:
        guardar_estado(reportados | vistos, ruta_estado)

    return nuevas


# ---------------------------------------------------------------------------
# 2. Cruce con el inventario
# ---------------------------------------------------------------------------

def cargar_inventario(ruta_inventario=RUTA_INVENTARIO):
    """
    Lee los activos del inventario (solo lectura).

    Args:
        ruta_inventario (str | Path): Ruta de inventario.json.

    Returns:
        list[dict]: Los activos, cada uno con fabricante, producto, id,
        criticidad, etc. Se ignoran los que no tienen fabricante o producto.

    Raises:
        ErrorAnalisis: Si el archivo no existe, no es JSON o no tiene la
        lista "activos".
    """
    datos = _leer_json(ruta_inventario, "inventario")
    if not isinstance(datos, dict) or not isinstance(datos.get("activos"), list):
        raise ErrorAnalisis(f"El inventario {ruta_inventario} no tiene la lista 'activos'")
    return [
        activo for activo in datos["activos"]
        if isinstance(activo, dict) and activo.get("fabricante") and activo.get("producto")
    ]


def _motivo_coincidencia(vulnerabilidad, activo):
    """
    Indica si una vulnerabilidad afecta a un activo y por qué.

    Primero debe coincidir el fabricante. Después, el producto, de una de
    estas formas (sin importar mayúsculas, tildes ni signos):
        - el producto del activo está dentro del producto del KEV
          (ej. "FortiOS" en "FortiOS and FortiProxy");
        - el producto del KEV está dentro del producto del activo y no es
          genérico (ej. "Windows" en "Windows Server");
        - el producto del activo aparece en el nombre de la vulnerabilidad.

    Returns:
        str | None: Descripción del motivo, o None si no hay coincidencia.
    """
    fabricante = _palabras(activo.get("fabricante"))
    producto_activo = _palabras(activo.get("producto"))
    vendor_kev = _palabras(vulnerabilidad.get("vendorProject"))
    producto_kev = _palabras(vulnerabilidad.get("product"))
    nombre_kev = _palabras(vulnerabilidad.get("vulnerabilityName"))

    if not fabricante or not producto_activo:
        return None
    if not (fabricante <= vendor_kev or fabricante <= nombre_kev):
        return None

    if producto_activo <= producto_kev:
        return "producto del inventario incluido en el producto KEV"
    if producto_kev and not producto_kev <= PALABRAS_GENERICAS and producto_kev <= producto_activo:
        return "producto KEV incluido en el producto del inventario"
    if producto_activo <= nombre_kev:
        return "producto del inventario mencionado en el nombre de la vulnerabilidad"
    return None


def _peso_criticidad(activo_o_criticidad):
    """Peso numérico de una criticidad (o de la de un activo); 0 si es desconocida."""
    if isinstance(activo_o_criticidad, dict):
        activo_o_criticidad = activo_o_criticidad.get("criticidad")
    return PESO_CRITICIDAD.get(_normalizar(activo_o_criticidad), 0)


def cruzar_con_inventario(vulnerabilidades, activos):
    """
    Marca qué vulnerabilidades afectan a activos del inventario.

    Args:
        vulnerabilidades (list[dict]): Vulnerabilidades del KEV.
        activos (list[dict]): Resultado de cargar_inventario().

    Returns:
        list[dict]: Copias de las vulnerabilidades con estas claves nuevas:
            afecta_inventario (bool),
            activo_afectado (dict | None): el activo más crítico afectado,
                con id, fabricante, producto, categoria y criticidad,
            activos_afectados (list[dict]): todos los activos afectados,
                del más al menos crítico, cada uno con su motivo,
            prioridad_interna (str): "CRÍTICA - EN INVENTARIO" o
                "INFORMATIVA / EXTERNA".
    """
    resultado = []
    for vulnerabilidad in vulnerabilidades:
        copia = dict(vulnerabilidad)
        afectados = []
        for activo in activos:
            motivo = _motivo_coincidencia(copia, activo)
            if motivo:
                afectados.append({
                    "id": activo.get("id", ""),
                    "fabricante": activo.get("fabricante", ""),
                    "producto": activo.get("producto", ""),
                    "categoria": activo.get("categoria", ""),
                    "criticidad": activo.get("criticidad", ""),
                    "motivo": motivo,
                })

        # El activo más crítico primero (sorted es estable ante empates)
        afectados.sort(key=_peso_criticidad, reverse=True)

        copia["afecta_inventario"] = bool(afectados)
        copia["activos_afectados"] = afectados
        copia["activo_afectado"] = afectados[0] if afectados else None
        copia["prioridad_interna"] = PRIORIDAD_EN_INVENTARIO if afectados else PRIORIDAD_EXTERNA
        resultado.append(copia)
    return resultado


# ---------------------------------------------------------------------------
# 3. Ransomware y fecha límite
# ---------------------------------------------------------------------------

def clasificar_ransomware_y_plazos(vulnerabilidades, hoy=None):
    """
    Normaliza el uso en ransomware y calcula el plazo hasta la fecha límite.

    Args:
        vulnerabilidades (list[dict]): Vulnerabilidades del KEV.
        hoy (date | str, opcional): Fecha de referencia; por defecto, hoy.

    Returns:
        list[dict]: Copias con estas claves nuevas (dueDate se conserva):
            uso_ransomware (bool): True si CISA indica "Known".
            ransomware (str): "SÍ (Uso confirmado en Ransomware)" o
                "No reportado".
            dias_restantes (int | None): días hasta dueDate (negativo si
                ya venció; None si no hay fecha válida).
            estado_fecha_limite (str): texto legible, ej. "Faltan 5 días",
                "Vence hoy", "VENCIDA hace 3 días" o "Sin fecha límite".
    """
    referencia = _convertir_fecha(hoy) or date.today()
    resultado = []

    for vulnerabilidad in vulnerabilidades:
        copia = dict(vulnerabilidad)

        # CISA usa "Known" (uso confirmado) o "Unknown" (no se sabe)
        uso = str(copia.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        copia["uso_ransomware"] = uso
        copia["ransomware"] = RANSOMWARE_SI if uso else RANSOMWARE_NO

        fecha_limite = _convertir_fecha(copia.get("dueDate"))
        if fecha_limite is None:
            copia["dias_restantes"] = None
            copia["estado_fecha_limite"] = "Sin fecha límite"
        else:
            dias = (fecha_limite - referencia).days
            copia["dias_restantes"] = dias
            if dias > 0:
                copia["estado_fecha_limite"] = f"Faltan {dias} día{'s' if dias != 1 else ''}"
            elif dias == 0:
                copia["estado_fecha_limite"] = "Vence hoy"
            else:
                copia["estado_fecha_limite"] = (
                    f"VENCIDA hace {-dias} día{'s' if dias != -1 else ''}"
                )
        resultado.append(copia)
    return resultado


# ---------------------------------------------------------------------------
# 4. Ordenamiento por prioridad
# ---------------------------------------------------------------------------

def _clave_orden(vulnerabilidad):
    """
    Clave de ordenación (menor = más prioritaria).

    Grupo 0: afectan al inventario, por criticidad del activo (mayor
             primero), luego CVSS (mayor primero), luego fecha límite.
    Grupo 1: vinculadas a ransomware, por fecha límite más próxima, luego CVSS.
    Grupo 2: el resto, por fecha límite más próxima, luego CVSS.
    Las que no tienen fecha límite o CVSS quedan al final de su grupo.
    """
    cvss = _obtener_cvss(vulnerabilidad)
    sin_cvss = cvss is None
    cvss_negativo = -(cvss or 0)

    dias = vulnerabilidad.get("dias_restantes")
    sin_fecha = dias is None
    dias = dias if dias is not None else 0

    if vulnerabilidad.get("afecta_inventario"):
        criticidad = _peso_criticidad(vulnerabilidad.get("activo_afectado") or {})
        return (0, -criticidad, sin_cvss, cvss_negativo, sin_fecha, dias)
    grupo = 1 if vulnerabilidad.get("uso_ransomware") else 2
    return (grupo, 0, sin_fecha, dias, sin_cvss, cvss_negativo)


def ordenar_por_prioridad(vulnerabilidades):
    """
    Ordena las vulnerabilidades: primero las que afectan al inventario, luego
    las de ransomware y después el resto (ver _clave_orden).

    Requiere los campos que añaden cruzar_con_inventario() y
    clasificar_ransomware_y_plazos(). Devuelve una lista nueva.
    """
    return sorted(vulnerabilidades, key=_clave_orden)


# ---------------------------------------------------------------------------
# Flujo completo
# ---------------------------------------------------------------------------

def analizar_vulnerabilidades(
    vulnerabilidades,
    ruta_inventario=RUTA_INVENTARIO,
    ruta_estado=RUTA_ESTADO,
    solo_simulacion=False,
    solo_nuevas=True,
    hoy=None,
):
    """
    Ejecuta el análisis completo: novedades, inventario, ransomware/plazos
    y ordenación.

    Args:
        vulnerabilidades (list[dict]): Del KEV, con o sin datos de NVD.
        ruta_inventario (str | Path): Ruta de inventario.json.
        ruta_estado (str | Path): Ruta del historial de CVE reportados.
        solo_simulacion (bool): Si es True, no se modifica el historial.
        solo_nuevas (bool): Si es False, se analiza todo sin consultar
            ni modificar el historial.
        hoy (date | str, opcional): Fecha de referencia para los plazos.

    Returns:
        list[dict]: Vulnerabilidades analizadas y ordenadas por prioridad.

    Raises:
        ErrorAnalisis: Si el inventario o el historial no se pueden leer.
    """
    # El inventario se lee antes de tocar el historial: si falla, no se
    # marca nada como reportado
    activos = cargar_inventario(ruta_inventario)

    if solo_nuevas:
        vulnerabilidades = filtrar_no_reportados(
            vulnerabilidades, ruta_estado, solo_simulacion
        )
    analizadas = cruzar_con_inventario(vulnerabilidades, activos)
    analizadas = clasificar_ransomware_y_plazos(analizadas, hoy)
    return ordenar_por_prioridad(analizadas)


if __name__ == "__main__":
    # Prueba con datos reales: python3 -m modules.analyzer
    # Analiza el catálogo KEV completo contra el inventario sin consultar
    # ni modificar el historial.
    from modules.cisa import ErrorCISA, obtener_catalogo_cisa

    try:
        catalogo = obtener_catalogo_cisa()
        resultado = analizar_vulnerabilidades(catalogo, solo_nuevas=False)
    except (ErrorCISA, ErrorAnalisis) as error:
        print(f"Error: {error}")
        raise SystemExit(1)

    en_inventario = [v for v in resultado if v["afecta_inventario"]]
    print(f"Vulnerabilidades analizadas: {len(resultado)}")
    print(f"Afectan al inventario:       {len(en_inventario)}")
    print(f"Con uso en ransomware:       {sum(v['uso_ransomware'] for v in resultado)}")

    print("\nAfectan al inventario, por activo:")
    for activo in cargar_inventario():
        total = sum(1 for v in en_inventario if v["activo_afectado"]["id"] == activo["id"])
        print(f"  {activo['id']} {activo['producto']:<16} ({activo['criticidad']}): {total}")

    print("\nTop 10 por prioridad:")
    for v in resultado[:10]:
        activo = v["activo_afectado"]["id"] if v["activo_afectado"] else "-"
        print(
            f"  {v['cveID']:<16} {activo:<8} {v['vendorProject']} {v['product']:<28.28} "
            f"ransomware={'SÍ' if v['uso_ransomware'] else 'no'}  {v['estado_fecha_limite']}"
        )
