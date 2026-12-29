"""
INVESTIGADOR DE AMENAZAS · Dashboard de ciberinteligencia (Streamlit).

Ejecución:
    streamlit run app.py

Principio de diseño: el dashboard SOLO muestra datos reales. Nunca simula
resultados ni da por ejecutada una consulta que no se haya hecho.

Origen de los datos (capa de datos, más abajo):
    - reports/datos_amenazas_*.json   resultados generados por main.py
    - reports/boletin_*.md            boletines diarios en Markdown
    - config/inventario.privado.json  activos reales (solo lectura; si no existe, el de ejemplo)
    - database/estado_procesados.json historial de CVE reportados (solo lectura)

Conexión con los módulos del proyecto (capa de servicios, más abajo):
    - Botón "Ejecutar análisis": llama a main.ejecutar(), que encadena
      modules/cisa.py → modules/nvd.py → modules/analyzer.py → modules/reporter.py.
    - "Comprobar conexión" en Fuentes de inteligencia: consultas reales y
      mínimas a CISA KEV, NVD y abuse.ch (esta última solo con Auth-Key).
"""

import contextlib
import csv
import html
import io
import json
import os
import re
import time
import unicodedata
from datetime import date, datetime
from pathlib import Path

import streamlit as st

import main as flujo_diario
from modules import abusech, analyzer, cisa, configuracion, licencias, nvd

# ---------------------------------------------------------------------------
# Configuración general
# ---------------------------------------------------------------------------

RAIZ = Path(__file__).resolve().parent
# Con config/inventario.privado.json se trabaja en modo privado: inventario
# real y salidas en reports_privados/ y database_privada/ (no se suben).
RUTA_INVENTARIO = configuracion.ruta_inventario(RAIZ)
RUTA_HISTORIAL = configuracion.ruta_historial(RAIZ)
RUTA_MENCIONES = configuracion.ruta_menciones(RAIZ)
CARPETA_REPORTES = configuracion.carpeta_reportes(RAIZ)
NOMBRE_INVENTARIO = RUTA_INVENTARIO.relative_to(RAIZ).as_posix()
CARPETA_EXPORTACIONES = RAIZ / "exports"

# Secciones del menú lateral y su icono
SECCIONES = {
    "Panel principal": "📊",
    "Vulnerabilidades": "🛡️",
    "Inventario tecnológico": "🖥️",
    "Análisis de riesgos": "🎯",
    "Ransomware": "☠️",
    "Foros y menciones": "📡",
    "Fuentes y licencias": "⚖️",
    "Boletines diarios": "📰",
    "Exportaciones": "📦",
}

# Paleta del tema SOC (coherente con .streamlit/config.toml)
COLOR = {
    "fondo": "#0b1220",
    "panel": "#111a2e",
    "borde": "#1e2a45",
    "texto": "#e6edf7",
    "tenue": "#8b9bb4",
    "cian": "#00d4ff",
    "rojo": "#ff4d5e",
    "naranja": "#ff9f43",
    "amarillo": "#ffd166",
    "verde": "#2ecc71",
    "violeta": "#a78bfa",
    "gris": "#5b6b86",
}

# Severidad CVSS (valor de NVD) → nombre en español, emoji y color
SEVERIDADES = {
    "CRITICAL": ("Crítica", "🔴", COLOR["rojo"]),
    "HIGH": ("Alta", "🟠", COLOR["naranja"]),
    "MEDIUM": ("Media", "🟡", COLOR["amarillo"]),
    "LOW": ("Baja", "🟢", COLOR["verde"]),
}

# Criticidad de los activos del inventario (de mayor a menor) y su color
CRITICIDADES_ACTIVO = {
    "CRITICA": COLOR["rojo"],
    "ALTA": COLOR["naranja"],
    "MEDIA": COLOR["amarillo"],
    "BAJA": COLOR["verde"],
}

# Días a partir de los cuales una fecha límite se considera próxima
DIAS_PLAZO_PROXIMO = 7

# CVE de referencia para comprobar la conexión con NVD (Log4Shell)
CVE_PRUEBA_NVD = "CVE-2021-44228"

# Nombre de los archivos de datos generados por modules/reporter.py
PATRON_DATOS = re.compile(r"^datos_amenazas_(\d{4}-\d{2}-\d{2})(?:_(\d+))?\.json$")
PATRON_BOLETIN = re.compile(r"^boletin_(\d{4}-\d{2}-\d{2})(?:_(\d+))?\.md$")


# ---------------------------------------------------------------------------
# Utilidades de formato
# ---------------------------------------------------------------------------

def esc(texto):
    """Escapa texto para insertarlo en HTML. Los datos externos (CISA, NVD,
    abuse.ch) nunca se insertan en HTML sin pasar por aquí."""
    return html.escape(str(texto if texto is not None else ""), quote=True)


def fecha_corta(texto_fecha):
    """'2026-12-17' → '17/12/2026'. Devuelve '—' si no es una fecha."""
    try:
        return datetime.strptime(str(texto_fecha)[:10], "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        return "—"


def dias_hasta(texto_fecha):
    """Días desde hoy hasta la fecha (negativo si ya pasó); None si no hay fecha."""
    try:
        return (datetime.strptime(str(texto_fecha)[:10], "%Y-%m-%d").date() - date.today()).days
    except ValueError:
        return None


def normalizar(texto):
    """Mayúsculas sin tildes, para comparar criticidades ('Crítica' → 'CRITICA')."""
    reemplazos = str.maketrans("ÁÉÍÓÚÜ", "AEIOUU")
    return str(texto or "").strip().upper().translate(reemplazos)


# ---------------------------------------------------------------------------
# Capa de datos: lectura de archivos reales (sin Streamlit salvo la caché)
# ---------------------------------------------------------------------------

def _clave_orden(coincidencia):
    """(fecha, número de ejecución) para ordenar los reportes de un día."""
    return coincidencia.group(1), int(coincidencia.group(2) or 1)


def listar_reportes():
    """
    Lista los archivos de datos de reports/, del más reciente al más antiguo.

    Returns:
        list[dict]: Con fecha, numero, ruta_json y etiqueta legible.
    """
    if not CARPETA_REPORTES.is_dir():
        return []
    reportes = []
    for ruta in CARPETA_REPORTES.glob("datos_amenazas_*.json"):
        coincidencia = PATRON_DATOS.match(ruta.name)
        if not coincidencia:
            continue
        fecha, numero = _clave_orden(coincidencia)
        etiqueta = fecha_corta(fecha) + (f" · ejecución {numero}" if numero > 1 else "")
        reportes.append({"fecha": fecha, "numero": numero, "ruta_json": ruta, "etiqueta": etiqueta})
    return sorted(reportes, key=lambda r: (r["fecha"], r["numero"]), reverse=True)


def listar_boletines():
    """Lista los boletines Markdown de reports/, del más reciente al más antiguo."""
    if not CARPETA_REPORTES.is_dir():
        return []
    boletines = []
    for ruta in CARPETA_REPORTES.glob("boletin_*.md"):
        coincidencia = PATRON_BOLETIN.match(ruta.name)
        if not coincidencia:
            continue
        fecha, numero = _clave_orden(coincidencia)
        etiqueta = fecha_corta(fecha) + (f" · ejecución {numero}" if numero > 1 else "")
        boletines.append({"fecha": fecha, "numero": numero, "ruta": ruta, "etiqueta": etiqueta})
    return sorted(boletines, key=lambda b: (b["fecha"], b["numero"]), reverse=True)


@st.cache_data(show_spinner=False)
def _leer_json_cacheado(ruta, marca_modificacion):
    """Lee un JSON. La marca de modificación invalida la caché si el archivo cambia."""
    with open(ruta, encoding="utf-8") as archivo:
        return json.load(archivo)


def cargar_reporte(ruta):
    """
    Carga un archivo de datos de modules/reporter.py.

    Returns:
        tuple[dict | None, str | None]: (datos, mensaje de error).
    """
    try:
        datos = _leer_json_cacheado(str(ruta), ruta.stat().st_mtime)
    except (OSError, ValueError) as error:
        return None, f"No se pudo leer {ruta.name}: {error}"
    if not isinstance(datos, dict) or not isinstance(datos.get("vulnerabilidades"), list):
        return None, f"{ruta.name} no tiene el formato esperado (falta 'vulnerabilidades')."
    return datos, None


def cargar_inventario():
    """
    Lee el inventario real (solo lectura) con modules/analyzer.py.

    Returns:
        tuple[dict | None, str | None]: ({"organizacion", "activos"}, error).
    """
    try:
        activos = analyzer.cargar_inventario(RUTA_INVENTARIO)
    except analyzer.ErrorAnalisis as error:
        return None, str(error)
    organizacion = ""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        organizacion = json.loads(RUTA_INVENTARIO.read_text(encoding="utf-8")).get("organizacion", "")
    return {"organizacion": organizacion, "activos": activos}, None


def cargar_historial():
    """Resumen del historial de CVE reportados, o None si aún no existe."""
    try:
        datos = json.loads(RUTA_HISTORIAL.read_text(encoding="utf-8"))
        return {
            "total": len(datos.get("cves_reportados", [])),
            "actualizado": datos.get("actualizado", ""),
        }
    except (OSError, ValueError, AttributeError):
        return None


# ---------------------------------------------------------------------------
# Lógica de presentación de vulnerabilidades (sobre el JSON de reporter.py)
# ---------------------------------------------------------------------------

def severidad(v):
    """Severidad CVSS de NVD ('CRITICAL', 'HIGH'...) o None si no hay CVSS."""
    valor = str((v.get("cvss") or {}).get("severidad") or "").upper()
    return valor if valor in SEVERIDADES else None


def puntuacion(v):
    """Puntuación CVSS o None."""
    valor = (v.get("cvss") or {}).get("puntuacion")
    return valor if isinstance(valor, (int, float)) else None


def es_critica(v):
    """Crítica si NVD la clasifica como CRITICAL o su CVSS es ≥ 9.0."""
    return severidad(v) == "CRITICAL" or (puntuacion(v) or 0) >= 9.0


def texto_criticidad(v):
    """Ej. '🔴 Crítica · 9.8' o '⚪ Sin CVSS'."""
    nivel = severidad(v)
    if not nivel:
        return "⚪ Sin CVSS"
    nombre, emoji, _ = SEVERIDADES[nivel]
    return f"{emoji} {nombre} · {puntuacion(v)}"


def texto_plazo(v):
    """Estado de la fecha límite calculado a fecha de HOY (no del día del reporte)."""
    dias = dias_hasta(v.get("fecha_limite"))
    if dias is None:
        return "Sin fecha límite"
    if dias < 0:
        return f"⛔ Vencida hace {-dias} d"
    if dias == 0:
        return "⚠️ Vence hoy"
    if dias <= DIAS_PLAZO_PROXIMO:
        return f"⚠️ Faltan {dias} d"
    return f"Faltan {dias} d"


def activo_principal(v):
    """Activo más crítico afectado (reporter.py los ordena así), o None."""
    activos = v.get("activos_afectados") or []
    return activos[0] if activos else None


def vulnerabilidades_de(reporte, incluir_linea_base=False):
    """
    Devuelve las vulnerabilidades del reporte como lista de (origen, datos).

    Args:
        reporte (dict): Datos de modules/reporter.py.
        incluir_linea_base (bool): Añade las históricas de la primera ejecución.
    """
    if not reporte:
        return []
    lista = [("Análisis del día", v) for v in reporte.get("vulnerabilidades") or []]
    if incluir_linea_base:
        lista += [("Línea base", v) for v in reporte.get("linea_base") or []]
    return lista


def texto_poc(v):
    """Conteo de PoC públicos (PoC-in-GitHub); "—" si no se consultó (reportes antiguos o línea base)."""
    poc = v.get("poc_publicos")
    if not poc:
        return "—"
    return f"⚠️ {poc['cantidad']}" if poc.get("cantidad") else "0"


def filas_tabla(vulnerabilidades):
    """Filas en español para tablas y exportación CSV."""
    filas = []
    for origen, v in vulnerabilidades:
        activo = activo_principal(v)
        filas.append({
            "CVE": v.get("cve_id") or "",
            "Nombre": v.get("nombre") or "",
            "Fabricante": v.get("fabricante") or "",
            "Producto": v.get("producto") or "",
            "Criticidad": texto_criticidad(v),
            "Ransomware": "🔴 Sí" if v.get("uso_ransomware") else "No reportado",
            "PoC públicos": texto_poc(v),
            "Fecha de publicación (KEV)": v.get("fecha_incorporacion_kev") or "",
            "Fecha límite de corrección": v.get("fecha_limite") or "",
            "Estado del plazo": texto_plazo(v),
            "Activo afectado": f"{activo['id']} · {activo['producto']}" if activo else "—",
            "Origen": origen,
        })
    return filas


def generar_csv(filas):
    """CSV en UTF-8 con BOM (se abre bien en Excel)."""
    salida = io.StringIO()
    if filas:
        escritor = csv.DictWriter(salida, fieldnames=list(filas[0]))
        escritor.writeheader()
        escritor.writerows(filas)
    return ("\ufeff" + salida.getvalue()).encode("utf-8")


# ---------------------------------------------------------------------------
# Capa de servicios: conexión real con los módulos del proyecto
# ---------------------------------------------------------------------------

def ejecutar_analisis(simulacion):
    """
    Ejecuta el flujo diario real (main.ejecutar) y captura su registro.

    Nota: redirect_stdout afecta a todo el proceso; pensado para uso local
    de un solo analista, no para un servidor con muchos usuarios a la vez.

    Returns:
        dict: ok, mensaje, registro, duracion, archivo_datos y hora.
    """
    salida = io.StringIO()
    inicio = time.monotonic()
    resultado = {"hora": datetime.now().strftime("%H:%M:%S"), "archivo_datos": None}
    try:
        with contextlib.redirect_stdout(salida):
            ruta_md, ruta_json = flujo_diario.ejecutar(simulacion=simulacion)
        resultado.update(
            ok=True,
            mensaje=f"Análisis completado. Boletín: {ruta_md.name}",
            archivo_datos=ruta_json.name,
        )
    except (cisa.ErrorCISA, analyzer.ErrorAnalisis) as error:
        resultado.update(ok=False, mensaje=f"El análisis no se completó: {error}")
    except Exception as error:  # Se muestra en pantalla en lugar de romper la app
        resultado.update(ok=False, mensaje=f"Error inesperado durante el análisis: {error!r}")
    resultado.update(registro=salida.getvalue(), duracion=time.monotonic() - inicio)
    return resultado


def comprobar_fuente(fuente):
    """
    Consulta real y mínima a una fuente para verificar la conexión.

    Returns:
        tuple[bool | None, str]: (True = correcta, False = error,
        None = no comprobada por falta de configuración; mensaje).
    """
    inicio = time.monotonic()
    try:
        if fuente == "cisa":
            catalogo = cisa.obtener_catalogo_cisa()
            mensaje = f"Conexión correcta: {len(catalogo)} vulnerabilidades en el catálogo."
        elif fuente == "nvd":
            datos = nvd.consultar_cve_nvd(CVE_PRUEBA_NVD)
            mensaje = (f"Conexión correcta: {CVE_PRUEBA_NVD} → CVSS "
                       f"{datos['cvss_puntuacion']} ({datos['cvss_severidad']}).")
        elif fuente == "abusech":
            if not (os.environ.get(abusech.VARIABLE_AUTH_KEY) or "").strip():
                return None, (f"No comprobada: falta la variable de entorno "
                              f"{abusech.VARIABLE_AUTH_KEY} (Auth-Key gratuito de abuse.ch).")
            iocs = abusech.consultar_threatfox(dias=1)
            mensaje = f"Conexión correcta: {len(iocs)} IOC reportados en el último día."
        else:
            return False, f"Fuente desconocida: {fuente}"
    except (cisa.ErrorCISA, nvd.ErrorNVD, abusech.ErrorAbuseCH) as error:
        return False, f"Error: {error}"
    except Exception as error:
        return False, f"Error inesperado: {error!r}"
    return True, f"{mensaje} ({time.monotonic() - inicio:.1f} s)"


# ---------------------------------------------------------------------------
# Componentes visuales
# ---------------------------------------------------------------------------

def aplicar_estilos():
    """Estilos del tema SOC. El tema base oscuro está en .streamlit/config.toml."""
    c = COLOR
    st.markdown(
        f"""<style>
.stApp {{ background: radial-gradient(1200px 600px at 15% -10%, #13233f 0%, {c['fondo']} 55%) fixed; }}
[data-testid="stSidebar"] {{ background: #0a101d; border-right: 1px solid {c['borde']}; }}
[data-testid="stSidebar"] .stButton button {{ width: 100%; }}
.block-container {{ padding-top: 1.4rem; max-width: 1450px; }}
.ia-top {{ display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap;
  padding:14px 22px; margin-bottom:20px; border:1px solid {c['borde']}; border-radius:14px;
  background: linear-gradient(90deg, #0f1b33 0%, {c['panel']} 60%, #0f1b33 100%);
  box-shadow: 0 0 0 1px rgba(0,212,255,.04), 0 8px 30px rgba(0,0,0,.35); }}
.ia-marca {{ font-weight:800; font-size:1.45rem; letter-spacing:.16em; color:{c['texto']}; }}
.ia-marca b {{ color:{c['cian']}; text-shadow: 0 0 18px rgba(0,212,255,.45); }}
.ia-sub {{ color:{c['tenue']}; font-size:.78rem; letter-spacing:.08em; text-transform:uppercase; margin-top:2px; }}
.ia-pill {{ display:inline-flex; align-items:center; gap:7px; padding:5px 12px; border-radius:999px;
  font-size:.75rem; font-weight:600; border:1px solid currentColor; background:rgba(255,255,255,.02); }}
.ia-pill::before {{ content:""; width:7px; height:7px; border-radius:50%; background:currentColor;
  box-shadow:0 0 8px currentColor; }}
.ia-titulo {{ margin: 4px 0 2px 0; font-size:1.35rem; font-weight:700; color:{c['texto']}; }}
.ia-desc {{ color:{c['tenue']}; font-size:.88rem; margin-bottom:16px; }}
.ia-card {{ background:{c['panel']}; border:1px solid {c['borde']}; border-top:3px solid var(--acento);
  border-radius:12px; padding:16px 18px; min-height:122px; }}
.ia-card-t {{ color:{c['tenue']}; font-size:.72rem; text-transform:uppercase; letter-spacing:.09em; }}
.ia-card-v {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:2.2rem;
  font-weight:700; color:var(--acento); line-height:1.15; margin:8px 0 4px 0; }}
.ia-card-d {{ color:{c['tenue']}; font-size:.78rem; }}
.ia-panel {{ background:{c['panel']}; border:1px solid {c['borde']}; border-radius:12px; padding:16px 18px; margin-bottom:14px; }}
.ia-panel h4 {{ margin:0 0 10px 0; font-size:.8rem; letter-spacing:.1em; text-transform:uppercase; color:{c['tenue']}; }}
.ia-alerta {{ border-left:3px solid var(--acento); background:#0d1628; border-radius:8px; padding:9px 12px; margin-bottom:8px; }}
.ia-alerta .cve {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-weight:700; color:{c['texto']}; }}
.ia-alerta .meta {{ color:{c['tenue']}; font-size:.8rem; }}
.ia-mencion {{ padding:10px 14px; margin-bottom:8px; }}
.ia-mencion-meta {{ color:{c['tenue']}; font-size:.76rem; }}
.ia-mencion-resumen {{ color:{c['tenue']}; font-size:.84rem; line-height:1.45; }}
mark {{ background:rgba(255,209,102,.22); color:{c['amarillo']}; border-radius:3px; padding:0 2px; }}
.ia-vacio {{ border:1px dashed #2a3b5e; border-radius:12px; padding:24px; text-align:center; color:{c['tenue']};
  background:rgba(17,26,46,.5); margin-bottom:14px; }}
.ia-vacio b {{ color:{c['texto']}; }}
.ia-barra {{ display:grid; grid-template-columns: 110px 1fr 44px; align-items:center; gap:10px; margin:7px 0; font-size:.84rem; }}
.ia-pista {{ height:9px; background:#0b1322; border:1px solid {c['borde']}; border-radius:6px; overflow:hidden; }}
.ia-relleno {{ height:100%; border-radius:6px; }}
.ia-num {{ text-align:right; font-family: ui-monospace, Menlo, Consolas, monospace; color:{c['texto']}; }}
.ia-fuente {{ background:{c['panel']}; border:1px solid {c['borde']}; border-radius:12px; padding:14px 16px; min-height:150px; }}
.ia-fuente .n {{ font-weight:700; color:{c['texto']}; margin-bottom:4px; }}
.ia-fuente .d {{ color:{c['tenue']}; font-size:.8rem; margin:8px 0 0 0; line-height:1.45; }}
table.ia-matriz {{ width:100%; border-collapse:separate; border-spacing:5px; font-size:.85rem; }}
table.ia-matriz th {{ color:{c['tenue']}; font-weight:600; text-align:center; padding:6px; font-size:.75rem;
  text-transform:uppercase; letter-spacing:.06em; }}
table.ia-matriz td {{ text-align:center; padding:12px 6px; border-radius:8px; font-family: ui-monospace, Menlo, Consolas, monospace;
  font-weight:700; border:1px solid {c['borde']}; }}
table.ia-matriz td.etq {{ text-align:left; font-family:inherit; font-weight:600; background:transparent; border:none; color:{c['texto']}; }}
</style>""",
        unsafe_allow_html=True,
    )


def mostrar_html(bloque):
    """Inserta un bloque HTML propio (los datos deben venir ya escapados con esc())."""
    st.markdown(bloque, unsafe_allow_html=True)


def pastilla(texto, color):
    """Indicador de estado redondeado con punto luminoso."""
    return f'<span class="ia-pill" style="color:{color}">{esc(texto)}</span>'


def tarjeta(titulo, valor, detalle, acento):
    """Tarjeta de métrica del panel."""
    mostrar_html(
        f'<div class="ia-card" style="--acento:{acento}">'
        f'<div class="ia-card-t">{esc(titulo)}</div>'
        f'<div class="ia-card-v">{esc(valor)}</div>'
        f'<div class="ia-card-d">{esc(detalle)}</div></div>'
    )


def sin_datos(titulo, detalle):
    """Mensaje claro cuando todavía no hay datos disponibles."""
    mostrar_html(f'<div class="ia-vacio"><b>{esc(titulo)}</b><br>{esc(detalle)}</div>')


def encabezado(seccion, descripcion):
    """Título de la sección activa."""
    mostrar_html(
        f'<div class="ia-titulo">{SECCIONES[seccion]} {esc(seccion)}</div>'
        f'<div class="ia-desc">{esc(descripcion)}</div>'
    )


def barras(titulo, elementos):
    """Distribución en barras horizontales. elementos: [(etiqueta, valor, color)]."""
    maximo = max([valor for _, valor, _ in elementos] + [1])
    filas = "".join(
        f'<div class="ia-barra"><span>{esc(etiqueta)}</span>'
        f'<div class="ia-pista"><div class="ia-relleno" style="width:{round(100 * valor / maximo)}%;'
        f'background:{color};box-shadow:0 0 10px {color}66"></div></div>'
        f'<span class="ia-num">{valor}</span></div>'
        for etiqueta, valor, color in elementos
    )
    mostrar_html(f'<div class="ia-panel"><h4>{esc(titulo)}</h4>{filas}</div>')


def barra_superior(contexto):
    """Cabecera común: marca, organización y estado del último análisis."""
    organizacion = (contexto["inventario"] or {}).get("organizacion") or "Organización no indicada"
    reporte = contexto["reporte"]
    if reporte:
        meta = reporte.get("metadatos", {})
        generado = meta.get("generado", "")
        estado = pastilla(
            f"Análisis del {fecha_corta(meta.get('fecha'))} · {generado[11:16]}"
            + (" · simulación" if meta.get("simulacion") else ""),
            COLOR["verde"],
        )
    else:
        estado = pastilla("Sin análisis disponible", COLOR["gris"])
    mostrar_html(
        '<div class="ia-top"><div>'
        '<div class="ia-marca">🛡️ INVESTIGADOR DE <b>AMENAZAS</b></div>'
        f'<div class="ia-sub">Centro de ciberinteligencia · {esc(organizacion)}</div>'
        f'</div><div>{estado}</div></div>'
    )


def aviso_sin_reporte(contexto):
    """Mensaje estándar cuando no hay ningún análisis que mostrar."""
    if contexto["error_reporte"]:
        st.error(contexto["error_reporte"])
    sin_datos(
        "Todavía no hay datos de análisis.",
        "Pulse «Ejecutar análisis» en el menú lateral o ejecute `python3 main.py` en la terminal. "
        "Los resultados se leerán de la carpeta reports/.",
    )


# ---------------------------------------------------------------------------
# Secciones
# ---------------------------------------------------------------------------

def seccion_fuentes(contexto):
    """Fuentes de inteligencia: estado real y comprobación de conexión bajo demanda."""
    reporte = contexto["reporte"] or {}
    resumen = reporte.get("resumen") or {}
    vulns = reporte.get("vulnerabilidades") or []
    malware = reporte.get("malware") or {}
    comprobaciones = st.session_state.setdefault("comprobaciones", {})

    con_nvd = sum(1 for v in vulns if not v.get("nvd_error"))
    clave_nvd = bool((os.environ.get("NVD_API_KEY") or "").strip())
    clave_abuse = bool((os.environ.get(abusech.VARIABLE_AUTH_KEY) or "").strip())

    # Estado según el último análisis guardado (no es una consulta nueva)
    if reporte:
        estado_cisa = (pastilla("Usada en el último análisis", COLOR["verde"]),
                       f"Catálogo con {resumen.get('total_catalogo_kev', '—')} vulnerabilidades "
                       "explotadas activamente en el último análisis.")
        estado_nvd = (pastilla("Usada en el último análisis", COLOR["verde"]) if vulns
                      else pastilla("Sin CVE que consultar", COLOR["gris"]),
                      f"{con_nvd} de {len(vulns)} CVE enriquecidos con descripción y CVSS. "
                      f"API key: {'configurada' if clave_nvd else 'no configurada (pausa de 6 s)'}.")
    else:
        estado_cisa = (pastilla("Sin análisis", COLOR["gris"]), "Aún no se ha descargado el catálogo.")
        estado_nvd = (pastilla("Sin análisis", COLOR["gris"]),
                      f"API key: {'configurada' if clave_nvd else 'no configurada (pausa de 6 s)'}.")

    colores_malware = {"ok": COLOR["verde"], "omitido": COLOR["gris"], "error": COLOR["rojo"]}
    textos_malware = {"ok": "Usada en el último análisis", "omitido": "Omitida", "error": "Error"}
    estado_malware = malware.get("estado")
    estado_abuse = (
        pastilla(textos_malware.get(estado_malware, "Opcional"),
                 colores_malware.get(estado_malware, COLOR["gris"])),
        (malware.get("mensaje") or "Familias de malware recientes (ThreatFox).")
        + f" Auth-Key: {'configurado' if clave_abuse else 'no configurado'}.",
    )

    st.markdown("##### 📡 Fuentes de inteligencia")
    fuentes = [
        ("cisa", "CISA KEV", "Vulnerabilidades explotadas activamente", estado_cisa),
        ("nvd", "NVD · NIST", "Descripción, CVSS y referencias (API 2.0)", estado_nvd),
        ("abusech", "abuse.ch ThreatFox (opcional)", "Indicadores y familias de malware", estado_abuse),
    ]
    for columna, (clave, nombre, papel, (estado, detalle)) in zip(st.columns(3, gap="medium"), fuentes):
        with columna:
            mostrar_html(
                f'<div class="ia-fuente"><div class="n">{esc(nombre)}</div>{estado}'
                f'<div class="d"><b>{esc(papel)}.</b><br>{esc(detalle)}</div></div>'
            )
            if st.button("Comprobar conexión", key=f"comprobar_{clave}"):
                with st.spinner(f"Consultando {nombre}..."):
                    comprobaciones[clave] = (*comprobar_fuente(clave), datetime.now().strftime("%H:%M:%S"))
            if clave in comprobaciones:
                correcta, mensaje, hora = comprobaciones[clave]
                aviso = st.success if correcta else (st.info if correcta is None else st.error)
                aviso(f"{mensaje} · {hora}")


def pagina_panel(contexto):
    """Panel principal: métricas clave, alertas prioritarias y fuentes."""
    encabezado("Panel principal", "Visión general de la exposición a vulnerabilidades explotadas activamente.")
    reporte = contexto["reporte"]
    activos = (contexto["inventario"] or {}).get("activos") or []
    criticos = sum(1 for a in activos if normalizar(a.get("criticidad")) == "CRITICA")

    columnas = st.columns(4, gap="medium")
    if reporte:
        vulns = reporte["vulnerabilidades"]
        linea_base = reporte.get("linea_base") or []
        fecha = fecha_corta(reporte.get("metadatos", {}).get("fecha"))
        extra = f" · +{len(linea_base)} en línea base" if linea_base else ""
        with columnas[0]:
            tarjeta("Total de vulnerabilidades", len(vulns), f"Análisis del {fecha}{extra}", COLOR["cian"])
        with columnas[1]:
            tarjeta("Vulnerabilidades críticas", sum(es_critica(v) for v in vulns),
                    "CVSS ≥ 9.0 según NVD", COLOR["rojo"])
        with columnas[2]:
            tarjeta("Asociadas a ransomware", sum(bool(v.get("uso_ransomware")) for v in vulns),
                    "Uso confirmado por CISA", COLOR["violeta"])
    else:
        for columna, titulo, acento in zip(
            columnas[:3],
            ("Total de vulnerabilidades", "Vulnerabilidades críticas", "Asociadas a ransomware"),
            (COLOR["cian"], COLOR["rojo"], COLOR["violeta"]),
        ):
            with columna:
                tarjeta(titulo, "—", "Sin análisis disponible", acento)
    with columnas[3]:
        if contexto["inventario"]:
            tarjeta("Activos tecnológicos vigilados", len(activos), f"{criticos} de criticidad CRÍTICA",
                    COLOR["verde"])
        else:
            tarjeta("Activos tecnológicos vigilados", "—", "Inventario no disponible", COLOR["verde"])

    st.write("")
    if not reporte:
        aviso_sin_reporte(contexto)
    else:
        vulns = reporte["vulnerabilidades"]
        izquierda, derecha = st.columns([3, 2], gap="medium")
        with izquierda:
            afectan = [v for v in vulns if v.get("afecta_inventario")]
            if afectan:
                bloques = []
                for v in afectan[:6]:
                    activo = activo_principal(v)
                    acento = CRITICIDADES_ACTIVO.get(normalizar(activo["criticidad"]), COLOR["cian"])
                    bloques.append(
                        f'<div class="ia-alerta" style="--acento:{acento}">'
                        f'<span class="cve">{esc(v.get("cve_id"))}</span> · {esc(v.get("fabricante"))} '
                        f'{esc(v.get("producto"))}<div class="meta">Activo {esc(activo["id"])} '
                        f'({esc(activo["criticidad"])}) · {esc(texto_criticidad(v))} · '
                        f'{"🔴 Ransomware · " if v.get("uso_ransomware") else ""}{esc(texto_plazo(v))}</div></div>'
                    )
                mostrar_html(f'<div class="ia-panel"><h4>🚨 Alertas prioritarias · afectan al inventario</h4>'
                     f'{"".join(bloques)}</div>')
            else:
                mostrar_html('<div class="ia-panel"><h4>🚨 Alertas prioritarias · afectan al inventario</h4>'
                     f'<div class="ia-card-d">✅ Ninguna de las {len(vulns)} vulnerabilidades del análisis '
                     'coincide con los activos del inventario.</div></div>')
        with derecha:
            conteo = {nivel: sum(1 for v in vulns if severidad(v) == nivel) for nivel in SEVERIDADES}
            barras(
                "Distribución por severidad CVSS",
                [(SEVERIDADES[n][0], conteo[n], SEVERIDADES[n][2]) for n in SEVERIDADES]
                + [("Sin CVSS", sum(1 for v in vulns if not severidad(v)), COLOR["gris"])],
            )

    st.write("")
    seccion_fuentes(contexto)


def pagina_vulnerabilidades(contexto):
    """Tabla de vulnerabilidades con filtros y ficha de detalle."""
    encabezado("Vulnerabilidades", "Vulnerabilidades explotadas activamente del análisis seleccionado.")
    reporte = contexto["reporte"]
    if not reporte:
        aviso_sin_reporte(contexto)
        return

    linea_base = reporte.get("linea_base") or []
    f1, f2, f3, f4 = st.columns([3, 2, 2, 2], gap="small")
    busqueda = f1.text_input("Buscar", placeholder="CVE, nombre, fabricante o producto")
    niveles = ["Crítica", "Alta", "Media", "Baja", "Sin CVSS"]
    criticidades = f2.multiselect("Criticidad", niveles, default=niveles)
    filtro_ransomware = f3.selectbox("Ransomware", ["Todas", "Solo ransomware", "Sin ransomware"])
    solo_inventario = f4.toggle("Solo en inventario", value=False)
    incluir_base = False
    if linea_base:
        incluir_base = st.toggle(
            f"Incluir línea base histórica ({len(linea_base)} CVE que ya afectaban al inventario "
            "en la primera ejecución; sin datos de NVD)", value=False)

    texto = busqueda.strip().lower()
    seleccion = []
    for origen, v in vulnerabilidades_de(reporte, incluir_base):
        nivel = SEVERIDADES[severidad(v)][0] if severidad(v) else "Sin CVSS"
        campos = " ".join(str(v.get(k) or "") for k in ("cve_id", "nombre", "fabricante", "producto")).lower()
        if texto and texto not in campos:
            continue
        if nivel not in criticidades:
            continue
        if filtro_ransomware == "Solo ransomware" and not v.get("uso_ransomware"):
            continue
        if filtro_ransomware == "Sin ransomware" and v.get("uso_ransomware"):
            continue
        if solo_inventario and not v.get("afecta_inventario"):
            continue
        seleccion.append((origen, v))

    total = len(reporte["vulnerabilidades"]) + (len(linea_base) if incluir_base else 0)
    st.caption(f"Mostrando {len(seleccion)} de {total} vulnerabilidades. "
               "El estado del plazo se calcula con la fecha de hoy.")
    if not seleccion:
        sin_datos("Ninguna vulnerabilidad coincide con los filtros.", "Ajuste la búsqueda o los filtros.")
        return
    st.dataframe(filas_tabla(seleccion), hide_index=True)

    # Ficha de detalle de una vulnerabilidad
    opciones = {f"{v.get('cve_id')} · {v.get('fabricante')} {v.get('producto')}": v for _, v in seleccion}
    elegida = st.selectbox("Ver detalle de", list(opciones))
    v = opciones[elegida]
    with st.container(border=True):
        st.markdown(f"#### {v.get('cve_id')} · {v.get('nombre') or ''}")
        d1, d2, d3, d4 = st.columns(4)
        d1.metric("Criticidad", texto_criticidad(v))
        d2.metric("Ransomware", "Sí" if v.get("uso_ransomware") else "No reportado")
        d3.metric("Fecha límite", v.get("fecha_limite") or "—", texto_plazo(v), delta_color="off")
        d4.metric("Prioridad interna", v.get("prioridad_interna") or "—")
        descripcion = v.get("descripcion_nvd") or v.get("descripcion_cisa") or "Sin descripción disponible."
        idioma = v.get("idioma_descripcion_nvd") if v.get("descripcion_nvd") else "en"
        st.markdown(f"**Descripción{' (en inglés)' if idioma != 'es' else ''}:** {descripcion}")
        if (v.get("cvss") or {}).get("vector"):
            st.markdown(f"**Vector CVSS v{v['cvss'].get('version')}:** `{v['cvss']['vector']}`")
        st.markdown(f"**Acción requerida (CISA, en inglés):** {v.get('accion_requerida') or 'No indicada'}")
        for activo in v.get("activos_afectados") or []:
            st.markdown(f"**Activo afectado:** {activo['id']} · {activo['fabricante']} {activo['producto']} "
                        f"({activo['criticidad']}) · _coincidencia: {activo.get('motivo', '')}_")
        referencias = v.get("referencias") or []
        if referencias:
            st.markdown("**Referencias:**\n" + "\n".join(f"- <{r['url']}>" for r in referencias[:5]))
        if v.get("nvd_error"):
            st.caption(f"Datos de NVD no disponibles: {v['nvd_error']}")


def pagina_inventario(contexto):
    """Activos del inventario (privado si existe; si no, el de ejemplo). Solo lectura."""
    encabezado("Inventario tecnológico", f"Activos vigilados, leídos de {NOMBRE_INVENTARIO} (solo lectura).")
    if not contexto["inventario"]:
        st.error(contexto["error_inventario"] or "No se pudo leer el inventario.")
        sin_datos("Inventario no disponible.", f"Revise que exista {NOMBRE_INVENTARIO} con la lista «activos».")
        return
    activos = contexto["inventario"]["activos"]
    if not activos:
        sin_datos("El inventario no tiene activos.", f"Añada activos en {NOMBRE_INVENTARIO}.")
        return

    columnas = st.columns(4, gap="medium")
    for columna, (nivel, color) in zip(columnas, CRITICIDADES_ACTIVO.items()):
        with columna:
            tarjeta(f"Criticidad {nivel.capitalize()}",
                    sum(1 for a in activos if normalizar(a.get("criticidad")) == nivel), "activos", color)
    st.write("")

    # Vulnerabilidades asociadas a cada activo en el análisis seleccionado
    analisis = vulnerabilidades_de(contexto["reporte"], incluir_linea_base=False)
    base = [x for x in vulnerabilidades_de(contexto["reporte"], True) if x[0] == "Línea base"]

    def contar(lista, id_activo):
        return sum(1 for _, v in lista if any(a.get("id") == id_activo for a in v.get("activos_afectados") or []))

    filas = []
    for a in activos:
        fila = {
            "ID": a.get("id", ""),
            "Fabricante": a.get("fabricante", ""),
            "Producto": a.get("producto", ""),
            "Versión": a.get("version", ""),
            "Categoría": a.get("categoria", ""),
            "Criticidad": a.get("criticidad", ""),
        }
        if contexto["reporte"]:
            fila["Vulnerabilidades (análisis)"] = contar(analisis, a.get("id"))
            if base:
                fila["Vulnerabilidades (línea base)"] = contar(base, a.get("id"))
        filas.append(fila)
    st.dataframe(filas, hide_index=True)

    sin_version = [a.get("id") for a in activos if str(a.get("version", "")).upper() in ("", "POR_DEFINIR")]
    if sin_version:
        st.warning(f"{len(sin_version)} activo(s) sin versión definida ({', '.join(sin_version)}). "
                   "El cruce se hace por fabricante y producto: sin versión no se puede confirmar si la "
                   "versión instalada está afectada.")
    if not contexto["reporte"]:
        st.info("Ejecute un análisis para ver cuántas vulnerabilidades afectan a cada activo.")
    st.caption(("Para modificar los activos, edite config/inventario.privado.json (no se sube al repositorio). "
                if configuracion.es_privado(RAIZ) else
                "Está viendo el inventario de EJEMPLO. Para usar sus activos reales: "
                "cp config/inventario.ejemplo.json config/inventario.privado.json y edítelo (no se sube). ")
               + "El dashboard no lo modifica.")


def pagina_riesgos(contexto):
    """Matriz de riesgo (criticidad del activo × severidad) y prioridades de corrección."""
    encabezado("Análisis de riesgos",
               "Cruce entre la criticidad de los activos y la severidad de las vulnerabilidades que los afectan.")
    reporte = contexto["reporte"]
    if not reporte:
        aviso_sin_reporte(contexto)
        return

    linea_base = reporte.get("linea_base") or []
    incluir_base = bool(linea_base) and st.toggle(
        f"Incluir línea base histórica ({len(linea_base)} CVE)", value=True,
        help="Vulnerabilidades del catálogo que ya afectaban al inventario en la primera ejecución.")
    afectan = [(o, v) for o, v in vulnerabilidades_de(reporte, incluir_base) if v.get("afecta_inventario")]
    if not afectan:
        sin_datos("Ninguna vulnerabilidad afecta al inventario en este análisis.",
                  "No hay riesgo que priorizar con los datos actuales.")
        return

    # Matriz: filas = criticidad del activo principal, columnas = severidad CVSS
    columnas_sev = list(SEVERIDADES) + [None]
    pesos_sev = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, None: 0}
    pesos_activo = {"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BAJA": 1}
    cabecera = "".join(f"<th>{esc(SEVERIDADES[s][0] if s else 'Sin CVSS')}</th>" for s in columnas_sev)
    filas_html = []
    for nivel in CRITICIDADES_ACTIVO:
        celdas = []
        for sev in columnas_sev:
            n = sum(1 for _, v in afectan
                    if normalizar(activo_principal(v)["criticidad"]) == nivel and severidad(v) == sev)
            riesgo = pesos_activo[nivel] + pesos_sev[sev]
            color = (COLOR["rojo"] if riesgo >= 7 else COLOR["naranja"] if riesgo >= 5
                     else COLOR["amarillo"] if riesgo >= 3 else COLOR["verde"])
            estilo = (f"background:{color}2b;color:{color};border-color:{color}66" if n
                      else f"color:{COLOR['gris']}")
            celdas.append(f'<td style="{estilo}">{n}</td>')
        filas_html.append(f'<tr><td class="etq">Activo {nivel.capitalize()}</td>{"".join(celdas)}</tr>')

    izquierda, derecha = st.columns([3, 2], gap="medium")
    with izquierda:
        mostrar_html(f'<div class="ia-panel"><h4>Matriz de riesgo · vulnerabilidades por activo y severidad</h4>'
             f'<table class="ia-matriz"><tr><th></th>{cabecera}</tr>{"".join(filas_html)}</table></div>')
        if incluir_base:
            st.caption("La línea base no se consultó en NVD, por eso esas vulnerabilidades aparecen «Sin CVSS».")
    with derecha:
        plazos = [dias_hasta(v.get("fecha_limite")) for _, v in afectan]
        barras("Fecha límite de corrección (a hoy)", [
            ("Vencidas", sum(1 for d in plazos if d is not None and d < 0), COLOR["rojo"]),
            (f"≤ {DIAS_PLAZO_PROXIMO} días", sum(1 for d in plazos if d is not None and 0 <= d <= DIAS_PLAZO_PROXIMO),
             COLOR["naranja"]),
            (f"> {DIAS_PLAZO_PROXIMO} días", sum(1 for d in plazos if d is not None and d > DIAS_PLAZO_PROXIMO),
             COLOR["verde"]),
            ("Sin fecha", sum(1 for d in plazos if d is None), COLOR["gris"]),
        ])

    st.markdown("##### Prioridades de corrección")
    st.caption("Orden de modules/analyzer.py: criticidad del activo, CVSS y fecha límite. "
               "Primero las del análisis del día y después las de la línea base.")
    filas = []
    for posicion, (origen, v) in enumerate(afectan, 1):
        activo = activo_principal(v)
        filas.append({
            "#": posicion,
            "CVE": v.get("cve_id"),
            "Activo": f"{activo['id']} · {activo['producto']}",
            "Criticidad del activo": activo["criticidad"],
            "Criticidad": texto_criticidad(v),
            "Ransomware": "🔴 Sí" if v.get("uso_ransomware") else "No reportado",
            "Fecha límite de corrección": v.get("fecha_limite") or "",
            "Estado del plazo": texto_plazo(v),
            "Origen": origen,
        })
    st.dataframe(filas, hide_index=True)


def pagina_ransomware(contexto):
    """Vulnerabilidades vinculadas a ransomware y panorama de malware (abuse.ch)."""
    encabezado("Ransomware", "Vulnerabilidades con uso confirmado en campañas de ransomware según CISA.")
    reporte = contexto["reporte"]
    if not reporte:
        aviso_sin_reporte(contexto)
        return

    vulns = reporte["vulnerabilidades"]
    linea_base = reporte.get("linea_base") or []
    del_dia = [v for v in vulns if v.get("uso_ransomware")]
    columnas = st.columns(3, gap="medium")
    with columnas[0]:
        tarjeta("Ransomware · análisis del día", len(del_dia), f"de {len(vulns)} vulnerabilidades", COLOR["violeta"])
    with columnas[1]:
        tarjeta("Ransomware en inventario", sum(1 for v in del_dia if v.get("afecta_inventario")),
                "afectan a nuestros activos", COLOR["rojo"])
    with columnas[2]:
        if linea_base:
            tarjeta("Ransomware · línea base", sum(1 for v in linea_base if v.get("uso_ransomware")),
                    f"de {len(linea_base)} históricas en inventario", COLOR["naranja"])
        else:
            tarjeta("Ransomware · línea base", "—", "Solo en la primera ejecución", COLOR["naranja"])
    st.write("")

    incluir_base = bool(linea_base) and st.toggle("Incluir línea base histórica", value=False)
    lista = [(o, v) for o, v in vulnerabilidades_de(reporte, incluir_base) if v.get("uso_ransomware")]
    if lista:
        st.dataframe(filas_tabla(lista), hide_index=True)
    else:
        sin_datos("Ninguna vulnerabilidad del análisis está vinculada a ransomware.",
                  "CISA no ha confirmado uso en campañas de ransomware para estas vulnerabilidades.")

    st.markdown("##### 🦠 Panorama de malware · abuse.ch ThreatFox")
    malware = reporte.get("malware") or {}
    familias = malware.get("familias") or []
    if malware.get("estado") != "ok":
        sin_datos("Sección de malware no disponible en este análisis.",
                  (malware.get("mensaje") or "Sin datos.").rstrip(".")
                  + f". Defina {abusech.VARIABLE_AUTH_KEY} (Auth-Key gratuito de https://auth.abuse.ch/) "
                    "y vuelva a ejecutar el análisis.")
    elif not familias:
        sin_datos("ThreatFox no reportó familias de malware en el periodo.", "")
    else:
        st.dataframe([{
            "Familia": f["familia"],
            "Indicadores (IOC)": f["cantidad_indicadores"],
            "Categoría": f["categoria"],
            "Tipo de amenaza principal": f["tipo_amenaza_principal"],
            "Última vez vista": f["ultima_vista"],
            "Malpedia": f.get("malpedia") or "",
        } for f in familias], hide_index=True)


# --------------------------------------------------------------------------
# Foros y menciones (monitoreo OSINT de fuentes abiertas)
# --------------------------------------------------------------------------

def cargar_menciones():
    """Almacén de menciones OSINT (database/menciones.json) o None si no existe."""
    if not RUTA_MENCIONES.exists():
        return None
    try:
        datos = _leer_json_cacheado(str(RUTA_MENCIONES), RUTA_MENCIONES.stat().st_mtime)
    except (OSError, ValueError):
        return None
    return datos if isinstance(datos, dict) and isinstance(datos.get("menciones"), list) else None


def _plegar(texto):
    """Minúsculas sin tildes conservando la longitud (un carácter por carácter)."""
    return "".join((unicodedata.normalize("NFD", c)[0].lower()[:1] or c) for c in str(texto))


def resaltar(texto, terminos):
    """Escapa el texto y marca con <mark> las palabras clave (palabra completa, sin tildes)."""
    texto = str(texto or "")
    validos = sorted({_plegar(t.strip()) for t in terminos or [] if len(str(t).strip()) >= 2}, key=len, reverse=True)
    if not validos:
        return esc(texto)
    patron = re.compile(r"(?<!\w)(" + "|".join(re.escape(t) for t in validos) + r")(?!\w)")
    salida, inicio = [], 0
    for m in patron.finditer(_plegar(texto)):
        salida.append(esc(texto[inicio:m.start()]))
        salida.append(f"<mark>{esc(texto[m.start():m.end()])}</mark>")
        inicio = m.end()
    salida.append(esc(texto[inicio:]))
    return "".join(salida)


def filtrar_menciones(menciones, fuente="Todas", solo_ransomware=False, solo_latam=False,
                      solo_inventario=False, texto=""):
    """Aplica los filtros de la sección Foros y menciones."""
    buscado = _plegar(texto.strip())
    resultado = []
    for m in menciones:
        if fuente != "Todas" and m.get("fuente") != fuente:
            continue
        if solo_ransomware and not m.get("es_ransomware"):
            continue
        if solo_latam and not m.get("region_latam"):
            continue
        if solo_inventario and not m.get("activos_relacionados"):
            continue
        if buscado:
            campos = " ".join(str(x) for x in [m.get("titulo"), m.get("resumen"), m.get("grupo"), m.get("victima"),
                                               m.get("sector"), m.get("pais"), *(m.get("cves") or []),
                                               *(m.get("tecnologias") or []), *(m.get("palabras_clave") or [])] if x)
            if buscado not in _plegar(campos):
                continue
        resultado.append(m)
    return resultado


def pagina_menciones(contexto):
    """Menciones de ataques en medios, comunidad y fuentes abiertas, cruzadas con KEV e inventario."""
    encabezado("Foros y menciones",
               "Monitoreo OSINT de fuentes abiertas: medios, comunidad (Reddit) y reclamos de ransomware.")
    almacen = cargar_menciones()
    if not almacen:
        sin_datos("Todavía no hay menciones guardadas.",
                  "Se generan con el boletín diario (python3 main.py). En modo simulación no se guardan.")
        return
    menciones = almacen["menciones"]

    # Estado de cada fuente en la última ejecución
    chips = []
    for f in almacen.get("estado_fuentes") or []:
        ok = f.get("estado") == "ok"
        color = COLOR["verde"] if ok else COLOR["rojo"]
        detalle = f"{f.get('menciones', 0)} menciones" if ok else f.get("mensaje", "")
        chips.append(f'<span title="{esc(detalle)}">{pastilla(f"{f.get("nombre")} · {f.get("menciones") if ok else "no disponible"}", color)}</span>')
    if chips:
        mostrar_html('<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">' + " ".join(chips) + "</div>")
        fallidas = [f for f in almacen["estado_fuentes"] if f.get("estado") != "ok"]
        if fallidas:
            with st.expander(f"⚠️ {len(fallidas)} fuente(s) no disponibles en la última ejecución"):
                for f in fallidas:
                    st.markdown(f"- **{f.get('nombre')}**: {f.get('mensaje')}")

    columnas = st.columns(4, gap="medium")
    with columnas[0]:
        tarjeta("Menciones", len(menciones), f"últimos {almacen.get('dias_retencion', 14)} días", COLOR["cian"])
    with columnas[1]:
        tarjeta("Relacionadas con inventario", sum(1 for m in menciones if m.get("activos_relacionados")),
                "mencionan tecnologías propias", COLOR["rojo"])
    with columnas[2]:
        tarjeta("Relacionadas con KEV", sum(1 for m in menciones if m.get("cves_kev")),
                "citan CVE del catálogo CISA", COLOR["naranja"])
    with columnas[3]:
        tarjeta("Colombia / Latam", sum(1 for m in menciones if m.get("region_latam")),
                f"{sum(1 for m in menciones if m.get('es_ransomware'))} sobre ransomware", COLOR["violeta"])
    st.write("")

    # Filtros
    fila = st.columns([3, 2], gap="medium")
    texto = fila[0].text_input("Buscar", placeholder="Título, grupo, víctima, CVE o tecnología")
    fuentes = sorted({m.get("fuente") for m in menciones if m.get("fuente")}, key=str.lower)
    fuente = fila[1].selectbox("Fuente", ["Todas", *fuentes])
    fila = st.columns(3)
    solo_ransomware = fila[0].toggle("Solo ransomware")
    solo_latam = fila[1].toggle("Solo Colombia/Latam")
    solo_inventario = fila[2].toggle("Solo relacionados con inventario")
    filtradas = filtrar_menciones(menciones, fuente, solo_ransomware, solo_latam, solo_inventario, texto)
    st.caption(f"{len(filtradas)} de {len(menciones)} menciones · actualizado "
               f"{fecha_corta(almacen.get('actualizado'))} {str(almacen.get('actualizado', ''))[11:16]} UTC")
    if not filtradas:
        sin_datos("Ninguna mención coincide con los filtros.", "")
        return

    # Coincidencias resaltadas (palabras clave de config/palabras_clave.json)
    destacadas = [m for m in filtradas if m.get("palabras_clave") or m.get("activos_relacionados") or m.get("cves_kev")]
    if destacadas:
        st.markdown(f"##### 🔎 Coincidencias con palabras clave, inventario o KEV ({len(destacadas)})")
        bloques = []
        for m in destacadas[:25]:
            enlace = m.get("enlace") or ""
            titulo = resaltar(m.get("titulo"), m.get("palabras_clave"))
            if enlace.startswith(("https://", "http://")):
                titulo = f'<a href="{esc(enlace)}" target="_blank" rel="noopener noreferrer" style="color:{COLOR["texto"]}">{titulo}</a>'
            etiquetas = " ".join(pastilla(e, COLOR["rojo"] if "inventario" in e else COLOR["cian"] if "KEV" in e
                                          else COLOR["amarillo"]) for e in m.get("etiquetas") or [])
            extra = " · ".join(x for x in [m.get("grupo"), m.get("victima"), m.get("pais"), m.get("sector")] if x)
            bloques.append(
                f'<div class="ia-panel ia-mencion">'
                f'<div class="ia-mencion-meta">{esc(fecha_corta(m.get("fecha")))} · {esc(m.get("fuente"))}'
                f'{" · " + esc(extra) if extra else ""}</div>'
                f'<div style="font-weight:600;margin:4px 0">{titulo}</div>'
                f'<div class="ia-mencion-resumen">{resaltar(m.get("resumen"), m.get("palabras_clave"))}</div>'
                f'<div style="margin-top:6px">{etiquetas}</div></div>')
        mostrar_html("".join(bloques))

    st.markdown("##### 📋 Todas las menciones filtradas")
    st.dataframe([{
        "Fecha": str(m.get("fecha", ""))[:16].replace("T", " "),
        "Fuente": m.get("fuente", ""),
        "Título": m.get("titulo", ""),
        "Grupo": m.get("grupo", ""),
        "Víctima": m.get("victima", ""),
        "País": m.get("pais", ""),
        "Sector": m.get("sector", ""),
        "CVE": ", ".join(m.get("cves") or []),
        "Tecnologías": ", ".join(m.get("tecnologias") or []),
        "Etiquetas": ", ".join(m.get("etiquetas") or []),
        "Activos": ", ".join(m.get("activos_relacionados") or []),
        "Enlace": m.get("enlace", ""),
    } for m in filtradas], hide_index=True,
        column_config={"Enlace": st.column_config.LinkColumn("Enlace", display_text="Abrir")})
    st.caption("ℹ️ Reddit y ransomware.live están **sin verificar**: ransomware.live recopila reclamos publicados "
               "por los propios atacantes. Edite las palabras clave en config/palabras_clave.json.")


# --------------------------------------------------------------------------
# Fuentes y licencias (registro fuentes_datasets.yaml)
# --------------------------------------------------------------------------

def pagina_licencias(contexto):
    """Registro de datasets evaluados, su licencia, estado y atribuciones."""
    encabezado("Fuentes y licencias",
               "Datasets de Kaggle, Hugging Face y GitHub evaluados con regla estricta de licencias.")
    try:
        registro = licencias.exportar(licencias.cargar())
    except licencias.ErrorRegistro as error:
        sin_datos("No se pudo leer fuentes_datasets.yaml.", str(error))
        return
    resumen = registro["resumen"]
    estados = resumen["por_estado"]
    columnas = st.columns(4, gap="medium")
    with columnas[0]:
        tarjeta("Datasets evaluados", resumen["total"], " · ".join(f"{k}: {v}" for k, v in resumen["por_plataforma"].items()),
                COLOR["cian"])
    with columnas[1]:
        tarjeta("Aprobados", estados["Aprobada"], "licencia permitida y verificada", COLOR["verde"])
    with columnas[2]:
        tarjeta("Pendientes", estados["Pendiente"], "falta verificar origen o licencia", COLOR["amarillo"])
    with columnas[3]:
        tarjeta("Rechazados", estados["Rechazada"], "licencia no permitida o no verificable", COLOR["rojo"])
    st.write("")
    if registro["validacion"]:
        st.error("La validación de licencias falló:\n\n" + "\n".join(f"- {e}" for e in registro["validacion"]))
    else:
        st.success("Validación correcta: ninguna fuente Aprobada tiene una licencia no permitida. "
                   f"Integradas en el boletín diario: {', '.join(resumen['integradas']) or 'ninguna'}.")

    st.markdown("##### 📜 Atribuciones")
    vivas = [f for f in registro["fuentes_en_vivo"] if f.get("atribucion")]
    aprobadas = [d for d in registro["datasets"] if d["estado"] == "Aprobada" and d.get("texto_atribucion")]
    mostrar_html('<div class="ia-panel"><ul style="margin:0;padding-left:18px;line-height:1.7">' + "".join(
        f'<li><b>{esc(x.get("nombre"))}</b>: <span style="color:{COLOR["tenue"]}">'
        f'{esc(x.get("atribucion") or x.get("texto_atribucion"))}</span></li>' for x in vivas + aprobadas) + "</ul></div>")

    st.markdown("##### 🗂️ Datasets evaluados")
    fila = st.columns(2)
    plataformas = sorted({d["plataforma"] for d in registro["datasets"]})
    plataforma = fila[0].selectbox("Plataforma", ["Todas", *plataformas])
    estado = fila[1].selectbox("Estado", ["Todos", "Aprobada", "Pendiente", "Rechazada"])
    integracion = {"automatica": "Boletín diario", "en_vivo": "En vivo (API oficial)",
                   "candidato_entrenamiento": "Candidato (entrenamiento)", "ninguna": "—"}
    st.dataframe([{
        "Fuente": d["nombre"],
        "Plataforma": d["plataforma"],
        "Tipo de dato": d["tipo_dato"],
        "Licencia": d["licencia"],
        "SPDX": d["licencia_spdx"],
        "Uso comercial": d["uso_comercial"],
        "Atribución": d["exige_atribucion"],
        "Estado": d["estado"],
        "Integración": integracion.get(d["integracion"], d["integracion"]),
        "Verificada": d["fecha_verificacion"],
        "Notas": d.get("notas", ""),
        "URL": d["url"],
        "URL licencia": d["url_licencia"],
    } for d in registro["datasets"]
        if plataforma in ("Todas", d["plataforma"]) and estado in ("Todos", d["estado"])], hide_index=True,
        column_config={"URL": st.column_config.LinkColumn("URL", display_text="Abrir"),
                       "URL licencia": st.column_config.LinkColumn("URL licencia", display_text="Licencia")})
    st.caption("ℹ️ Solo se aprueban MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0 y CC-BY-4.0 (con atribución). "
               "Edite fuentes_datasets.yaml y valide con: python3 -m modules.licencias --verificar-en-linea")


def pagina_boletines(contexto):
    """Boletines diarios generados por modules/reporter.py."""
    encabezado("Boletines diarios", "Boletines en español generados en reports/ por el flujo diario.")
    boletines = listar_boletines()
    if not boletines:
        sin_datos("Todavía no hay boletines.",
                  "Se generan al ejecutar el análisis (botón del menú lateral o `python3 main.py`).")
        return
    opciones = {b["etiqueta"]: b for b in boletines}
    elegido = opciones[st.selectbox(f"Boletín ({len(boletines)} disponibles)", list(opciones))]
    try:
        contenido = elegido["ruta"].read_text(encoding="utf-8")
    except OSError as error:
        st.error(f"No se pudo leer {elegido['ruta'].name}: {error}")
        return
    st.download_button("⬇️ Descargar boletín (.md)", contenido.encode("utf-8"),
                       file_name=elegido["ruta"].name, mime="text/markdown")
    with st.container(border=True):
        st.markdown(contenido)


def pagina_exportaciones(contexto):
    """Descarga de datos reales del análisis seleccionado."""
    encabezado("Exportaciones", "Descarga de los datos del análisis seleccionado en distintos formatos.")
    reporte, info = contexto["reporte"], contexto["info_reporte"]

    if not reporte:
        aviso_sin_reporte(contexto)
    else:
        fecha = reporte.get("metadatos", {}).get("fecha", "sin-fecha")
        linea_base = reporte.get("linea_base") or []
        filas = filas_tabla(vulnerabilidades_de(reporte, False))
        filas_completas = filas_tabla(vulnerabilidades_de(reporte, True))

        c1, c2 = st.columns(2, gap="medium")
        with c1, st.container(border=True):
            st.markdown("**📄 Datos estructurados (JSON)**")
            st.caption("Archivo original de modules/reporter.py, listo para un catálogo de incidentes.")
            st.download_button("⬇️ Descargar JSON", info["ruta_json"].read_bytes(),
                               file_name=info["ruta_json"].name, mime="application/json")
        with c2, st.container(border=True):
            st.markdown("**📊 Tabla de vulnerabilidades (CSV)**")
            st.caption(f"{len(filas)} vulnerabilidades del análisis"
                       + (f"; {len(filas_completas)} con la línea base." if linea_base else "."))
            st.download_button("⬇️ Descargar CSV", generar_csv(filas),
                               file_name=f"vulnerabilidades_{fecha}.csv", mime="text/csv", disabled=not filas)
            if linea_base:
                st.download_button("⬇️ CSV con línea base", generar_csv(filas_completas),
                                   file_name=f"vulnerabilidades_{fecha}_con_linea_base.csv", mime="text/csv")

        c3, c4 = st.columns(2, gap="medium")
        with c3, st.container(border=True):
            st.markdown("**💾 Guardar CSV en exports/**")
            st.caption("Guarda una copia en la carpeta exports/ del proyecto.")
            if st.button("Guardar en exports/", disabled=not filas):
                CARPETA_EXPORTACIONES.mkdir(exist_ok=True)
                destino = CARPETA_EXPORTACIONES / f"vulnerabilidades_{fecha}_{datetime.now():%H%M%S}.csv"
                destino.write_bytes(generar_csv(filas_completas))
                st.success(f"Guardado: exports/{destino.name} ({len(filas_completas)} filas)")
        with c4, st.container(border=True):
            st.markdown("**🖥️ Inventario (JSON)**")
            st.caption(f"Copia de {NOMBRE_INVENTARIO}. El archivo original no se modifica.")
            if RUTA_INVENTARIO.exists():
                st.download_button("⬇️ Descargar inventario", RUTA_INVENTARIO.read_bytes(),
                                   file_name="inventario.json", mime="application/json")
            else:
                st.caption(f"No existe {NOMBRE_INVENTARIO}.")

    st.caption("Los boletines en Markdown se descargan desde «Boletines diarios». En GitHub Actions, "
               "cada ejecución diaria también publica los reportes como artifact.")


# ---------------------------------------------------------------------------
# Menú lateral y aplicación
# ---------------------------------------------------------------------------

def barra_lateral(reportes):
    """Menú, selector de análisis y botón de ejecución. Devuelve la sección elegida."""
    with st.sidebar:
        mostrar_html('<div style="padding:4px 0 14px 0"><div class="ia-marca" style="font-size:1.05rem">'
             '🛡️ INVESTIGADOR DE <b>AMENAZAS</b></div>'
             '<div class="ia-sub">Ciberinteligencia · SOC</div></div>')
        if configuracion.es_privado(RAIZ):
            st.caption("🔒 Modo privado: inventario real (config/inventario.privado.json). "
                       "Reportes en reports_privados/, que no se suben.")
        else:
            st.caption("🧪 Modo público: inventario de ejemplo (config/inventario.ejemplo.json).")

        seccion = st.radio("Navegación", list(SECCIONES), key="seccion",
                           format_func=lambda s: f"{SECCIONES[s]}  {s}", label_visibility="collapsed")
        st.divider()

        # Selector del análisis a visualizar
        if reportes:
            nombres = [r["ruta_json"].name for r in reportes]
            pendiente = st.session_state.pop("reporte_pendiente", None)
            if pendiente in nombres:
                st.session_state["reporte"] = pendiente
            if st.session_state.get("reporte") not in nombres:
                st.session_state.pop("reporte", None)
            etiquetas = {r["ruta_json"].name: r["etiqueta"] for r in reportes}
            st.selectbox("Análisis a visualizar", nombres, key="reporte", format_func=etiquetas.get)
        else:
            st.caption("📂 Sin análisis guardados en reports/.")

        # Ejecución real del flujo diario
        st.markdown("**Ejecutar análisis**")
        simulacion = st.checkbox(
            "Modo simulación", value=True,
            help="Genera boletín y datos sin actualizar el historial database/estado_procesados.json.")
        st.caption("Flujo real: CISA KEV → NVD → inventario → boletín. "
                   "Puede tardar unos 6 s por cada CVE nuevo.")
        if st.button("▶  Ejecutar análisis", type="primary"):
            with st.spinner("Ejecutando el análisis..."):
                resultado = ejecutar_analisis(simulacion)
            st.session_state["ultimo_analisis"] = resultado
            if resultado["ok"]:
                st.session_state["reporte_pendiente"] = resultado["archivo_datos"]
                _leer_json_cacheado.clear()
                st.rerun()

        resultado = st.session_state.get("ultimo_analisis")
        if resultado:
            aviso = st.success if resultado["ok"] else st.error
            aviso(f"{resultado['mensaje']} ({resultado['duracion']:.0f} s, {resultado['hora']})")
            if resultado.get("registro"):
                with st.expander("Registro de ejecución"):
                    st.code(resultado["registro"], language=None)

        st.divider()
        historial = cargar_historial()
        if historial:
            st.caption(f"🗂️ Historial: {historial['total']} CVE registrados · "
                       f"actualizado {fecha_corta(historial['actualizado'])} {historial['actualizado'][11:16]}")
        else:
            st.caption("🗂️ Historial: aún no existe (la próxima ejecución será la primera).")
    return seccion


PAGINAS = {
    "Panel principal": pagina_panel,
    "Vulnerabilidades": pagina_vulnerabilidades,
    "Inventario tecnológico": pagina_inventario,
    "Análisis de riesgos": pagina_riesgos,
    "Ransomware": pagina_ransomware,
    "Foros y menciones": pagina_menciones,
    "Fuentes y licencias": pagina_licencias,
    "Boletines diarios": pagina_boletines,
    "Exportaciones": pagina_exportaciones,
}


def main():
    """Punto de entrada de la aplicación Streamlit."""
    st.set_page_config(page_title="Investigador de Amenazas", page_icon="🛡️",
                       layout="wide", initial_sidebar_state="expanded")
    aplicar_estilos()

    reportes = listar_reportes()
    seccion = barra_lateral(reportes)

    # Datos del análisis seleccionado (o del más reciente)
    info_reporte = None
    if reportes:
        elegido = st.session_state.get("reporte")
        info_reporte = next((r for r in reportes if r["ruta_json"].name == elegido), reportes[0])
    reporte, error_reporte = cargar_reporte(info_reporte["ruta_json"]) if info_reporte else (None, None)
    inventario, error_inventario = cargar_inventario()

    contexto = {
        "reporte": reporte,
        "info_reporte": info_reporte if reporte else None,
        "error_reporte": error_reporte,
        "inventario": inventario,
        "error_inventario": error_inventario,
    }
    barra_superior(contexto)
    PAGINAS[seccion](contexto)


if __name__ == "__main__":
    main()
