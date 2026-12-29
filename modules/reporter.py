"""
Generador de reportes del Investigador de Amenazas.

A partir del resultado del análisis diario (ver main.py) genera:
    - boletin_AAAA-MM-DD.md: boletín en español, en Markdown, para personas.
    - datos_amenazas_AAAA-MM-DD.json: datos estructurados para otros sistemas
      (por ejemplo, un futuro catálogo de incidentes).

El "contexto" que reciben las funciones es un diccionario con:
    fecha (date), generado (datetime), organizacion (str),
    primera_ejecucion (bool), simulacion (bool),
    total_catalogo (int), nuevas_detectadas (int),
    vulnerabilidades (list[dict]): analizadas y ordenadas (modules/analyzer.py),
    malware (dict): {"estado": "ok" | "omitido" | "error", "mensaje": str,
                     "dias": int, "familias": list[dict]} (modules/abusech.py),
    linea_base (list[dict] | None): en la primera ejecución, las
        vulnerabilidades históricas del catálogo que afectan al inventario,
    avisos (list[str]): incidencias de la ejecución.

Solo usa la biblioteca estándar de Python.
"""

import json
from pathlib import Path

# Versión del formato del JSON; aumentarla si cambia su estructura
VERSION_ESQUEMA = "1.1"  # 1.1: añade el bloque "osint"

# Carpeta de salida por defecto (reports/ en la raíz del proyecto)
CARPETA_REPORTES = Path(__file__).resolve().parent.parent / "reports"

# Plazo (en días) a partir del cual una fecha límite se destaca como próxima
DIAS_PLAZO_PROXIMO = 7

# Referencias por vulnerabilidad que se muestran en el boletín
MAX_REFERENCIAS_BOLETIN = 3

MESES = (
    "enero", "febrero", "marzo", "abril", "mayo", "junio", "julio",
    "agosto", "septiembre", "octubre", "noviembre", "diciembre",
)

# Severidad CVSS: emoji y nombre en español
SEVERIDADES = {
    "CRITICAL": ("🔴", "Crítica"),
    "HIGH": ("🟠", "Alta"),
    "MEDIUM": ("🟡", "Media"),
    "LOW": ("🟢", "Baja"),
}


# ---------------------------------------------------------------------------
# Utilidades de formato
# ---------------------------------------------------------------------------

def _fecha_larga(fecha):
    """Fecha en español, ej. '17 de diciembre de 2026'."""
    return f"{fecha.day} de {MESES[fecha.month - 1]} de {fecha.year}"


def _celda(texto, maximo=None):
    """Prepara un texto para una celda de tabla Markdown (sin saltos ni '|')."""
    texto = " ".join(str(texto or "").split()).replace("|", "\\|")
    if maximo and len(texto) > maximo:
        texto = texto[: maximo - 1].rstrip() + "…"
    return texto


def _plural(cantidad, singular, plural):
    """Devuelve 'cantidad palabra' con la palabra en singular o plural."""
    return f"{cantidad} {singular if cantidad == 1 else plural}"


def _nvd(vulnerabilidad):
    """Datos de NVD de la vulnerabilidad (diccionario vacío si no hay)."""
    return vulnerabilidad.get("nvd") or {}


def _cvss(vulnerabilidad):
    """Puntuación CVSS de la vulnerabilidad, o None."""
    return _nvd(vulnerabilidad).get("cvss_puntuacion")


def _badge_cvss(vulnerabilidad):
    """Indicador de CVSS, ej. '🔴 9.8 Crítica'."""
    datos = _nvd(vulnerabilidad)
    puntuacion = datos.get("cvss_puntuacion")
    if puntuacion is None:
        return "⚪ Sin CVSS"
    emoji, nivel = SEVERIDADES.get(str(datos.get("cvss_severidad")).upper(), ("⚪", "—"))
    return f"{emoji} {puntuacion} {nivel}"


def _badge_ransomware(vulnerabilidad):
    """Indicador de uso en ransomware."""
    return "🔴 **Ransomware**" if vulnerabilidad.get("uso_ransomware") else "No reportado"


def _badge_plazo(vulnerabilidad):
    """Fecha límite destacada según lo cerca que esté (o si ya venció)."""
    fecha = vulnerabilidad.get("dueDate") or ""
    dias = vulnerabilidad.get("dias_restantes")
    if dias is None:
        return "Sin fecha límite"
    estado = vulnerabilidad.get("estado_fecha_limite", "")
    if dias < 0:
        return f"⛔ **{fecha}** ({estado.lower()})"
    if dias <= DIAS_PLAZO_PROXIMO:
        return f"⚠️ **{fecha}** ({estado.lower()})"
    return f"{fecha} ({estado.lower()})"


def _badge_poc(vulnerabilidad):
    """Conteo de PoC públicos (PoC-in-GitHub) o "—" si no se consultó."""
    poc = vulnerabilidad.get("poc_publicos")
    if not poc:
        return "—"
    return f"⚠️ {poc['cantidad']}" if poc.get("cantidad") else "0"


def _descripcion(vulnerabilidad, maximo=None):
    """
    Descripción preferida: la de NVD (en español si existe) o, si no hay,
    la descripción corta de CISA. Indica cuándo está en inglés. Si se da
    `maximo`, recorta el texto sin perder esa indicación.
    """
    datos = _nvd(vulnerabilidad)
    if datos.get("descripcion"):
        texto = datos["descripcion"]
        nota = "" if datos.get("idioma_descripcion") == "es" else " _(en inglés)_"
    else:
        texto = vulnerabilidad.get("shortDescription") or "Sin descripción disponible."
        nota = " _(en inglés, fuente CISA)_"
    return _celda(texto, maximo) + nota


def _nombre_producto(vulnerabilidad):
    """'Fabricante Producto', ej. 'Fortinet FortiOS'."""
    return f"{vulnerabilidad.get('vendorProject', '')} {vulnerabilidad.get('product', '')}".strip()


def _es_urgente(vulnerabilidad):
    """True si la fecha límite ya venció o vence en los próximos 7 días."""
    dias = vulnerabilidad.get("dias_restantes")
    return dias is not None and dias <= DIAS_PLAZO_PROXIMO


# ---------------------------------------------------------------------------
# Boletín en Markdown
# ---------------------------------------------------------------------------

def _seccion_resumen(contexto, en_inventario, otras):
    """Resumen ejecutivo: un párrafo redactado y una tabla de indicadores."""
    vulns = contexto["vulnerabilidades"]
    total = len(vulns)
    ransomware = [v for v in vulns if v.get("uso_ransomware")]
    urgentes = [v for v in vulns if _es_urgente(v)]
    criticas = [v for v in vulns if (_cvss(v) or 0) >= 9.0]

    lineas = ["## Resumen ejecutivo", ""]

    if contexto.get("primera_ejecucion"):
        lineas += [
            "> **Primera ejecución.** Para no saturar NVD, este boletín analiza solo las "
            f"{_plural(total, 'vulnerabilidad más reciente', 'vulnerabilidades más recientes')} "
            f"del catálogo KEV. Las {contexto.get('total_catalogo', 0)} entradas actuales del "
            "catálogo quedan registradas como conocidas, y a partir de mañana el boletín "
            "solo incluirá las nuevas incorporaciones.",
            "",
        ]

    if total == 0:
        lineas.append(
            "Hoy **no se incorporaron nuevas vulnerabilidades** al catálogo de vulnerabilidades "
            "explotadas activamente (KEV) de CISA desde el último boletín."
        )
    else:
        frases = [
            f"Se analizaron **{_plural(total, 'vulnerabilidad explotada', 'vulnerabilidades explotadas')} "
            f"activamente** incorporadas al catálogo KEV de CISA."
        ]
        if en_inventario:
            activos = sorted({v["activo_afectado"]["id"] for v in en_inventario})
            frases.append(
                f"**{_plural(len(en_inventario), 'afecta', 'afectan')} a activos de nuestro "
                f"inventario** ({', '.join(activos)}) y "
                f"{'requiere' if len(en_inventario) == 1 else 'requieren'} atención prioritaria."
            )
        else:
            frases.append("Ninguna afecta a los activos registrados en nuestro inventario.")
        if ransomware:
            frases.append(
                f"{_plural(len(ransomware), 'está vinculada', 'están vinculadas')} a campañas "
                "de ransomware."
            )
        if urgentes:
            frases.append(
                f"{_plural(len(urgentes), 'tiene', 'tienen')} la fecha límite de corrección "
                f"vencida o en los próximos {DIAS_PLAZO_PROXIMO} días."
            )
        lineas.append(" ".join(frases))

        if en_inventario:
            primera = en_inventario[0]
            lineas += [
                "",
                f"**Acción recomendada:** aplicar las medidas de CISA para "
                f"{primera['cveID']} ({_nombre_producto(primera)}) en "
                f"{primera['activo_afectado']['id']} y revisar el resto de alertas "
                "prioritarias de este boletín.",
            ]

    malware = contexto.get("malware") or {}
    familias = malware.get("familias") or []

    lineas += [
        "",
        "| Indicador | Valor |",
        "|---|---|",
        f"| Vulnerabilidades nuevas analizadas | {total} |",
        f"| 🚨 Afectan a nuestro inventario | {len(en_inventario)} |",
        f"| Otras vulnerabilidades explotadas | {len(otras)} |",
        f"| 🔴 Vinculadas a ransomware | {len(ransomware)} |",
        f"| Con CVSS ≥ 9.0 | {len(criticas)} |",
        f"| ⚠️ Fecha límite vencida o en ≤ {DIAS_PLAZO_PROXIMO} días | {len(urgentes)} |",
        f"| Familias de malware destacadas | {len(familias) if familias else '—'} |",
        "",
    ]
    return lineas


def _detalle_vulnerabilidad(v, con_activo):
    """Bloque de detalle de una vulnerabilidad (para las alertas prioritarias)."""
    datos = _nvd(v)
    lineas = [f"### {v['cveID']} · {_nombre_producto(v)}", ""]
    if v.get("vulnerabilityName"):
        lineas += [f"_{v['vulnerabilityName']}_", ""]
    if con_activo:
        for activo in v.get("activos_afectados", []):
            lineas.append(
                f"- **Activo afectado:** {activo['id']} · {activo['fabricante']} "
                f"{activo['producto']} ({activo.get('categoria') or 'sin categoría'}) · "
                f"criticidad **{activo['criticidad']}** · _coincidencia: {activo['motivo']}_"
            )
    cvss = _badge_cvss(v)
    if datos.get("cvss_version"):
        cvss += f" (CVSS v{datos['cvss_version']})"
    if datos.get("cvss_vector"):
        cvss += f" · `{datos['cvss_vector']}`"
    lineas += [
        f"- **CVSS:** {cvss}",
        f"- **Ransomware:** {v.get('ransomware', 'No reportado')}",
    ]
    poc = v.get("poc_publicos")
    if poc:
        lineas.append(
            f"- **PoC públicos:** {poc['cantidad']} repositorios"
            + (f" (máx. {poc['estrellas_max']} ⭐, última actividad {poc['ultima_actividad']}) · "
               f"[lista en PoC-in-GitHub]({poc['fuente']})" if poc.get("cantidad") else
               " · sin pruebas de concepto públicas conocidas")
        )
    lineas += [
        f"- **Fecha límite de corrección (CISA):** {_badge_plazo(v)}",
        f"- **Incorporada al KEV:** {v.get('dateAdded', '')}",
        f"- **Descripción:** {_descripcion(v)}",
        f"- **Acción requerida (CISA):** {v.get('requiredAction') or 'No indicada'} _(en inglés)_",
    ]
    referencias = datos.get("referencias") or []
    if referencias:
        lineas.append("- **Referencias:**")
        for ref in referencias[:MAX_REFERENCIAS_BOLETIN]:
            etiquetas = f" ({', '.join(ref['etiquetas'])})" if ref.get("etiquetas") else ""
            lineas.append(f"  - <{ref['url']}>{etiquetas}")
    if v.get("nvd_error"):
        lineas.append(f"- _Datos de NVD no disponibles: {v['nvd_error']}_")
    lineas.append("")
    return lineas


def _seccion_inventario(en_inventario):
    """Alertas prioritarias: vulnerabilidades que afectan al inventario."""
    lineas = ["## 🚨 Alertas prioritarias: afectan a nuestro inventario", ""]
    if not en_inventario:
        return lineas + [
            "✅ Ninguna de las vulnerabilidades nuevas coincide con los activos del inventario.",
            "",
        ]
    lineas += [
        "| CVE | Activo | Criticidad | CVSS | Ransomware | PoC públicos | Fecha límite |",
        "|---|---|---|---|---|---|---|",
    ]
    for v in en_inventario:
        activo = v["activo_afectado"]
        lineas.append(
            f"| **{v['cveID']}** | {activo['id']} · {_celda(activo['producto'])} | "
            f"{activo['criticidad']} | {_badge_cvss(v)} | {_badge_ransomware(v)} | {_badge_poc(v)} | {_badge_plazo(v)} |"
        )
    lineas.append("")
    for v in en_inventario:
        lineas += _detalle_vulnerabilidad(v, con_activo=True)
    return lineas


def _seccion_otras(otras):
    """Otras vulnerabilidades explotadas que no afectan al inventario."""
    lineas = ["## Otras vulnerabilidades explotadas recientes", ""]
    if not otras:
        return lineas + ["No hay otras vulnerabilidades nuevas.", ""]
    lineas += [
        "Vulnerabilidades explotadas activamente que **no** coinciden con nuestro inventario. "
        "Se incluyen como contexto, ordenadas por vínculo con ransomware y fecha límite.",
        "",
        "| CVE | Fabricante / producto | CVSS | Ransomware | PoC públicos | Fecha límite |",
        "|---|---|---|---|---|---|",
    ]
    for v in otras:
        lineas.append(
            f"| **{v['cveID']}** | {_celda(_nombre_producto(v), 45)} | {_badge_cvss(v)} | "
            f"{_badge_ransomware(v)} | {_badge_poc(v)} | {_badge_plazo(v)} |"
        )
    lineas += ["", "**Descripciones:**", ""]
    for v in otras:
        lineas.append(f"- **{v['cveID']}** ({_celda(v.get('vulnerabilityName'))}): "
                      f"{_descripcion(v, 400)}")
    lineas.append("")
    return lineas


def _seccion_malware(malware):
    """Panorama opcional de malware (abuse.ch ThreatFox)."""
    lineas = ["## Panorama de malware (abuse.ch ThreatFox)", ""]
    estado = malware.get("estado")
    familias = malware.get("familias") or []
    if estado != "ok":
        return lineas + [f"_Sección omitida: {malware.get('mensaje') or 'sin datos'}._", ""]
    if not familias:
        return lineas + ["_ThreatFox no reportó familias de malware en el periodo._", ""]
    dias = malware.get("dias") or 1
    periodo = "el último día" if dias == 1 else f"los últimos {dias} días"
    lineas += [
        f"Familias de malware con más indicadores de compromiso (IOC) reportados en {periodo}.",
        "",
        "| # | Familia | IOC | Categoría | Tipo de amenaza principal | Última vez vista |",
        "|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(familias, 1):
        nombre = f"[{_celda(f['familia'])}]({f['malpedia']})" if f.get("malpedia") else _celda(f["familia"])
        lineas.append(
            f"| {i} | {nombre} | {f['cantidad_indicadores']} | {f['categoria']} | "
            f"{f['tipo_amenaza_principal']} | {f['ultima_vista']} |"
        )
    lineas.append("")
    return lineas


def _seccion_linea_base(linea_base):
    """Primera ejecución: exposición histórica del inventario en el catálogo KEV."""
    if not linea_base:
        return []
    por_activo = {}
    for v in linea_base:
        activo = v["activo_afectado"]
        clave = (activo["id"], activo["producto"], activo["criticidad"])
        datos = por_activo.setdefault(clave, {"total": 0, "ransomware": 0})
        datos["total"] += 1
        datos["ransomware"] += 1 if v.get("uso_ransomware") else 0
    lineas = [
        "## Línea base: exposición histórica del inventario",
        "",
        f"El catálogo KEV ya contenía **{_plural(len(linea_base), 'vulnerabilidad', 'vulnerabilidades')}** "
        "que coinciden con nuestro inventario. No se repetirán en los próximos boletines, "
        "por lo que conviene verificar ahora que estén corregidas. El detalle completo está "
        "en el archivo JSON de datos (`linea_base`).",
        "",
        "| Activo | Producto | Criticidad | Vulnerabilidades KEV | Vinculadas a ransomware |",
        "|---|---|---|---|---|",
    ]
    for (id_activo, producto, criticidad), datos in sorted(por_activo.items()):
        lineas.append(
            f"| {id_activo} | {_celda(producto)} | {criticidad} | {datos['total']} | {datos['ransomware']} |"
        )
    lineas.append("")
    return lineas


# Campos de una mención OSINT que se copian al JSON del día
CAMPOS_MENCION = (
    "id", "fecha", "fuente", "tipo_fuente", "verificacion", "titulo", "resumen", "enlace",
    "grupo", "victima", "sector", "pais", "region_latam", "es_ransomware", "cves", "cves_kev",
    "tecnologias", "palabras_clave", "activos_relacionados", "etiquetas",
)

# Máximo de menciones destacadas en el boletín (el resto está en la web)
MAX_MENCIONES_BOLETIN = 15


def _prioridad_mencion(m):
    """Orden de las menciones destacadas: inventario, KEV, palabras clave, Latam."""
    return (
        0 if m.get("activos_relacionados") else 1,
        0 if m.get("cves_kev") else 1,
        0 if m.get("palabras_clave") else 1,
        0 if m.get("region_latam") else 1,
        m.get("fecha") or "",
    )


def _seccion_osint(osint):
    """Foros y menciones: monitoreo de fuentes abiertas (modules/osint.py)."""
    lineas = ["## Foros y menciones (OSINT)", ""]
    if not osint or osint.get("estado") != "ok":
        motivo = (osint or {}).get("mensaje") or "sin datos"
        return lineas + [f"_Sección no disponible en esta ejecución: {_celda(motivo)}._", ""]

    estados = osint.get("estado_fuentes") or []
    nuevas = osint.get("nuevas") or []
    r = osint.get("resumen") or {}
    disponibles = sum(1 for e in estados if e.get("estado") == "ok")
    lineas.append(
        f"Se revisaron **{len(estados)} fuentes abiertas** ({disponibles} disponibles hoy). "
        f"Se detectaron **{_plural(len(nuevas), 'mención nueva', 'menciones nuevas')}**: "
        f"{r.get('nuevas_relacionadas_inventario', 0)} relacionadas con el inventario, "
        f"{r.get('nuevas_relacionadas_kev', 0)} con vulnerabilidades del KEV, "
        f"{r.get('nuevas_ransomware', 0)} sobre ransomware y "
        f"{r.get('nuevas_latam', 0)} sobre Colombia o Latinoamérica."
    )
    destacadas = sorted([m for m in nuevas if m.get("relevante")], key=_prioridad_mencion)
    if destacadas:
        lineas += [
            "",
            "| Fecha | Fuente | Mención | Etiquetas | Coincidencias |",
            "|---|---|---|---|---|",
        ]
        for m in destacadas[:MAX_MENCIONES_BOLETIN]:
            titulo = _celda(m.get("titulo"), 110).replace("[", "\\[").replace("]", "\\]")
            etiquetas = list(m.get("etiquetas") or [])
            if m.get("activos_relacionados"):
                etiquetas[0:1] = [f"{etiquetas[0]} ({', '.join(m['activos_relacionados'])})"] if etiquetas else []
            coincidencias = (m.get("palabras_clave") or []) + (m.get("cves_kev") or [])
            if m.get("region_latam") and m.get("pais") and "Colombia" not in coincidencias:
                coincidencias.append(f"Latam ({m['pais']})")
            elif m.get("region_latam") and not m.get("pais"):
                coincidencias.append("Latam")
            lineas.append(
                f"| {(m.get('fecha') or '')[:10]} | {_celda(m.get('fuente'))} | [{titulo}]({m.get('enlace')}) | "
                f"{_celda(', '.join(etiquetas) or '—')} | {_celda(', '.join(coincidencias) or '—')} |"
            )
        if len(destacadas) > MAX_MENCIONES_BOLETIN:
            lineas.append(f"\n_Y {len(destacadas) - MAX_MENCIONES_BOLETIN} más en la pestaña «Foros y menciones» de la web._")
    else:
        lineas += ["", "Ninguna mención nueva coincide con el inventario, el KEV, las palabras clave o Latinoamérica."]

    lineas += ["", "**Estado de las fuentes:**", "", "| Fuente | Tipo | Estado | Detalle |", "|---|---|---|---|"]
    for e in estados:
        ok = e.get("estado") == "ok"
        detalle = f"{e.get('menciones', 0)} menciones" if ok else e.get("mensaje")
        lineas.append(f"| {_celda(e.get('nombre'))} | {_celda(e.get('categoria'))} | "
                      f"{'✅ Disponible' if ok else '❌ No disponible'} | {_celda(detalle, 160)} |")
    lineas += [
        "",
        "_Las menciones de comunidad (Reddit) y de ransomware.live son **sin verificar**: ransomware.live "
        "recopila reclamos publicados por los propios atacantes. Los IOC de abuse.ch no se publican aquí._",
        "",
    ]
    return lineas


def _seccion_notas(contexto):
    """Incidencias de la ejecución y notas de metodología."""
    lineas = ["## Notas", ""]
    for aviso in contexto.get("avisos") or []:
        lineas.append(f"- ⚠️ {aviso}")
    lineas += [
        "- **Fuentes:** catálogo [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), "
        "[NVD](https://nvd.nist.gov/) (descripción y CVSS) y, si está configurado, "
        "[abuse.ch ThreatFox](https://threatfox.abuse.ch/).",
        "- **PoC públicos:** número de repositorios con pruebas de concepto según "
        "[PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) (nomi-sec, CC0-1.0). Un PoC público "
        "aumenta el riesgo de explotación; no se enlazan ni se descargan exploits.",
        "- **Datasets y licencias:** ver `fuentes_datasets.yaml` (solo se integran fuentes con licencia "
        "aprobada).",
        "- **Fecha límite:** plazo de corrección fijado por CISA para las agencias "
        "federales de EE. UU.; se usa como referencia de urgencia.",
        "- **Cruce con el inventario:** por fabricante y nombre de producto. Puede haber "
        "coincidencias por exceso (ej. todo \"Windows\" se asocia a Windows Server) o por "
        "defecto (productos genéricos como \"Multiple Products\"); confirme la versión "
        "afectada antes de actuar.",
        "- Las descripciones y acciones de CISA se publican en inglés; se usa la descripción "
        "en español de NVD cuando existe.",
        "",
    ]
    return lineas


def generar_boletin_markdown(contexto):
    """
    Genera el boletín diario en Markdown.

    Args:
        contexto (dict): Resultado del análisis (ver docstring del módulo).

    Returns:
        str: Contenido del boletín.
    """
    vulns = contexto["vulnerabilidades"]
    en_inventario = [v for v in vulns if v.get("afecta_inventario")]
    otras = [v for v in vulns if not v.get("afecta_inventario")]

    encabezado = [
        f"# Boletín diario de amenazas · {_fecha_larga(contexto['fecha'])}",
        "",
        f"**Organización:** {contexto.get('organizacion') or 'No indicada'} · "
        f"**Generado:** {contexto['generado'].strftime('%Y-%m-%d %H:%M')} · "
        "**Clasificación:** uso interno",
        "",
    ]
    if contexto.get("simulacion"):
        encabezado += ["> 🧪 **Modo simulación:** el historial no se actualizó.", ""]

    lineas = (
        encabezado
        + _seccion_resumen(contexto, en_inventario, otras)
        + _seccion_inventario(en_inventario)
        + _seccion_otras(otras)
        + _seccion_linea_base(contexto.get("linea_base"))
        + _seccion_malware(contexto.get("malware") or {})
        + _seccion_osint(contexto.get("osint"))
        + _seccion_notas(contexto)
        + ["---", "_Generado automáticamente por Investigador de Amenazas._", ""]
    )
    return "\n".join(lineas)


# ---------------------------------------------------------------------------
# Datos estructurados en JSON
# ---------------------------------------------------------------------------

def _vulnerabilidad_json(v):
    """Representación estable de una vulnerabilidad para el JSON de datos."""
    datos = _nvd(v)
    return {
        "cve_id": v.get("cveID"),
        "fabricante": v.get("vendorProject"),
        "producto": v.get("product"),
        "nombre": v.get("vulnerabilityName"),
        "prioridad_interna": v.get("prioridad_interna"),
        "afecta_inventario": bool(v.get("afecta_inventario")),
        "activos_afectados": v.get("activos_afectados") or [],
        "uso_ransomware": bool(v.get("uso_ransomware")),
        "ransomware": v.get("ransomware"),
        "fecha_incorporacion_kev": v.get("dateAdded") or None,
        "fecha_limite": v.get("dueDate") or None,
        "dias_restantes": v.get("dias_restantes"),
        "estado_fecha_limite": v.get("estado_fecha_limite"),
        "cvss": {
            "version": datos.get("cvss_version"),
            "puntuacion": datos.get("cvss_puntuacion"),
            "severidad": datos.get("cvss_severidad"),
            "vector": datos.get("cvss_vector"),
        },
        "descripcion_cisa": v.get("shortDescription"),
        "descripcion_nvd": datos.get("descripcion"),
        "idioma_descripcion_nvd": datos.get("idioma_descripcion"),
        "accion_requerida": v.get("requiredAction"),
        "notas_cisa": v.get("notes"),
        "referencias": datos.get("referencias") or [],
        "nvd_estado": datos.get("estado"),
        "nvd_error": v.get("nvd_error"),
        "poc_publicos": v.get("poc_publicos"),
    }


def generar_datos_json(contexto):
    """
    Genera los datos estructurados del día.

    Args:
        contexto (dict): Resultado del análisis (ver docstring del módulo).

    Returns:
        dict: Datos listos para serializar con json.dump().
    """
    vulns = contexto["vulnerabilidades"]
    malware = contexto.get("malware") or {}
    linea_base = contexto.get("linea_base")
    return {
        "metadatos": {
            "version_esquema": VERSION_ESQUEMA,
            "fecha": contexto["fecha"].isoformat(),
            "generado": contexto["generado"].isoformat(timespec="seconds"),
            "organizacion": contexto.get("organizacion"),
            "primera_ejecucion": bool(contexto.get("primera_ejecucion")),
            "simulacion": bool(contexto.get("simulacion")),
            "fuentes": ["CISA KEV", "NVD API 2.0"]
            + (["abuse.ch ThreatFox"] if malware.get("estado") == "ok" else [])
            + ([e["nombre"] for e in (contexto.get("osint") or {}).get("estado_fuentes") or []
                if e.get("estado") == "ok"])
            + (["PoC-in-GitHub"] if (contexto.get("datasets") or {}).get("estado") == "ok" else []),
            "avisos": contexto.get("avisos") or [],
        },
        "resumen": {
            "total_catalogo_kev": contexto.get("total_catalogo"),
            "nuevas_detectadas": contexto.get("nuevas_detectadas"),
            "analizadas": len(vulns),
            "afectan_inventario": sum(1 for v in vulns if v.get("afecta_inventario")),
            "vinculadas_ransomware": sum(1 for v in vulns if v.get("uso_ransomware")),
            "fecha_limite_urgente": sum(1 for v in vulns if _es_urgente(v)),
            "cvss_critico": sum(1 for v in vulns if (_cvss(v) or 0) >= 9.0),
        },
        "vulnerabilidades": [_vulnerabilidad_json(v) for v in vulns],
        "malware": {
            "estado": malware.get("estado"),
            "mensaje": malware.get("mensaje"),
            "dias": malware.get("dias"),
            "familias": malware.get("familias") or [],
        },
        "osint": _osint_json(contexto.get("osint")),
        "datasets": contexto.get("datasets"),
        "linea_base": (
            [_vulnerabilidad_json(v) for v in linea_base] if linea_base is not None else None
        ),
    }


def _osint_json(osint):
    """Bloque OSINT del JSON: estado de las fuentes y menciones nuevas del día."""
    if not osint:
        return None
    return {
        "estado": osint.get("estado"),
        "mensaje": osint.get("mensaje"),
        "estado_fuentes": osint.get("estado_fuentes") or [],
        "resumen": osint.get("resumen") or {},
        "menciones_nuevas": [{c: m.get(c) for c in CAMPOS_MENCION} for m in osint.get("nuevas") or []],
    }


# ---------------------------------------------------------------------------
# Escritura de archivos
# ---------------------------------------------------------------------------

def _ruta_libre(carpeta, base, extension):
    """
    Devuelve una ruta que no exista: base.ext, base_2.ext, base_3.ext...
    Así una segunda ejecución el mismo día no sobrescribe el boletín anterior.
    """
    ruta = carpeta / f"{base}{extension}"
    numero = 2
    while ruta.exists():
        ruta = carpeta / f"{base}_{numero}{extension}"
        numero += 1
    return ruta


def guardar_reportes(contexto, carpeta=CARPETA_REPORTES):
    """
    Escribe el boletín (Markdown) y los datos (JSON) del día.

    Args:
        contexto (dict): Resultado del análisis (ver docstring del módulo).
        carpeta (str | Path): Carpeta de salida; se crea si no existe.

    Returns:
        tuple[Path, Path]: Rutas del boletín y del archivo de datos.
    """
    carpeta = Path(carpeta)
    carpeta.mkdir(parents=True, exist_ok=True)
    fecha = contexto["fecha"].isoformat()

    ruta_md = _ruta_libre(carpeta, f"boletin_{fecha}", ".md")
    ruta_json = _ruta_libre(carpeta, f"datos_amenazas_{fecha}", ".json")

    ruta_md.write_text(generar_boletin_markdown(contexto), encoding="utf-8")
    with open(ruta_json, "w", encoding="utf-8") as archivo:
        json.dump(generar_datos_json(contexto), archivo, ensure_ascii=False, indent=2)
        archivo.write("\n")
    return ruta_md, ruta_json
