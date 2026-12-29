"""
Monitoreo OSINT de fuentes abiertas: medios, comunidad, ransomware e IOC.

Reglas de este módulo:
    - Solo fuentes públicas, gratuitas y sin clave. Nada de dark web, nada de
      credenciales y nada de esquivar bloqueos: si una fuente pide clave,
      limita o bloquea, se registra en el log y se sigue con las demás.
    - Se hace UNA petición por fuente y ejecución, con un User-Agent que
      identifica la herramienta.
    - El repositorio es público: no se guardan IOC (IPs, dominios, URLs
      maliciosas), enlaces .onion ni texto redactado por los atacantes.
      Las víctimas con forma de dominio se guardan neutralizadas (acme[.]com).

Fuentes:
    BleepingComputer, The Hacker News, SecurityWeek (RSS)   → Medio especializado
    Reddit r/netsec (RSS público)                           → Comunidad, sin verificar
    ransomware.live (API pública v2)                        → Reclamos de atacantes, sin verificar
    abuse.ch ThreatFox y URLhaus (sin clave)                → IOC (hoy exigen Auth-Key)

Cada mención guarda: fecha, fuente, título, resumen corto, enlace, grupo
atacante, víctima, sector, país, CVE y tecnologías mencionadas. Se cruza con
el catálogo CISA KEV, el inventario y las palabras clave, y se marca
con las etiquetas "Relacionado con inventario", "Relacionado con KEV" y
"Sin verificar" (comunidad y reclamos de atacantes).

El almacén database/menciones.json conserva las menciones de los últimos
días, deduplicadas por enlace.

Uso independiente:
    python3 -m modules.osint            # consulta las fuentes y muestra un resumen
Solo usa la biblioteca estándar de Python.
"""

import hashlib
import html
import json
import re
import socket
import time
import unicodedata
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:  # importado desde la raíz o ejecutado como python3 -m modules.<módulo>
    from modules import configuracion
except ImportError:  # pragma: no cover
    import configuracion

RAIZ = Path(__file__).resolve().parent.parent
RUTA_PALABRAS_CLAVE = configuracion.ruta_palabras_clave(RAIZ)  # privado si existe; si no, el público
RUTA_ALMACEN = configuracion.ruta_menciones(RAIZ)
RUTA_LOG = RAIZ / "logs" / "osint.log"

AGENTE = "investigador-amenazas/1.0 (+https://github.com/davi17pa-png/prueba)"
TIEMPO_ESPERA = 20
TAMANO_MAXIMO = 5 * 1024 * 1024      # no se leen respuestas de más de 5 MB
DIAS_RETENCION = 14                  # días que se conservan las menciones
MAX_MENCIONES = 2000                 # tope del almacén
LONGITUD_RESUMEN = 300

# Tipos de fuente y si su contenido se considera verificado
MEDIO = "Medio especializado"
COMUNIDAD = "Comunidad"
RECLAMOS = "Reclamos de grupos de ransomware"
IOC = "Indicadores de compromiso"

# Etiquetas de cruce
ETQ_INVENTARIO = "Relacionado con inventario"
ETQ_KEV = "Relacionado con KEV"
ETQ_SIN_VERIFICAR = "Sin verificar"

FUENTES = [
    {"id": "bleepingcomputer", "nombre": "BleepingComputer", "tipo": "rss", "categoria": MEDIO,
     "url": "https://www.bleepingcomputer.com/feed/"},
    {"id": "thehackernews", "nombre": "The Hacker News", "tipo": "rss", "categoria": MEDIO,
     "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"id": "securityweek", "nombre": "SecurityWeek", "tipo": "rss", "categoria": MEDIO,
     "url": "https://www.securityweek.com/feed/"},
    {"id": "reddit_netsec", "nombre": "Reddit r/netsec", "tipo": "rss", "categoria": COMUNIDAD,
     "url": "https://www.reddit.com/r/netsec/.rss",
     "nota_bloqueo": "Reddit restringe el acceso automatizado a sus feeds (responde 404/429 o pide iniciar sesión); no se intenta esquivar el bloqueo"},
    {"id": "ransomware_live", "nombre": "ransomware.live", "tipo": "ransomware_live", "categoria": RECLAMOS,
     "url": "https://api.ransomware.live/v2/recentvictims"},
    {"id": "threatfox", "nombre": "abuse.ch ThreatFox", "tipo": "abusech", "categoria": IOC,
     "url": "https://threatfox-api.abuse.ch/api/v1/", "cuerpo": {"query": "get_iocs", "days": 1}},
    {"id": "urlhaus", "nombre": "abuse.ch URLhaus", "tipo": "abusech", "categoria": IOC,
     "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/", "cuerpo": {}},
]

# Países de Latinoamérica (código ISO) y nombres para detectarlos en el texto
LATAM_ISO = {
    "AR", "BO", "BR", "CL", "CO", "CR", "CU", "DO", "EC", "SV", "GT", "HN", "MX", "NI",
    "PA", "PY", "PE", "PR", "UY", "VE",
}
NOMBRES_LATAM = {
    "colombia": "CO", "mexico": "MX", "brazil": "BR", "brasil": "BR", "argentina": "AR",
    "chile": "CL", "peru": "PE", "ecuador": "EC", "venezuela": "VE", "bolivia": "BO",
    "uruguay": "UY", "paraguay": "PY", "panama": "PA", "costa rica": "CR", "guatemala": "GT",
    "honduras": "HN", "el salvador": "SV", "nicaragua": "NI", "dominican republic": "DO",
    "republica dominicana": "DO", "puerto rico": "PR", "cuba": "CU",
}
REGION_LATAM = ("latin america", "latinoamerica", "latam", "america latina", "south america", "sudamerica")

# Grupos de ransomware conocidos (se amplía con los vistos en ransomware.live
# y, si está aprobado, con el dataset de MISP Galaxy; ver modules/datasets.py)
GRUPOS_BASE = {
    "LockBit", "ALPHV", "BlackCat", "Cl0p", "Clop", "Akira", "Black Basta", "RansomHub", "Qilin",
    "Medusa", "BianLian", "8Base", "Rhysida", "Hunters International", "INC Ransom", "Lynx",
    "Scattered Spider", "Cactus", "Everest", "Hellcat", "SafePay", "Fog", "Interlock",
    "DragonForce", "Killsec", "Funksec", "Termite", "Sarcoma", "Nitrogen", "Babuk", "Conti",
}
# Nombres de grupo que también son palabras comunes: no se buscan en noticias
GRUPOS_AMBIGUOS = {"play", "royal", "money", "embargo", "hunters", "fog", "nova", "space", "ransom",
                   "blackout", "apt", "cicada", "monti", "abyss", "lynx"}

# Fabricantes del KEV demasiado genéricos para detectarlos en texto libre
FABRICANTES_GENERICOS = {"multiple", "unknown", "open", "the", "linux", "tools", "apache"}

PATRON_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.IGNORECASE)
PATRON_DOMINIO = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,24}$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Utilidades de texto
# ---------------------------------------------------------------------------

def normalizar(texto):
    """Minúsculas sin tildes, para comparar palabras clave."""
    texto = unicodedata.normalize("NFKD", str(texto or ""))
    return "".join(c for c in texto if not unicodedata.combining(c)).lower()


def contiene(texto_normalizado, termino):
    """True si el término aparece como palabra completa (ya normalizado)."""
    termino = normalizar(termino).strip()
    if not termino:
        return False
    return re.search(rf"(?<![a-z0-9]){re.escape(termino)}(?![a-z0-9])", texto_normalizado) is not None


def texto_plano(contenido, maximo=LONGITUD_RESUMEN):
    """Quita HTML, entidades y espacios repetidos; recorta en una palabra."""
    texto = re.sub(r"<[^>]+>", " ", str(contenido or ""))
    texto = " ".join(html.unescape(texto).split())
    if len(texto) > maximo:
        texto = texto[:maximo].rsplit(" ", 1)[0].rstrip(",.;:") + "…"
    return texto


def neutralizar_dominio(valor):
    """'acme.com' → 'acme[.]com' para no publicar nombres de host activos."""
    valor = str(valor or "").strip()
    return valor.replace(".", "[.]") if PATRON_DOMINIO.match(valor) else valor


def normalizar_enlace(url):
    """
    Normaliza un enlace para deduplicar: esquema y host en minúsculas, sin
    fragmento, sin parámetros de seguimiento y sin barra final.
    Devuelve "" si no es http(s) o apunta a un servicio .onion.
    """
    try:
        partes = urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    host = (partes.hostname or "").lower()
    if partes.scheme.lower() not in ("http", "https") or not host or host.endswith(".onion"):
        return ""
    consulta = [(k, v) for k, v in parse_qsl(partes.query)
                if not k.lower().startswith("utm_") and k.lower() not in ("fbclid", "gclid", "ref", "rss")]
    ruta = partes.path.rstrip("/") or "/"
    puerto = f":{partes.port}" if partes.port else ""
    return urlunsplit(("https" if partes.scheme.lower() == "https" else "http", host + puerto, ruta,
                       urlencode(consulta), ""))


def identificador(enlace_normalizado):
    """Identificador estable de una mención (a partir del enlace)."""
    return hashlib.sha1(enlace_normalizado.encode("utf-8")).hexdigest()[:16]


def extraer_cves(texto):
    """CVE mencionados en el texto, sin repetir y en mayúsculas."""
    vistos = []
    for anio, numero in PATRON_CVE.findall(str(texto or "")):
        cve = f"CVE-{anio}-{numero}"
        if cve not in vistos:
            vistos.append(cve)
    return vistos


def _fecha_iso(valor):
    """Convierte una fecha RSS/Atom/ISO a 'AAAA-MM-DDTHH:MM:SSZ' (UTC) o ''."""
    if not valor:
        return ""
    valor = str(valor).strip()
    fecha = None
    try:
        fecha = parsedate_to_datetime(valor)
    except (TypeError, ValueError, IndexError):
        try:
            fecha = datetime.fromisoformat(valor.replace("Z", "+00:00"))
        except ValueError:
            return ""
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=timezone.utc)
    return fecha.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Descarga (una petición por fuente, sin reintentos agresivos)
# ---------------------------------------------------------------------------

class ErrorFuente(Exception):
    """Fallo de una fuente: se registra y se continúa con las demás."""

    def __init__(self, mensaje, codigo=None):
        super().__init__(mensaje)
        self.codigo = codigo


def descargar(url, cuerpo=None, tiempo_espera=TIEMPO_ESPERA):
    """GET (o POST JSON si hay cuerpo) con límite de tamaño. Devuelve bytes."""
    cabeceras = {"User-Agent": AGENTE, "Accept": "application/json, application/rss+xml, application/xml, */*"}
    datos = None
    if cuerpo is not None:
        datos = json.dumps(cuerpo).encode("utf-8")
        cabeceras["Content-Type"] = "application/json"
    peticion = urllib.request.Request(url, data=datos, headers=cabeceras, method="POST" if datos else "GET")
    try:
        with urllib.request.urlopen(peticion, timeout=tiempo_espera) as respuesta:
            contenido = respuesta.read(TAMANO_MAXIMO + 1)
    except urllib.error.HTTPError as error:
        motivos = {
            401: "requiere clave/Auth-Key",
            403: "acceso bloqueado (403)",
            404: "no encontrada (404)",
            410: "retirada (410): la fuente ya no ofrece este acceso sin clave",
            429: "limita las peticiones automatizadas (429)",
        }
        raise ErrorFuente(motivos.get(error.code, f"HTTP {error.code} {error.reason}"), error.code) from error
    except urllib.error.URLError as error:
        if isinstance(error.reason, (TimeoutError, socket.timeout)):
            raise ErrorFuente(f"tiempo de espera agotado ({tiempo_espera} s)") from error
        raise ErrorFuente(f"sin conexión: {error.reason}") from error
    except (TimeoutError, socket.timeout) as error:
        raise ErrorFuente(f"tiempo de espera agotado ({tiempo_espera} s)") from error
    if len(contenido) > TAMANO_MAXIMO:
        raise ErrorFuente("respuesta demasiado grande (> 5 MB)")
    return contenido


# ---------------------------------------------------------------------------
# Lectores por tipo de fuente
# ---------------------------------------------------------------------------

def _texto_xml(elemento, *nombres):
    """Primer texto no vacío de los hijos indicados (RSS o Atom)."""
    for nombre in nombres:
        hijo = elemento.find(nombre)
        if hijo is not None and (hijo.text or "").strip():
            return hijo.text.strip()
    return ""


def leer_rss(contenido, fuente):
    """
    Lee un feed RSS 2.0 o Atom. Devuelve menciones "en bruto".

    ElementTree no resuelve entidades externas (sin XXE) y la versión de
    expat incluida en Python 3.12+ limita la expansión de entidades.
    """
    try:
        raiz = ET.fromstring(contenido)
    except ET.ParseError as error:
        raise ErrorFuente(f"feed no válido: {error}") from error
    atom = "{http://www.w3.org/2005/Atom}"
    elementos = raiz.findall("./channel/item") or raiz.findall(f"{atom}entry")
    if not elementos and raiz.tag == f"{atom}feed":
        titulo = _texto_xml(raiz, f"{atom}title")
        raise ErrorFuente(f"feed vacío ({titulo or 'sin entradas'})")
    menciones = []
    for item in elementos:
        if item.tag == f"{atom}entry":
            enlace_el = item.find(f"{atom}link")
            enlace = enlace_el.get("href", "") if enlace_el is not None else ""
            titulo = _texto_xml(item, f"{atom}title")
            resumen = _texto_xml(item, f"{atom}summary", f"{atom}content")
            fecha = _texto_xml(item, f"{atom}published", f"{atom}updated")
        else:
            enlace = _texto_xml(item, "link", "guid")
            titulo = _texto_xml(item, "title")
            resumen = _texto_xml(item, "description")
            fecha = _texto_xml(item, "pubDate")
        menciones.append({
            "fecha": _fecha_iso(fecha),
            "titulo": texto_plano(titulo, 220),
            "resumen": texto_plano(resumen),
            "enlace": enlace,
        })
    return menciones


def leer_ransomware_live(contenido, fuente):
    """
    Lee las víctimas recientes de ransomware.live.

    Solo se guardan metadatos: grupo, víctima (neutralizada si es un dominio),
    sector, país, fecha y el enlace a ransomware.live. NO se guardan claim_url
    (.onion), screenshot, domain ni description (texto de los atacantes).
    """
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ErrorFuente(f"JSON no válido: {error}") from error
    if not isinstance(datos, list):
        raise ErrorFuente("respuesta sin la lista de víctimas esperada")
    menciones = []
    for victima in datos:
        if not isinstance(victima, dict):
            continue
        enlace = str(victima.get("url") or "")
        if (urlsplit(enlace).hostname or "") != "www.ransomware.live":
            continue  # solo enlaces a la propia web pública de ransomware.live
        grupo = texto_plano(victima.get("group"), 60)
        nombre = neutralizar_dominio(texto_plano(victima.get("victim"), 120))
        sector = texto_plano(victima.get("activity"), 60)
        pais = str(victima.get("country") or "").strip().upper()[:2]
        detalle = ", ".join(x for x in (sector, pais) if x)
        menciones.append({
            "fecha": _fecha_iso(victima.get("discovered") or victima.get("attackdate")),
            "titulo": f"{grupo or 'Grupo desconocido'} reclama un ataque a {nombre or 'víctima no indicada'}",
            "resumen": (f"El grupo de ransomware {grupo or 'desconocido'} publicó en su sitio de filtraciones "
                        f"a «{nombre}»" + (f" ({detalle})" if detalle else "") +
                        ". Reclamo del atacante, sin verificar."),
            "enlace": enlace,
            "grupo": grupo,
            "victima": nombre,
            "sector": sector,
            "pais": pais,
            "es_ransomware": True,
        })
    return menciones


LECTORES = {"rss": leer_rss, "ransomware_live": leer_ransomware_live}


# ---------------------------------------------------------------------------
# Enriquecimiento y cruce
# ---------------------------------------------------------------------------

def cargar_palabras_clave(ruta=RUTA_PALABRAS_CLAVE):
    """Lee las palabras clave editables. Si faltan o no son válidas, listas vacías."""
    claves = {k: [] for k in ("organizacion", "paises", "sectores", "fabricantes", "productos", "adicionales")}
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return claves
    for clave in claves:
        valor = datos.get(clave) if isinstance(datos, dict) else None
        if isinstance(valor, list):
            claves[clave] = [str(x).strip() for x in valor if str(x).strip()]
    return claves


def preparar_contexto(catalogo_kev=None, activos=None, palabras_clave=None, grupos_extra=()):
    """
    Prepara lo necesario para cruzar menciones: KEV, inventario, palabras
    clave, grupos de ransomware y nombres de tecnologías.
    """
    from modules import analyzer  # importación local: evita ciclos

    catalogo_kev = catalogo_kev or []
    activos = activos or []
    kev = {str(v.get("cveID", "")).upper(): v for v in catalogo_kev if v.get("cveID")}

    # KEV que afectan a cada activo (con la lógica de modules/analyzer.py)
    kev_inventario = {}
    for v in analyzer.cruzar_con_inventario(list(kev.values()), activos):
        if v["afecta_inventario"]:
            kev_inventario[v["cveID"].upper()] = [a["id"] for a in v["activos_afectados"]]

    tecnologias = {}
    for v in catalogo_kev:
        fabricante = str(v.get("vendorProject") or "").strip()
        if len(fabricante) >= 4 and normalizar(fabricante) not in FABRICANTES_GENERICOS:
            tecnologias[normalizar(fabricante)] = fabricante
    claves = palabras_clave or cargar_palabras_clave()
    for termino in claves["fabricantes"] + claves["productos"]:
        tecnologias[normalizar(termino)] = termino
    for activo in activos:
        for campo in ("fabricante", "producto"):
            if activo.get(campo):
                tecnologias[normalizar(activo[campo])] = activo[campo]

    grupos = {g for g in GRUPOS_BASE | set(grupos_extra) if g and len(g) >= 3}
    return {"kev": kev, "kev_inventario": kev_inventario, "activos": activos, "claves": claves,
            "tecnologias": tecnologias, "grupos": grupos}


def enriquecer(mencion, fuente, contexto):
    """
    Añade a una mención los campos derivados (CVE, tecnologías, país, grupo,
    palabras clave, relación con KEV/inventario y etiquetas). Se recalculan
    en cada ejecución, así que editar las palabras clave surte efecto enseguida.
    """
    m = dict(mencion)
    for campo in ("grupo", "victima", "sector", "pais"):
        m[campo] = m.get(campo) or ""
    texto = " ".join(str(m.get(k) or "") for k in ("titulo", "resumen", "victima", "sector", "grupo"))
    normal = normalizar(texto)

    m["cves"] = extraer_cves(texto)
    m["tecnologias"] = sorted({nombre for clave, nombre in contexto["tecnologias"].items() if contiene(normal, clave)},
                              key=str.lower)

    # Grupo atacante en noticias: solo si se habla de ransomware y el nombre no es ambiguo
    habla_ransomware = "ransomware" in normal
    if not m.get("grupo") and habla_ransomware:
        candidatos = [g for g in contexto["grupos"] if normalizar(g) not in GRUPOS_AMBIGUOS and contiene(normal, g)]
        m["grupo"] = sorted(candidatos, key=len, reverse=True)[0] if candidatos else ""
    m["es_ransomware"] = bool(m.get("es_ransomware") or habla_ransomware)

    # País: el de la fuente o el que se mencione en el texto
    if not m.get("pais"):
        m["pais"] = next((iso for nombre, iso in NOMBRES_LATAM.items() if contiene(normal, nombre)), "")
    m["region_latam"] = m["pais"] in LATAM_ISO or any(contiene(normal, r) for r in REGION_LATAM)

    # Palabras clave del archivo editable
    claves = contexto["claves"]
    coincidencias = []
    for grupo in ("organizacion", "paises", "sectores", "fabricantes", "productos", "adicionales"):
        coincidencias += [t for t in claves[grupo] if contiene(normal, t) and t not in coincidencias]
    if m["pais"] == "CO" and "Colombia" not in coincidencias:
        coincidencias.append("Colombia")
    m["palabras_clave"] = coincidencias

    # Cruce con KEV e inventario
    m["cves_kev"] = [c for c in m["cves"] if c in contexto["kev"]]
    activos = set()
    for cve in m["cves_kev"]:
        activos.update(contexto["kev_inventario"].get(cve, []))
    for activo in contexto["activos"]:
        tokens = set(re.findall(r"[a-z0-9]+", normalizar(activo.get("producto"))))
        if tokens and tokens <= set(re.findall(r"[a-z0-9]+", normal)):
            activos.add(activo.get("id"))
    m["activos_relacionados"] = sorted(a for a in activos if a)

    m["tipo_fuente"] = fuente["categoria"]
    m["verificacion"] = ETQ_SIN_VERIFICAR if fuente["categoria"] in (COMUNIDAD, RECLAMOS) else fuente["categoria"]
    etiquetas = []
    if m["activos_relacionados"]:
        etiquetas.append(ETQ_INVENTARIO)
    if m["cves_kev"]:
        etiquetas.append(ETQ_KEV)
    if m["verificacion"] == ETQ_SIN_VERIFICAR:
        etiquetas.append(ETQ_SIN_VERIFICAR)
    m["etiquetas"] = etiquetas
    m["relevante"] = bool(m["activos_relacionados"] or m["cves_kev"] or coincidencias or m["region_latam"])
    return m


# ---------------------------------------------------------------------------
# Almacén de menciones (database/menciones.json)
# ---------------------------------------------------------------------------

def cargar_almacen(ruta=RUTA_ALMACEN):
    """Lee el almacén de menciones; vacío si no existe o está dañado."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
        if isinstance(datos, dict) and isinstance(datos.get("menciones"), list):
            return datos
    except (OSError, ValueError):
        pass
    return {"menciones": [], "estado_fuentes": []}


def fusionar(existentes, nuevas, hoy=None, dias=DIAS_RETENCION, maximo=MAX_MENCIONES):
    """
    Une las menciones guardadas con las nuevas, deduplicando por enlace.

    Returns:
        tuple[list, list]: (todas las menciones conservadas, solo las nuevas de hoy).
    """
    hoy = hoy or date.today()
    limite = (hoy - timedelta(days=dias)).isoformat()
    por_id = {m["id"]: m for m in existentes if m.get("id")}
    recien = []
    for m in nuevas:
        anterior = por_id.get(m["id"])
        if anterior:
            m["primera_vez"] = anterior.get("primera_vez") or m.get("primera_vez")
        else:
            recien.append(m)
        por_id[m["id"]] = m
    conservadas = [m for m in por_id.values() if (m.get("fecha") or m.get("primera_vez") or "")[:10] >= limite]
    conservadas.sort(key=lambda m: m.get("fecha") or "", reverse=True)
    return conservadas[:maximo], recien


def guardar_almacen(menciones, estado_fuentes, ruta=RUTA_ALMACEN):
    """Escribe el almacén de forma atómica (temporal + reemplazo)."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    temporal = ruta.with_suffix(".tmp")
    temporal.write_text(json.dumps({
        "actualizado": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dias_retencion": DIAS_RETENCION,
        "total": len(menciones),
        "estado_fuentes": estado_fuentes,
        "menciones": menciones,
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    temporal.replace(ruta)


def registrar(lineas, ruta=RUTA_LOG):
    """Añade líneas al log de OSINT (logs/osint.log). Nunca interrumpe el flujo."""
    try:
        ruta = Path(ruta)
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with open(ruta, "a", encoding="utf-8") as archivo:
            for linea in lineas:
                archivo.write(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {linea}\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Flujo principal
# ---------------------------------------------------------------------------

def consultar_fuente(fuente):
    """
    Consulta una fuente. Devuelve (menciones en bruto, estado). Nunca lanza.
    """
    inicio = time.monotonic()
    estado = {"id": fuente["id"], "nombre": fuente["nombre"], "categoria": fuente["categoria"],
              "url": fuente["url"], "estado": "ok", "mensaje": "", "codigo_http": 200, "menciones": 0}
    try:
        contenido = descargar(fuente["url"], fuente.get("cuerpo"))
        if fuente["tipo"] == "abusech":
            # Sin clave no deberían responder; si algún día lo hacen, no se
            # publican sus IOC (IPs/dominios) en este repositorio público
            raise ErrorFuente("respondió sin clave, pero sus IOC no se publican en el repositorio público")
        menciones = LECTORES[fuente["tipo"]](contenido, fuente)
        estado["menciones"] = len(menciones)
    except ErrorFuente as error:
        menciones = []
        estado.update(estado="error", mensaje=str(error), codigo_http=error.codigo)
        if fuente.get("nota_bloqueo") and error.codigo in (403, 404, 429):
            estado["mensaje"] += f"; {fuente['nota_bloqueo']}"
        if fuente["tipo"] == "abusech" and error.codigo in (401, 403, 410):
            estado["mensaje"] += ("; abuse.ch exige un Auth-Key gratuito (https://auth.abuse.ch/) desde "
                                  "el 21/10/2026. La sección de malware del boletín lo usa si se define ABUSECH_AUTH_KEY")
    except Exception as error:  # Red de seguridad: una fuente nunca detiene el boletín
        menciones = []
        estado.update(estado="error", mensaje=f"error inesperado: {error!r}", codigo_http=None)
    estado["duracion_s"] = round(time.monotonic() - inicio, 2)
    return menciones, estado


def monitorear(catalogo_kev=None, activos=None, ruta_almacen=RUTA_ALMACEN, ruta_log=RUTA_LOG,
               guardar=True, fuentes=None, grupos_extra=(), hoy=None):
    """
    Consulta todas las fuentes, enriquece, deduplica y (opcionalmente) guarda.

    Args:
        catalogo_kev (list[dict]): Catálogo de modules/cisa.py, para el cruce con KEV.
        activos (list[dict]): Activos del inventario.
        ruta_almacen (Path): database/menciones.json.
        ruta_log (Path): logs/osint.log.
        guardar (bool): Si es False (modo simulación), no modifica el almacén.
        fuentes (list[dict]): Fuentes a consultar (por defecto, FUENTES).
        grupos_extra (Iterable[str]): Nombres de grupos de ransomware adicionales.

    Returns:
        dict: estado_fuentes, menciones (ventana completa), nuevas (de hoy) y resumen.
    """
    fuentes = fuentes or FUENTES
    hoy = hoy or date.today()
    brutas, estados = [], []
    for fuente in fuentes:
        menciones, estado = consultar_fuente(fuente)
        estados.append(estado)
        brutas += [(m, fuente) for m in menciones]

    grupos_vistos = {m.get("grupo") for m, _ in brutas if m.get("grupo")}
    contexto = preparar_contexto(catalogo_kev, activos, grupos_extra=set(grupos_extra) | grupos_vistos)

    # Deduplicación por enlace normalizado dentro de la ejecución
    nuevas, vistos = [], set()
    for mencion, fuente in brutas:
        enlace = normalizar_enlace(mencion.get("enlace"))
        if not enlace or enlace in vistos:
            continue
        vistos.add(enlace)
        base = {"id": identificador(enlace), "enlace": enlace, "fuente": fuente["nombre"],
                "fuente_id": fuente["id"], "primera_vez": hoy.isoformat(),
                "grupo": "", "victima": "", "sector": "", "pais": "", "es_ransomware": False}
        base.update({k: v for k, v in mencion.items() if k != "enlace"})
        base["fecha"] = base.get("fecha") or f"{hoy.isoformat()}T00:00:00Z"
        nuevas.append(enriquecer(base, fuente, contexto))

    almacen = cargar_almacen(ruta_almacen)
    # Las guardadas se re-enriquecen con las palabras clave e inventario actuales
    fuentes_por_id = {f["id"]: f for f in FUENTES}
    existentes = [enriquecer(m, fuentes_por_id.get(m.get("fuente_id"), {"categoria": m.get("tipo_fuente", MEDIO)}),
                             contexto) for m in almacen["menciones"]]
    todas, recien = fusionar(existentes, nuevas, hoy)

    if guardar:
        guardar_almacen(todas, estados, ruta_almacen)
    registrar([f"[{e['estado'].upper():5}] {e['nombre']}: "
               + (f"{e['menciones']} menciones" if e["estado"] == "ok" else e["mensaje"])
               + f" ({e['duracion_s']} s)" for e in estados]
              + [f"[RESUMEN] {len(recien)} nuevas, {len(todas)} en la ventana de {DIAS_RETENCION} días"
                 + ("" if guardar else " (simulación: almacén sin cambios)")], ruta_log)

    return {
        "estado_fuentes": estados,
        "menciones": todas,
        "nuevas": recien,
        "resumen": resumir(todas, recien, estados),
    }


def resumir(todas, nuevas, estados):
    """Cifras para el boletín y las interfaces."""
    return {
        "fuentes_ok": sum(1 for e in estados if e["estado"] == "ok"),
        "fuentes_error": sum(1 for e in estados if e["estado"] != "ok"),
        "menciones_ventana": len(todas),
        "menciones_nuevas": len(nuevas),
        "nuevas_relacionadas_inventario": sum(1 for m in nuevas if ETQ_INVENTARIO in m["etiquetas"]),
        "nuevas_relacionadas_kev": sum(1 for m in nuevas if ETQ_KEV in m["etiquetas"]),
        "nuevas_ransomware": sum(1 for m in nuevas if m["es_ransomware"]),
        "nuevas_latam": sum(1 for m in nuevas if m["region_latam"]),
        "nuevas_con_palabras_clave": sum(1 for m in nuevas if m["palabras_clave"]),
    }


if __name__ == "__main__":
    # Prueba independiente: no modifica el almacén
    from modules import analyzer, cisa

    try:
        catalogo = cisa.obtener_catalogo_cisa()
    except cisa.ErrorCISA as error:
        print(f"Aviso: sin catálogo KEV ({error}); se omite el cruce con KEV.")
        catalogo = []
    resultado = monitorear(catalogo, analyzer.cargar_inventario(), guardar=False)
    for e in resultado["estado_fuentes"]:
        detalle = f"{e['menciones']} menciones" if e["estado"] == "ok" else e["mensaje"]
        print(f"[{'OK' if e['estado'] == 'ok' else 'FALLO'}] {e['nombre']:<20} {detalle}")
    print("Resumen:", resultado["resumen"])
    for m in [m for m in resultado["nuevas"] if m["relevante"]][:10]:
        print(f"  {m['fecha'][:10]} {m['fuente']:<17} {', '.join(m['etiquetas'] + m['palabras_clave'])[:60]:<60} {m['titulo'][:70]}")
