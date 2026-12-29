/* ==========================================================================
   Investigador de Amenazas · Dashboard SOC (GitHub Pages)

   Lee los datos que publica `python3 -m modules.web` en docs/data/:
     data/manifest.json        índice de reportes publicados (más reciente primero)
     data/inventario.json      copia de config/inventario.ejemplo.json (inventario público de ejemplo)
     data/reportes/*.json|md   datos y boletines generados por main.py

   Solo muestra datos reales: si no hay datos, lo indica. Todo el texto que
   viene de fuentes externas (CISA, NVD, abuse.ch) se escapa antes de
   insertarlo en la página.
   ========================================================================== */
"use strict";

const RUTA_DATOS = "data/";
const DIAS_PLAZO_PROXIMO = 7;

// Severidad CVSS de NVD → nombre en español y peso para ordenar
const SEVERIDADES = {
  CRITICAL: { nombre: "Crítica", peso: 4 },
  HIGH: { nombre: "Alta", peso: 3 },
  MEDIUM: { nombre: "Media", peso: 2 },
  LOW: { nombre: "Baja", peso: 1 },
  NONE: { nombre: "Sin CVSS", peso: 0 },
};

// Criticidad de los activos del inventario → peso para ordenar
const PESO_CRITICIDAD = { CRITICA: 4, ALTA: 3, MEDIA: 2, BAJA: 1 };

// Columnas que se ordenan de mayor a menor en el primer clic
const ORDEN_DESCENDENTE = new Set(["severidad", "ransomware", "inventario"]);

/* --------------------------------------------------------------------------
   Utilidades puras (sin DOM): se pueden probar con Node
   -------------------------------------------------------------------------- */

/** Escapa texto para insertarlo en HTML. */
function esc(valor) {
  return String(valor ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Mayúsculas sin tildes ('Crítica' → 'CRITICA'). */
function normalizar(texto) {
  return String(texto ?? "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim().toUpperCase();
}

/** '2026-12-17' → '17/12/2026'. */
function fechaCorta(texto) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(texto ?? ""));
  return m ? `${m[3]}/${m[2]}/${m[1]}` : "—";
}

/** Clave de severidad de una vulnerabilidad ('CRITICAL'... o 'NONE'). */
function claveSeveridad(v) {
  const sev = String(v?.cvss?.severidad ?? "").toUpperCase();
  return sev in SEVERIDADES && sev !== "NONE" ? sev : "NONE";
}

/** True si NVD la clasifica como CRITICAL o su CVSS es ≥ 9.0. */
function esCritica(v) {
  return claveSeveridad(v) === "CRITICAL" || (Number(v?.cvss?.puntuacion) || 0) >= 9;
}

/** Días desde `hoy` hasta la fecha (negativo si ya pasó); null si no hay fecha. */
function diasHasta(texto, hoy = new Date()) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(texto ?? ""));
  if (!m) return null;
  const limite = Date.UTC(+m[1], +m[2] - 1, +m[3]);
  const base = Date.UTC(hoy.getFullYear(), hoy.getMonth(), hoy.getDate());
  return Math.round((limite - base) / 86400000);
}

/** Estado del plazo: { clase, texto } calculado a fecha de hoy. */
function plazo(v, hoy = new Date()) {
  const dias = diasHasta(v?.fecha_limite, hoy);
  if (dias === null) return { dias, clase: "tenue", texto: "Sin fecha límite" };
  if (dias < 0) return { dias, clase: "plazo-vencido", texto: `Vencida hace ${-dias} d` };
  if (dias === 0) return { dias, clase: "plazo-proximo", texto: "Vence hoy" };
  if (dias <= DIAS_PLAZO_PROXIMO) return { dias, clase: "plazo-proximo", texto: `Faltan ${dias} d` };
  return { dias, clase: "plazo-normal", texto: `Faltan ${dias} d` };
}

/** Activo más crítico afectado (modules/reporter.py los ordena así), o null. */
function activoPrincipal(v) {
  return (v?.activos_afectados || [])[0] || null;
}

/** Clave de tecnología afectada: 'Fabricante · Producto'. */
function tecnologia(v) {
  return `${v?.fabricante || "—"} · ${v?.producto || "—"}`;
}

/**
 * Lista de vulnerabilidades del reporte, con su origen y posición de prioridad.
 * Primero las del análisis del día (ya ordenadas por modules/analyzer.py) y,
 * si se pide, las de la línea base histórica.
 */
function listaVulnerabilidades(reporte, incluirLineaBase) {
  if (!reporte) return [];
  const lista = (reporte.vulnerabilidades || []).map((v) => ({ v, origen: "Análisis del día" }));
  if (incluirLineaBase) {
    for (const v of reporte.linea_base || []) lista.push({ v, origen: "Línea base" });
  }
  return lista.map((item, i) => ({ ...item, prioridad: i + 1 }));
}

/** Tecnologías presentes en el reporte (análisis y línea base), ordenadas. */
function opcionesTecnologia(reporte) {
  const todas = listaVulnerabilidades(reporte, true).map(({ v }) => tecnologia(v));
  return [...new Set(todas)].sort((a, b) => a.localeCompare(b, "es"));
}

/** Aplica búsqueda y filtros a la lista. */
function aplicarFiltros(lista, filtros) {
  const texto = String(filtros.texto || "").trim().toLowerCase();
  return lista.filter(({ v }) => {
    if (texto && !`${v.cve_id || ""} ${v.nombre || ""}`.toLowerCase().includes(texto)) return false;
    if (filtros.severidad && filtros.severidad !== "todas" && claveSeveridad(v) !== filtros.severidad) return false;
    if (filtros.tecnologia && filtros.tecnologia !== "todas" && tecnologia(v) !== filtros.tecnologia) return false;
    if (filtros.soloInventario && !v.afecta_inventario) return false;
    return true;
  });
}

/** Valor de ordenación de una columna. */
function valorOrden(item, columna, hoy) {
  const { v } = item;
  switch (columna) {
    case "cve": return v.cve_id || "";
    case "tecnologia": return tecnologia(v).toLowerCase();
    case "severidad": return SEVERIDADES[claveSeveridad(v)].peso * 100 + (Number(v.cvss?.puntuacion) || 0);
    case "ransomware": return v.uso_ransomware ? 1 : 0;
    case "inventario": return PESO_CRITICIDAD[normalizar(activoPrincipal(v)?.criticidad)] || 0;
    case "limite": { const d = plazo(v, hoy).dias; return d === null ? Infinity : d; }
    default: return item.prioridad;
  }
}

/** Ordena una copia de la lista. A igualdad, se mantiene la prioridad original. */
function ordenar(lista, orden, hoy = new Date()) {
  const signo = orden.asc ? 1 : -1;
  return [...lista].sort((a, b) => {
    const x = valorOrden(a, orden.columna, hoy);
    const y = valorOrden(b, orden.columna, hoy);
    if (x === y) return a.prioridad - b.prioridad;
    if (typeof x === "string") return signo * x.localeCompare(y, "es");
    if (x === Infinity) return 1;   // sin fecha, siempre al final
    if (y === Infinity) return -1;
    return signo * (x - y);
  });
}

/** Cifras de las tarjetas resumen. */
function resumen(reporte, inventario) {
  const vulns = reporte?.vulnerabilidades || [];
  const base = reporte?.linea_base || [];
  const enInventario = vulns.filter((v) => v.afecta_inventario);
  const activos = inventario?.activos || [];
  return {
    total: vulns.length,
    lineaBase: base.length,
    enInventario: enInventario.length,
    enInventarioCriticas: enInventario.filter(esCritica).length,
    baseEnInventario: base.filter((v) => v.afecta_inventario).length,
    ransomware: vulns.filter((v) => v.uso_ransomware).length,
    ransomwareEnInventario: enInventario.filter((v) => v.uso_ransomware).length,
    activos: activos.length,
    activosCriticos: activos.filter((a) => normalizar(a.criticidad) === "CRITICA").length,
  };
}

/* --- Conversor de Markdown → HTML (para el boletín de modules/reporter.py) --
   Propio y mínimo, sin librerías externas. Escapa TODO el texto primero y solo
   después aplica el formato, así el contenido nunca puede inyectar HTML.     */

function enlace(url, texto) {
  return `<a href="${url}" target="_blank" rel="noopener noreferrer">${texto}</a>`;
}

/** Formato en línea sobre texto YA escapado: código, enlaces, negrita, cursiva. */
function enLinea(textoEscapado) {
  const reservas = [];
  const reservar = (htmlSeguro) => { reservas.push(htmlSeguro); return `\u0000${reservas.length - 1}\u0000`; };
  let t = textoEscapado
    .replace(/`([^`]+)`/g, (_, codigo) => reservar(`<code>${codigo}</code>`))
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, (_, texto, url) => reservar(enlace(url, texto)))
    .replace(/&lt;(https?:\/\/.+?)&gt;/g, (_, url) => reservar(enlace(url, url)));
  t = t
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[\s(>])_(.+?)_(?=$|[\s.,;:)!?<])/g, "$1<em>$2</em>")
    .replace(/\\\|/g, "|");
  return t.replace(/\u0000(\d+)\u0000/g, (_, i) => reservas[Number(i)]);
}

/** Divide una fila de tabla Markdown en celdas (respeta '\|' escapado). */
function celdas(linea) {
  return linea.trim().replace(/^\|/, "").replace(/\|$/, "").split(/(?<!\\)\|/).map((c) => c.trim());
}

/** Convierte el Markdown del boletín en HTML seguro. */
function markdownAHtml(markdown) {
  const lineas = String(markdown ?? "").replace(/\r\n?/g, "\n").split("\n");
  const salida = [];
  let parrafo = [];
  const cerrarParrafo = () => {
    if (parrafo.length) salida.push(`<p>${enLinea(esc(parrafo.join(" ")))}</p>`);
    parrafo = [];
  };

  for (let i = 0; i < lineas.length;) {
    const linea = lineas[i];
    let m;
    if (!linea.trim()) { cerrarParrafo(); i++; continue; }

    if ((m = /^(#{1,4})\s+(.*)$/.exec(linea))) {
      cerrarParrafo();
      const nivel = m[1].length;
      salida.push(`<h${nivel}>${enLinea(esc(m[2]))}</h${nivel}>`);
      i++; continue;
    }
    if (/^-{3,}\s*$/.test(linea)) { cerrarParrafo(); salida.push("<hr>"); i++; continue; }

    if (linea.startsWith(">")) {
      cerrarParrafo();
      const cita = [];
      while (i < lineas.length && lineas[i].startsWith(">")) cita.push(lineas[i++].replace(/^>\s?/, ""));
      salida.push(`<blockquote><p>${enLinea(esc(cita.join(" ")))}</p></blockquote>`);
      continue;
    }

    if (linea.startsWith("|")) {
      cerrarParrafo();
      const filas = [];
      while (i < lineas.length && lineas[i].startsWith("|")) filas.push(celdas(lineas[i++]));
      const conCabecera = filas.length > 1 && filas[1].every((c) => /^:?-{3,}:?$/.test(c));
      const cabecera = conCabecera ? filas[0] : null;
      const cuerpo = conCabecera ? filas.slice(2) : filas;
      let tabla = "<table>";
      if (cabecera) tabla += `<thead><tr>${cabecera.map((c) => `<th>${enLinea(esc(c))}</th>`).join("")}</tr></thead>`;
      tabla += `<tbody>${cuerpo.map((f) => `<tr>${f.map((c) => `<td>${enLinea(esc(c))}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
      salida.push(tabla);
      continue;
    }

    if (/^\s*[-*]\s+/.test(linea)) {
      cerrarParrafo();
      // Lista con hasta dos niveles (sangría de 2 o más espacios = segundo nivel)
      let html = "<ul>";
      let subAbierta = false;
      let itemAbierto = false;
      while (i < lineas.length && (m = /^(\s*)[-*]\s+(.*)$/.exec(lineas[i]))) {
        const texto = enLinea(esc(m[2]));
        if (m[1].length < 2) {
          if (subAbierta) { html += "</ul>"; subAbierta = false; }
          if (itemAbierto) html += "</li>";
          html += `<li>${texto}`;
          itemAbierto = true;
        } else {
          if (!itemAbierto) { html += "<li>"; itemAbierto = true; }
          if (!subAbierta) { html += "<ul>"; subAbierta = true; }
          html += `<li>${texto}</li>`;
        }
        i++;
      }
      if (subAbierta) html += "</ul>";
      if (itemAbierto) html += "</li>";
      salida.push(html + "</ul>");
      continue;
    }

    parrafo.push(linea.trim());
    i++;
  }
  cerrarParrafo();
  return salida.join("\n");
}

/* --- Foros y menciones (monitoreo OSINT) --------------------------------- */

/** Minúsculas sin tildes, para buscar sin distinguir acentos. */
function plegar(texto) {
  return String(texto ?? "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

const VARIANTES = { a: "aáàâä", e: "eéèêë", i: "iíìîï", o: "oóòôö", u: "uúùûü", n: "nñ", c: "cç" };

/** Patrón de expresión regular que acepta el término con o sin tildes. */
function patronFlexible(termino) {
  return plegar(termino).split("").map((ch) => {
    const v = VARIANTES[ch];
    return v ? `[${v}${v.toUpperCase()}]` : ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }).join("");
}

/**
 * Resalta términos en un texto YA escapado. Solo palabras completas y nunca
 * dentro de una entidad HTML (&amp;, &lt;...).
 */
function resaltar(textoEscapado, terminos) {
  const validos = [...new Set((terminos || []).map((t) => String(t).trim()).filter((t) => t.length >= 2))]
    .sort((a, b) => b.length - a.length);
  if (!validos.length) return textoEscapado;
  const patron = new RegExp(
    `(?<![&#\\p{L}\\p{N}])(${validos.map((t) => patronFlexible(esc(t))).join("|")})(?![\\p{L}\\p{N};])`, "giu");
  return textoEscapado.replace(patron, "<mark>$1</mark>");
}

/** Fuentes presentes en las menciones, ordenadas. */
function opcionesFuente(menciones) {
  return [...new Set((menciones || []).map((m) => m.fuente).filter(Boolean))].sort((a, b) => a.localeCompare(b, "es"));
}

/** Filtros de la pestaña Foros y menciones. */
function filtrarMenciones(menciones, filtros) {
  const texto = plegar(filtros.texto || "").trim();
  return (menciones || []).filter((m) => {
    if (filtros.fuente && filtros.fuente !== "todas" && m.fuente !== filtros.fuente) return false;
    if (filtros.soloRansomware && !m.es_ransomware) return false;
    if (filtros.soloLatam && !m.region_latam) return false;
    if (filtros.soloInventario && !(m.activos_relacionados || []).length) return false;
    if (texto) {
      const campos = plegar([m.titulo, m.resumen, m.grupo, m.victima, m.sector, m.pais,
        ...(m.cves || []), ...(m.tecnologias || []), ...(m.palabras_clave || [])].join(" "));
      if (!campos.includes(texto)) return false;
    }
    return true;
  });
}

/* --- Fuentes y licencias ---------------------------------------------------- */

/** Filtra el registro de datasets por plataforma y estado. */
function filtrarFuentes(datasets, filtros) {
  return (datasets || []).filter((d) =>
    (!filtros.plataforma || filtros.plataforma === "todas" || d.plataforma === filtros.plataforma) &&
    (!filtros.estado || filtros.estado === "todos" || d.estado === filtros.estado));
}

/** Atribuciones que deben mostrarse: fuentes Aprobadas con texto y fuentes en vivo. */
function atribuciones(registro) {
  const datasets = (registro?.datasets || []).filter((d) => d.estado === "Aprobada" && d.texto_atribucion)
    .map((d) => ({ nombre: d.nombre, texto: d.texto_atribucion, url: d.url }));
  const vivas = (registro?.fuentes_en_vivo || []).filter((f) => f.atribucion)
    .map((f) => ({ nombre: f.nombre, texto: f.atribucion, url: f.url }));
  return vivas.concat(datasets);
}

/* --------------------------------------------------------------------------
   Interfaz (DOM)
   -------------------------------------------------------------------------- */

const estado = {
  manifiesto: null,
  inventario: null,
  reporte: null,
  infoReporte: null,
  menciones: null,
  fuentes: null,
  orden: { columna: "prioridad", asc: true },
  visibles: [],
};

const $ = (selector) => document.querySelector(selector);

/** Descarga un recurso de data/ sin caché (siempre el último publicado). */
async function descargar(ruta, comoTexto = false) {
  const respuesta = await fetch(RUTA_DATOS + ruta, { cache: "no-store" });
  if (!respuesta.ok) throw new Error(`${ruta}: HTTP ${respuesta.status}`);
  return comoTexto ? respuesta.text() : respuesta.json();
}

/** Muestra un mensaje claro cuando no hay datos o la carga falla. */
function mostrarSinDatos(titulo, detalleHtml) {
  const caja = $("#sin-datos");
  caja.innerHTML = `<strong>${esc(titulo)}</strong><br>${detalleHtml}`;
  caja.hidden = false;
}

function insignia(texto, clase) {
  return `<span class="insignia ${clase}">${esc(texto)}</span>`;
}

function insigniaSeveridad(v) {
  const clave = claveSeveridad(v);
  const puntuacion = v.cvss?.puntuacion;
  return insignia(clave === "NONE" ? "Sin CVSS" : `${SEVERIDADES[clave].nombre} · ${puntuacion}`, `sev-${clave}`);
}

/** Tarjetas resumen. */
function pintarTarjetas() {
  const r = resumen(estado.reporte, estado.inventario);
  const fijar = (id, valor, detalle) => { $(`#${id}`).textContent = valor; $(`#${id}-detalle`).textContent = detalle; };

  if (estado.reporte) {
    const base = r.lineaBase ? ` · +${r.lineaBase} en línea base` : "";
    fijar("t-total", r.total, `Del análisis del ${fechaCorta(estado.infoReporte.fecha)}${base}`);
    fijar("t-inventario", r.enInventario,
      `${r.enInventarioCriticas} con CVSS crítico` + (r.baseEnInventario ? ` · +${r.baseEnInventario} históricas` : ""));
    fijar("t-ransomware", r.ransomware, `${r.ransomwareEnInventario} en nuestro inventario`);
  } else {
    for (const id of ["t-total", "t-inventario", "t-ransomware"]) fijar(id, "—", "Sin análisis disponible");
  }
  if (estado.inventario) fijar("t-activos", r.activos, `${r.activosCriticos} de criticidad CRÍTICA`);
  else fijar("t-activos", "—", "Inventario no disponible");
}

/** Opciones del filtro de tecnología. */
function pintarOpcionesTecnologia() {
  const selector = $("#f-tecnologia");
  const actual = selector.value;
  selector.innerHTML = `<option value="todas">Todas</option>` +
    opcionesTecnologia(estado.reporte).map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
  selector.value = [...selector.options].some((o) => o.value === actual) ? actual : "todas";
}

/** Tabla de vulnerabilidades con filtros y orden. */
function pintarTabla() {
  const cuerpo = $("#tabla-vulnerabilidades tbody");
  const incluirBase = $("#f-linea-base").checked;
  const todas = listaVulnerabilidades(estado.reporte, incluirBase);
  const filtros = {
    texto: $("#f-texto").value,
    severidad: $("#f-severidad").value,
    tecnologia: $("#f-tecnologia").value,
    soloInventario: $("#f-inventario").checked,
  };
  estado.visibles = ordenar(aplicarFiltros(todas, filtros), estado.orden);

  document.querySelectorAll("#tabla-vulnerabilidades th[data-orden]").forEach((th) => {
    th.classList.toggle("orden-asc", th.dataset.orden === estado.orden.columna && estado.orden.asc);
    th.classList.toggle("orden-desc", th.dataset.orden === estado.orden.columna && !estado.orden.asc);
  });

  $("#conteo-tabla").textContent = estado.reporte
    ? `Mostrando ${estado.visibles.length} de ${todas.length} vulnerabilidades.`
    : "";

  if (!estado.reporte) {
    cuerpo.innerHTML = `<tr class="vacia"><td colspan="8">Todavía no hay datos de análisis.</td></tr>`;
    return;
  }
  if (!estado.visibles.length) {
    cuerpo.innerHTML = `<tr class="vacia"><td colspan="8">Ninguna vulnerabilidad coincide con los filtros.</td></tr>`;
    return;
  }

  cuerpo.innerHTML = estado.visibles.map(({ v, origen, prioridad }, indice) => {
    const activo = activoPrincipal(v);
    const p = plazo(v);
    return `<tr data-indice="${indice}" class="${v.afecta_inventario ? "fila-inventario" : ""}" tabindex="0">
      <td class="tenue">${prioridad}${origen === "Línea base" ? " <span class=\"tenue\">·LB</span>" : ""}</td>
      <td class="cve">${esc(v.cve_id)}</td>
      <td>${esc(tecnologia(v))}</td>
      <td class="nombre">${esc(v.nombre)}</td>
      <td>${insigniaSeveridad(v)}</td>
      <td>${v.uso_ransomware ? insignia("Ransomware", "ins-ransomware") : '<span class="tenue">No reportado</span>'}</td>
      <td>${activo ? insignia(`${activo.id} · ${activo.criticidad}`, `crit-${esc(normalizar(activo.criticidad))}`) : '<span class="tenue">—</span>'}</td>
      <td><span class="${p.clase}">${esc(v.fecha_limite || "—")}</span><span class="plazo-sub">${esc(p.texto)}</span></td>
    </tr>`;
  }).join("");
}

/** Panel lateral con el detalle de una vulnerabilidad. */
/** Texto del conteo de PoC públicos (sin enlazar exploits, solo la ficha del dataset). */
function textoPoc(poc) {
  if (!poc) return "";
  if (!poc.cantidad) return "Sin pruebas de concepto públicas conocidas";
  const ficha = /^https:\/\/github\.com\/nomi-sec\//.test(poc.fuente || "") ? ` · ${enlace(esc(poc.fuente), "ver lista")}` : "";
  return `${esc(poc.cantidad)} repositorios · máx. ${esc(poc.estrellas_max)} ⭐ · última actividad ${esc(fechaCorta(poc.ultima_actividad))}${ficha}`;
}

function abrirDetalle(item) {
  const { v, origen } = item;
  const p = plazo(v);
  const descripcion = v.descripcion_nvd || v.descripcion_cisa || "Sin descripción disponible.";
  const enIngles = !v.descripcion_nvd || v.idioma_descripcion_nvd !== "es";
  const activos = (v.activos_afectados || []).map((a) =>
    `<li>${insignia(a.criticidad, `crit-${esc(normalizar(a.criticidad))}`)} ${esc(a.id)} · ${esc(a.fabricante)} ${esc(a.producto)}
     <span class="tenue">(${esc(a.motivo || "")})</span></li>`).join("");
  const referencias = (v.referencias || []).filter((r) => /^https?:\/\//.test(r.url || "")).slice(0, 6)
    .map((r) => `<li>${enlace(esc(r.url), esc(r.url))}</li>`).join("");
  const campo = (titulo, contenido) => contenido ? `<div class="campo"><dt>${esc(titulo)}</dt><dd>${contenido}</dd></div>` : "";

  $("#detalle-contenido").innerHTML = `
    <h3 id="detalle-titulo">${esc(v.cve_id)}</h3>
    <p class="nombre-detalle">${esc(v.nombre)}</p>
    <div class="insignias">
      ${insigniaSeveridad(v)}
      ${v.uso_ransomware ? insignia("Ransomware confirmado", "ins-ransomware") : ""}
      ${v.poc_publicos?.cantidad ? insignia(`PoC públicos: ${v.poc_publicos.cantidad}`, "ins-inv") : ""}
      ${v.afecta_inventario ? insignia(v.prioridad_interna || "En inventario", "ins-activo") : insignia("Externa al inventario", "sev-NONE")}
      ${insignia(origen, "sev-NONE")}
    </div>
    <dl>
      ${campo("Tecnología", esc(tecnologia(v)))}
      ${campo("Activos afectados", activos ? `<ul>${activos}</ul>` : "")}
      ${campo("Fecha límite de corrección (CISA)", `<span class="${p.clase}">${esc(v.fecha_limite || "—")}</span> · ${esc(p.texto)}`)}
      ${campo("Incorporada al KEV", esc(fechaCorta(v.fecha_incorporacion_kev)))}
      ${campo("PoC públicos (PoC-in-GitHub, CC0-1.0)", textoPoc(v.poc_publicos))}
      ${campo(`Descripción${enIngles ? " (en inglés)" : ""}`, esc(descripcion))}
      ${campo("Vector CVSS", v.cvss?.vector ? `<code>${esc(v.cvss.vector)}</code> <span class="tenue">v${esc(v.cvss.version)}</span>` : "")}
      ${campo("Acción requerida (CISA, en inglés)", esc(v.accion_requerida || "No indicada"))}
      ${campo("Referencias", referencias ? `<ul>${referencias}</ul>` : "")}
      ${campo("Aviso", v.nvd_error ? esc(`Datos de NVD no disponibles: ${v.nvd_error}`) : "")}
    </dl>`;
  $("#detalle").classList.add("abierto");
  $("#detalle").setAttribute("aria-hidden", "false");
  $("#fondo-detalle").hidden = false;
  $("#cerrar-detalle").focus();
}

function cerrarDetalle() {
  $("#detalle").classList.remove("abierto");
  $("#detalle").setAttribute("aria-hidden", "true");
  $("#fondo-detalle").hidden = true;
}

/** Boletín diario del análisis seleccionado. */
function pintarBoletin(markdown) {
  const contenedor = $("#boletin");
  const descarga = $("#boletin-descarga");
  if (!estado.infoReporte) {
    contenedor.innerHTML = '<div class="vacio"><strong>Todavía no hay boletines publicados.</strong></div>';
    descarga.hidden = true;
    return;
  }
  if (markdown === null) {
    contenedor.innerHTML = '<div class="vacio"><strong>Este análisis no tiene boletín asociado.</strong></div>';
    descarga.hidden = true;
    return;
  }
  const nombre = estado.infoReporte.boletin.split("/").pop();
  $("#boletin-nombre").textContent = nombre;
  descarga.href = RUTA_DATOS + estado.infoReporte.boletin;
  descarga.setAttribute("download", nombre);
  descarga.hidden = false;
  contenedor.innerHTML = markdownAHtml(markdown);
}

/** Inventario vigilado con el número de vulnerabilidades por activo. */
function pintarInventario() {
  const cuerpo = $("#tabla-inventario tbody");
  const activos = estado.inventario?.activos || [];
  if (!activos.length) {
    cuerpo.innerHTML = `<tr class="vacia"><td colspan="7">${estado.inventario ? "El inventario no tiene activos." : "Inventario no disponible."}</td></tr>`;
    $("#nota-inventario").textContent = "";
    return;
  }
  const contar = (lista, id) => lista.filter((v) => (v.activos_afectados || []).some((a) => a.id === id)).length;
  const vulns = estado.reporte?.vulnerabilidades || [];
  const base = estado.reporte?.linea_base || [];
  cuerpo.innerHTML = activos.map((a) => {
    const n = contar(vulns, a.id);
    const nb = contar(base, a.id);
    const total = estado.reporte ? `${n}${nb ? ` <span class="tenue">(+${nb} línea base)</span>` : ""}` : '<span class="tenue">—</span>';
    return `<tr><td class="cve">${esc(a.id)}</td><td>${esc(a.fabricante)}</td><td>${esc(a.producto)}</td>
      <td>${esc(a.version)}</td><td>${esc(a.categoria)}</td>
      <td>${insignia(a.criticidad, `crit-${esc(normalizar(a.criticidad))}`)}</td><td>${total}</td></tr>`;
  }).join("");
  const sinVersion = activos.filter((a) => ["", "POR_DEFINIR"].includes(String(a.version ?? "").toUpperCase()));
  $("#nota-inventario").textContent = sinVersion.length
    ? `${sinVersion.length} activo(s) sin versión definida: el cruce es por fabricante y producto, así que no puede confirmar si la versión instalada está afectada.`
    : "";
}

/** Cabecera: organización, estado del análisis y fecha de publicación. */
function pintarCabecera() {
  const org = estado.manifiesto?.organizacion || estado.inventario?.organizacion;
  $("#organizacion").textContent = `Centro de ciberinteligencia${org ? ` · ${org}` : ""}`;
  const pill = $("#estado-analisis");
  if (estado.infoReporte) {
    const hora = String(estado.infoReporte.generado || "").slice(11, 16);
    const simulacion = estado.infoReporte.simulacion;
    pill.textContent = `Análisis ${fechaCorta(estado.infoReporte.fecha)}${hora ? ` · ${hora}` : ""}${simulacion ? " · simulación" : ""}`;
    pill.className = `pastilla ${simulacion ? "pastilla-ambar" : "pastilla-verde"}`;
  } else {
    pill.textContent = "Sin análisis disponible";
    pill.className = "pastilla pastilla-gris";
  }
  if (estado.manifiesto?.publicado) {
    $("#pie-publicado").textContent =
      `Datos publicados: ${fechaCorta(estado.manifiesto.publicado)} ${estado.manifiesto.publicado.slice(11, 16)} · Fuentes: CISA KEV · NVD · OSINT (medios, comunidad, ransomware.live) · PoC-in-GitHub · ver «Fuentes y licencias»`;
  }
}

/** Estado de cada fuente OSINT en la última ejecución. */
function pintarEstadoFuentes() {
  const fuentes = estado.menciones?.estado_fuentes || [];
  $("#estado-fuentes").innerHTML = fuentes.map((f) => {
    const ok = f.estado === "ok";
    const detalle = ok ? `${f.menciones} menciones` : f.mensaje;
    return `<span class="chip ${ok ? "chip-ok" : "chip-error"}" title="${esc(detalle)}">${esc(f.nombre)}${ok ? ` · ${esc(f.menciones)}` : " · no disponible"}</span>`;
  }).join("");
}

/** Tabla de menciones con filtros. */
const MAX_FILAS_MENCIONES = 500;
function pintarMenciones() {
  const cuerpo = $("#tabla-menciones tbody");
  if (!estado.menciones) {
    cuerpo.innerHTML = '<tr class="vacia"><td colspan="7">Todavía no hay menciones publicadas. Se generan con el boletín diario (paso de monitoreo OSINT).</td></tr>';
    $("#conteo-menciones").textContent = "";
    return;
  }
  const todas = estado.menciones.menciones || [];
  const filtradas = filtrarMenciones(todas, {
    texto: $("#m-texto").value,
    fuente: $("#m-fuente").value,
    soloRansomware: $("#m-ransomware").checked,
    soloLatam: $("#m-latam").checked,
    soloInventario: $("#m-inventario").checked,
  });
  const actualizado = estado.menciones.actualizado ? ` · actualizado ${fechaCorta(estado.menciones.actualizado)} ${estado.menciones.actualizado.slice(11, 16)} UTC` : "";
  $("#conteo-menciones").textContent =
    `Mostrando ${Math.min(filtradas.length, MAX_FILAS_MENCIONES)} de ${filtradas.length} menciones filtradas ` +
    `(${todas.length} en la ventana de ${estado.menciones.dias_retencion || 14} días${actualizado}).`;
  if (!filtradas.length) {
    cuerpo.innerHTML = '<tr class="vacia"><td colspan="7">Ninguna mención coincide con los filtros.</td></tr>';
    return;
  }
  cuerpo.innerHTML = filtradas.slice(0, MAX_FILAS_MENCIONES).map((m) => {
    const claves = m.palabras_clave || [];
    const href = /^https?:\/\//.test(m.enlace || "") ? esc(m.enlace) : "";
    const titulo = resaltar(esc(m.titulo), claves);
    const verificacion = m.verificacion === "Sin verificar"
      ? insignia("Sin verificar", "ins-sinverif") : insignia(m.verificacion || "Fuente", "ins-medio");
    const cves = (m.cves || []).map((c) => `<span class="mini ${(m.cves_kev || []).includes(c) ? "kev" : ""}"${(m.cves_kev || []).includes(c) ? ' title="En CISA KEV"' : ""}>${esc(c)}</span>`);
    const tecnologias = (m.tecnologias || []).map((x) => `<span class="mini">${resaltar(esc(x), claves)}</span>`);
    const etiquetas = (m.etiquetas || []).map((e) => {
      if (e === "Relacionado con inventario") return insignia(`Inventario · ${(m.activos_relacionados || []).join(", ")}`, "ins-inv");
      if (e === "Relacionado con KEV") return insignia("KEV", "ins-kev");
      return "";
    }).join(" ");
    return `<tr>
      <td class="tenue">${esc(fechaCorta(m.fecha))}<span class="plazo-sub">${esc(String(m.fecha || "").slice(11, 16))}</span></td>
      <td>${esc(m.fuente)}<br>${verificacion}</td>
      <td>${href ? `<a class="mencion-titulo" href="${href}" target="_blank" rel="noopener noreferrer">${titulo}</a>` : titulo}
        <span class="mencion-resumen">${resaltar(esc(m.resumen), claves)}</span></td>
      <td>${m.grupo ? `<strong>${esc(m.grupo)}</strong>` : '<span class="tenue">—</span>'}${m.victima ? `<br>${resaltar(esc(m.victima), claves)}` : ""}</td>
      <td>${m.pais ? esc(m.pais) : '<span class="tenue">—</span>'}${m.region_latam ? " 🌎" : ""}${m.sector ? `<br><span class="tenue">${resaltar(esc(m.sector), claves)}</span>` : ""}</td>
      <td><div class="lista-mini">${cves.concat(tecnologias).join("") || '<span class="tenue">—</span>'}</div></td>
      <td>${etiquetas}${m.es_ransomware ? ` ${insignia("Ransomware", "ins-ransomware")}` : ""}</td>
    </tr>`;
  }).join("");
}

/** Opciones del filtro de fuentes. */
function pintarOpcionesFuente() {
  $("#m-fuente").innerHTML = '<option value="todas">Todas</option>' +
    opcionesFuente(estado.menciones?.menciones).map((f) => `<option value="${esc(f)}">${esc(f)}</option>`).join("");
}

/** Pestaña Fuentes y licencias. */
function pintarFuentes() {
  const registro = estado.fuentes;
  const cuerpo = $("#tabla-fuentes tbody");
  if (!registro) {
    $("#resumen-fuentes").textContent = "El registro de licencias no está publicado (se genera desde fuentes_datasets.yaml).";
    cuerpo.innerHTML = '<tr class="vacia"><td colspan="8">Sin registro de fuentes.</td></tr>';
    return;
  }
  const r = registro.resumen || {};
  const e = r.por_estado || {};
  $("#resumen-fuentes").textContent =
    `${r.total || 0} datasets evaluados: ${e.Aprobada || 0} aprobados, ${e.Pendiente || 0} pendientes, ${e.Rechazada || 0} rechazados. ` +
    `Integrados en el boletín diario: ${(r.integradas || []).join(", ") || "ninguno"}.` +
    ((registro.validacion || []).length ? ` ⚠️ La validación tiene ${registro.validacion.length} error(es).` : " Validación de licencias correcta.");
  $("#lista-atribuciones").innerHTML = atribuciones(registro).map((a) =>
    `<li><strong>${esc(a.nombre)}</strong>: ${esc(a.texto)}</li>`).join("");
  const filas = filtrarFuentes(registro.datasets, { plataforma: $("#f-plataforma").value, estado: $("#f-estado").value });
  const integracion = { automatica: "Boletín diario", en_vivo: "En vivo (API oficial)", candidato_entrenamiento: "Candidato (entrenamiento)", ninguna: "—" };
  cuerpo.innerHTML = filas.length ? filas.map((d) => {
    const href = /^https:\/\//.test(d.url || "") ? esc(d.url) : "";
    const licencia = /^https?:\/\//.test(d.url_licencia || "")
      ? `<a href="${esc(d.url_licencia)}" target="_blank" rel="noopener noreferrer">${esc(d.licencia)}</a>` : esc(d.licencia);
    return `<tr>
      <td>${href ? `<a class="mencion-titulo" href="${href}" target="_blank" rel="noopener noreferrer">${esc(d.nombre)}</a>` : esc(d.nombre)}
        <span class="motivo">${esc(d.notas || "")}</span></td>
      <td>${esc(d.plataforma)}</td>
      <td>${esc(d.tipo_dato)}<span class="plazo-sub">${esc(d.formato || "")} · ${esc(d.tamano || "")}</span></td>
      <td>${licencia}<span class="plazo-sub">verificada ${esc(fechaCorta(d.fecha_verificacion))}</span></td>
      <td>${esc(d.uso_comercial)}</td>
      <td>${esc(d.exige_atribucion)}</td>
      <td>${insignia(d.estado, `ins-${String(d.estado).toLowerCase()}`)}</td>
      <td class="tenue">${esc(integracion[d.integracion] || d.integracion)}</td>
    </tr>`;
  }).join("") : '<tr class="vacia"><td colspan="8">Ninguna fuente coincide con los filtros.</td></tr>';
}

/** Carga y muestra un reporte del índice. */
async function seleccionarReporte(indice) {
  estado.infoReporte = estado.manifiesto.reportes[indice];
  $("#sin-datos").hidden = true;
  let boletin = null;
  try {
    estado.reporte = await descargar(estado.infoReporte.datos);
    if (estado.infoReporte.boletin) boletin = await descargar(estado.infoReporte.boletin, true);
  } catch (error) {
    estado.reporte = null;
    mostrarSinDatos("No se pudo cargar el análisis seleccionado.", esc(error.message));
  }
  const base = estado.reporte?.linea_base || [];
  $("#control-linea-base").hidden = !base.length;
  $("#f-linea-base-texto").textContent = `Incluir línea base (${base.length} históricas)`;
  if (!base.length) $("#f-linea-base").checked = false;

  pintarCabecera();
  pintarTarjetas();
  pintarOpcionesTecnologia();
  pintarTabla();
  pintarBoletin(boletin);
  pintarInventario();
}

/** Eventos de la interfaz. */
function conectarEventos() {
  for (const id of ["#f-texto"]) $(id).addEventListener("input", pintarTabla);
  for (const id of ["#f-severidad", "#f-tecnologia", "#f-inventario", "#f-linea-base"]) $(id).addEventListener("change", pintarTabla);
  $("#selector-reporte").addEventListener("change", (e) => seleccionarReporte(Number(e.target.value)));
  $("#m-texto").addEventListener("input", pintarMenciones);
  for (const id of ["#m-fuente", "#m-ransomware", "#m-latam", "#m-inventario"]) $(id).addEventListener("change", pintarMenciones);
  for (const id of ["#f-plataforma", "#f-estado"]) $(id).addEventListener("change", pintarFuentes);

  document.querySelectorAll("#tabla-vulnerabilidades th[data-orden]").forEach((th) => {
    th.addEventListener("click", () => {
      const columna = th.dataset.orden;
      estado.orden = estado.orden.columna === columna
        ? { columna, asc: !estado.orden.asc }
        : { columna, asc: !ORDEN_DESCENDENTE.has(columna) };
      pintarTabla();
    });
  });

  const tabla = $("#tabla-vulnerabilidades tbody");
  const abrirFila = (fila) => fila?.dataset.indice !== undefined && abrirDetalle(estado.visibles[Number(fila.dataset.indice)]);
  tabla.addEventListener("click", (e) => abrirFila(e.target.closest("tr")));
  tabla.addEventListener("keydown", (e) => { if (e.key === "Enter") abrirFila(e.target.closest("tr")); });
  $("#cerrar-detalle").addEventListener("click", cerrarDetalle);
  $("#fondo-detalle").addEventListener("click", cerrarDetalle);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") cerrarDetalle(); });

  document.querySelectorAll(".pestana").forEach((boton) => {
    boton.addEventListener("click", () => {
      document.querySelectorAll(".pestana").forEach((b) => {
        const activa = b === boton;
        b.classList.toggle("activa", activa);
        b.setAttribute("aria-selected", String(activa));
        $(`#${b.dataset.panel}`).hidden = !activa;
      });
    });
  });
}

/** Punto de entrada. */
async function iniciar() {
  conectarEventos();
  pintarTarjetas();
  pintarTabla();
  pintarInventario();
  pintarMenciones();

  if (location.protocol === "file:") {
    mostrarSinDatos("Abra la web con un servidor web.",
      "Los navegadores no permiten leer datos locales desde <code>file://</code>. Ejecute " +
      "<code>python3 -m modules.web</code> y después <code>python3 -m http.server -d docs 8000</code>.");
    pintarCabecera();
    return;
  }

  try {
    estado.manifiesto = await descargar("manifest.json");
  } catch {
    mostrarSinDatos("Todavía no hay datos publicados.",
      "Genere un análisis con <code>python3 main.py</code> y publíquelo con <code>python3 -m modules.web</code>. " +
      "En GitHub Pages, los datos se publican en cada ejecución del workflow diario.");
    pintarCabecera();
    pintarBoletin(null);
    return;
  }
  try {
    estado.inventario = await descargar("inventario.json");
  } catch {
    estado.inventario = null;
  }
  // Menciones OSINT: independientes del análisis seleccionado (ventana de varios días)
  try {
    estado.menciones = estado.manifiesto.menciones ? await descargar(estado.manifiesto.menciones) : null;
  } catch {
    estado.menciones = null;
  }
  pintarEstadoFuentes();
  pintarOpcionesFuente();
  pintarMenciones();
  // Registro de fuentes y licencias
  try {
    estado.fuentes = estado.manifiesto.fuentes ? await descargar(estado.manifiesto.fuentes) : null;
  } catch {
    estado.fuentes = null;
  }
  const plataformas = [...new Set((estado.fuentes?.datasets || []).map((d) => d.plataforma))].sort();
  $("#f-plataforma").innerHTML = '<option value="todas">Todas</option>' + plataformas.map((p) => `<option>${esc(p)}</option>`).join("");
  pintarFuentes();

  const reportes = estado.manifiesto.reportes || [];
  const selector = $("#selector-reporte");
  if (!reportes.length) {
    selector.innerHTML = "<option>Sin análisis</option>";
    mostrarSinDatos("Todavía no hay análisis publicados.",
      "Ejecute <code>python3 main.py</code> (o el workflow diario) para generar el primer reporte.");
    pintarCabecera();
    pintarTarjetas();
    pintarInventario();
    pintarBoletin(null);
    return;
  }
  selector.innerHTML = reportes.map((r, i) => {
    const etiqueta = `${fechaCorta(r.fecha)}${r.numero > 1 ? ` · ejecución ${r.numero}` : ""}${r.simulacion ? " · simulación" : ""}`;
    return `<option value="${i}">${esc(etiqueta)}</option>`;
  }).join("");
  selector.disabled = false;
  await seleccionarReporte(0);
}

// En Node (pruebas) se exportan las funciones puras; en el navegador se inicia la app
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    esc, normalizar, fechaCorta, claveSeveridad, esCritica, diasHasta, plazo, tecnologia,
    listaVulnerabilidades, opcionesTecnologia, aplicarFiltros, ordenar, resumen, markdownAHtml, enLinea,
    plegar, patronFlexible, resaltar, opcionesFuente, filtrarMenciones, filtrarFuentes, atribuciones, textoPoc,
  };
}
if (typeof document !== "undefined") document.addEventListener("DOMContentLoaded", iniciar);
