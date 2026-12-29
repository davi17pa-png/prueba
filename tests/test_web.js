// Pruebas de las funciones puras de docs/app.js (node --test tests/test_web.js)
const test = require("node:test");
const assert = require("node:assert/strict");
const app = require("../docs/app.js");

const MENCIONES = [
  { fuente: "BleepingComputer", titulo: "Akira ataca FortiOS", resumen: "", es_ransomware: true, region_latam: false,
    activos_relacionados: ["ACT-001"], cves: ["CVE-2022-42475"], tecnologias: ["FortiOS"], palabras_clave: ["FortiOS"] },
  { fuente: "ransomware.live", titulo: "qilin reclama víctima", victima: "empresa[.]com[.]co", es_ransomware: true,
    region_latam: true, pais: "CO", activos_relacionados: [], cves: [], tecnologias: [], palabras_clave: [] },
  { fuente: "The Hacker News", titulo: "Campaña en Bogotá", resumen: "phishing", es_ransomware: false,
    region_latam: true, activos_relacionados: [], cves: [], tecnologias: [], palabras_clave: ["Colombia"] },
];

test("resaltar: palabra completa, sin tildes y sin romper entidades", () => {
  assert.equal(app.resaltar(app.esc("Ataque en BOGOTA y Bogotá"), ["Bogotá"]),
    "Ataque en <mark>BOGOTA</mark> y <mark>Bogotá</mark>");
  assert.equal(app.resaltar(app.esc("Marcali"), ["Cali"]), "Marcali");
  assert.equal(app.resaltar(app.esc("A & B <amp>"), ["amp", "lt"]), "A &amp; B &lt;<mark>amp</mark>&gt;");
  assert.equal(app.resaltar(app.esc("<script>"), ["script"]), "&lt;<mark>script</mark>&gt;");
  assert.equal(app.resaltar("texto", []), "texto");
  assert.equal(app.resaltar(app.esc("Exchange Server (2019)"), ["Exchange Server", "a.b"]), "<mark>Exchange Server</mark> (2019)");
});

test("filtrarMenciones: fuente, ransomware, latam, inventario y búsqueda", () => {
  const f = (filtros) => app.filtrarMenciones(MENCIONES, filtros).map((m) => m.fuente);
  assert.equal(f({}).length, 3);
  assert.deepEqual(f({ fuente: "ransomware.live" }), ["ransomware.live"]);
  assert.deepEqual(f({ soloRansomware: true }), ["BleepingComputer", "ransomware.live"]);
  assert.deepEqual(f({ soloLatam: true }), ["ransomware.live", "The Hacker News"]);
  assert.deepEqual(f({ soloInventario: true }), ["BleepingComputer"]);
  assert.deepEqual(f({ texto: "bogota" }), ["The Hacker News"]);
  assert.deepEqual(f({ texto: "cve-2022-42475" }), ["BleepingComputer"]);
  assert.deepEqual(f({ soloLatam: true, soloRansomware: true }), ["ransomware.live"]);
});

test("opcionesFuente: únicas y ordenadas", () => {
  assert.deepEqual(app.opcionesFuente(MENCIONES), ["BleepingComputer", "ransomware.live", "The Hacker News"]);
  assert.deepEqual(app.opcionesFuente(null), []);
});

test("fuentes y licencias: filtros y atribuciones", () => {
  const registro = {
    datasets: [
      { nombre: "A", plataforma: "GitHub", estado: "Aprobada", texto_atribucion: "A, MIT", url: "https://a" },
      { nombre: "B", plataforma: "Kaggle", estado: "Rechazada", texto_atribucion: "", url: "https://b" },
      { nombre: "C", plataforma: "Kaggle", estado: "Aprobada", texto_atribucion: "", url: "https://c" },
    ],
    fuentes_en_vivo: [{ nombre: "CISA", atribucion: "Fuente: CISA", url: "https://cisa" }],
  };
  const nombres = (l) => l.map((d) => d.nombre);
  assert.deepEqual(nombres(app.filtrarFuentes(registro.datasets, { plataforma: "Kaggle" })), ["B", "C"]);
  assert.deepEqual(nombres(app.filtrarFuentes(registro.datasets, { estado: "Aprobada" })), ["A", "C"]);
  assert.deepEqual(nombres(app.filtrarFuentes(registro.datasets, { plataforma: "todas", estado: "todos" })), ["A", "B", "C"]);
  assert.deepEqual(nombres(app.atribuciones(registro)), ["CISA", "A"], "solo Aprobadas con texto y fuentes en vivo");
  assert.deepEqual(app.atribuciones(null), []);
});
