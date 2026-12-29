"""Pruebas sin red de modules/osint.py (python3 -m unittest discover -s tests)."""

import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from modules import osint

RSS = """<?xml version="1.0"?><rss version="2.0"><channel><title>Medio</title>
<item><title>Fortinet parchea FortiOS por CVE-2022-42475 explotada en Colombia</title>
<link>https://medio.example/nota-1?utm_source=rss#arriba</link>
<pubDate>Mon, 28 Dec 2026 10:00:00 GMT</pubDate>
<description><![CDATA[<p>El grupo <b>Akira</b> usa ransomware contra FortiOS.</p>]]></description></item>
<item><title>Duplicada</title><link>https://medio.example/nota-1/</link>
<pubDate>Mon, 28 Dec 2026 11:00:00 GMT</pubDate><description>x</description></item>
<item><title>Play store y fog en Android</title><link>https://medio.example/nota-2</link>
<pubDate>Mon, 28 Dec 2026 12:00:00 GMT</pubDate><description>Sin relación.</description></item>
</channel></rss>""".encode()

ATOM = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Comunidad</title>
<entry><title>Exchange Server 0-day PoC</title><link href="https://comunidad.example/p/1"/>
<updated>2026-12-27T08:00:00Z</updated><summary>Discusion CVE-2021-26855</summary></entry></feed>""".encode()

ATOM_BLOQUEADO = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Not Found</title></feed>""".encode()

RANSOMWARE = json.dumps([
    {"group": "qilin", "victim": "empresa.com.co", "activity": "Healthcare", "country": "CO",
     "discovered": "2026-12-28T09:00:00+00:00", "url": "https://www.ransomware.live/id/abc",
     "claim_url": "http://xxxxxxxx.onion/empresa", "screenshot": "https://images.ransomware.live/x.png",
     "domain": "empresa.com.co", "description": "Texto del atacante con datos robados"},
    {"group": "x", "victim": "y", "url": "http://zzzz.onion/y"},
]).encode()

KEV = [{"cveID": "CVE-2022-42475", "vendorProject": "Fortinet", "product": "FortiOS",
        "vulnerabilityName": "Fortinet FortiOS Heap-Based Buffer Overflow"},
       {"cveID": "CVE-2021-26855", "vendorProject": "Microsoft", "product": "Exchange Server",
        "vulnerabilityName": "Microsoft Exchange Server SSRF"}]
ACTIVOS = [{"id": "ACT-001", "fabricante": "Fortinet", "producto": "FortiOS", "criticidad": "CRITICA"},
           {"id": "ACT-002", "fabricante": "Microsoft", "producto": "Exchange Server", "criticidad": "ALTA"}]
CLAVES = {"organizacion": ["Mi Empresa"], "paises": ["Colombia"], "sectores": ["Healthcare"],
          "fabricantes": ["Fortinet"], "productos": ["FortiOS"], "adicionales": []}

MEDIO_F = {"id": "medio", "nombre": "Medio", "categoria": osint.MEDIO}
COMUNIDAD_F = {"id": "comunidad", "nombre": "Comunidad", "categoria": osint.COMUNIDAD}
RANSOM_F = {"id": "ransomware_live", "nombre": "ransomware.live", "categoria": osint.RECLAMOS}


class PruebasUtilidades(unittest.TestCase):
    def test_normalizar_enlace(self):
        self.assertEqual(osint.normalizar_enlace("HTTPS://Medio.Example/a/?utm_source=x&id=3#f"),
                         "https://medio.example/a?id=3")
        self.assertEqual(osint.normalizar_enlace("http://abc.onion/x"), "")
        self.assertEqual(osint.normalizar_enlace("javascript:alert(1)"), "")

    def test_neutralizar_dominio(self):
        self.assertEqual(osint.neutralizar_dominio("acme.com.co"), "acme[.]com[.]co")
        self.assertEqual(osint.neutralizar_dominio("Acme S.A."), "Acme S.A.")

    def test_extraer_cves(self):
        self.assertEqual(osint.extraer_cves("cve-2024-1234 y CVE-2024-1234, CVE-2025-123456"),
                         ["CVE-2024-1234", "CVE-2025-123456"])

    def test_palabra_completa_sin_tildes(self):
        texto = osint.normalizar("Ataque en BOGOTÁ contra Marcali")
        self.assertTrue(osint.contiene(texto, "Bogotá"))
        self.assertFalse(osint.contiene(texto, "Cali"))


class PruebasLectores(unittest.TestCase):
    def test_rss_y_atom(self):
        rss = osint.leer_rss(RSS, MEDIO_F)
        self.assertEqual(len(rss), 3)
        self.assertEqual(rss[0]["fecha"], "2026-12-28T10:00:00Z")
        self.assertNotIn("<b>", rss[0]["resumen"])
        atom = osint.leer_rss(ATOM, COMUNIDAD_F)
        self.assertEqual(atom[0]["enlace"], "https://comunidad.example/p/1")

    def test_atom_bloqueado_es_error(self):
        with self.assertRaises(osint.ErrorFuente):
            osint.leer_rss(ATOM_BLOQUEADO, COMUNIDAD_F)

    def test_ransomware_live_sin_datos_sensibles(self):
        victimas = osint.leer_ransomware_live(RANSOMWARE, RANSOM_F)
        self.assertEqual(len(victimas), 1, "la víctima con enlace .onion se descarta")
        texto = json.dumps(victimas)
        for prohibido in (".onion", "images.ransomware.live", "datos robados", "empresa.com.co"):
            self.assertNotIn(prohibido, texto)
        self.assertEqual(victimas[0]["victima"], "empresa[.]com[.]co")


class PruebasCruce(unittest.TestCase):
    def setUp(self):
        self.contexto = osint.preparar_contexto(KEV, ACTIVOS, CLAVES, grupos_extra={"qilin"})

    def _enriquecer(self, contenido, fuente, lector=osint.leer_rss):
        brutas = lector(contenido, fuente)
        return [osint.enriquecer(dict(m, id="x", fuente=fuente["nombre"]), fuente, self.contexto) for m in brutas]

    def test_noticia_relacionada_con_kev_inventario_y_palabras_clave(self):
        m = self._enriquecer(RSS, MEDIO_F)[0]
        self.assertEqual(m["cves_kev"], ["CVE-2022-42475"])
        self.assertEqual(m["activos_relacionados"], ["ACT-001"])
        self.assertEqual(m["etiquetas"], [osint.ETQ_INVENTARIO, osint.ETQ_KEV])
        self.assertIn("Colombia", m["palabras_clave"])
        self.assertIn("FortiOS", m["palabras_clave"])
        self.assertEqual(m["pais"], "CO")
        self.assertTrue(m["region_latam"] and m["es_ransomware"])
        self.assertEqual(m["grupo"], "Akira")
        self.assertEqual(m["verificacion"], osint.MEDIO)

    def test_nombres_ambiguos_no_son_grupos(self):
        m = self._enriquecer(RSS, MEDIO_F)[2]
        self.assertEqual(m["grupo"], "")
        self.assertFalse(m["relevante"])

    def test_comunidad_sin_verificar(self):
        m = self._enriquecer(ATOM, COMUNIDAD_F)[0]
        self.assertIn(osint.ETQ_SIN_VERIFICAR, m["etiquetas"])
        self.assertIn(osint.ETQ_KEV, m["etiquetas"])
        self.assertEqual(m["activos_relacionados"], ["ACT-002"])

    def test_ransomware_live_sector_y_pais(self):
        m = self._enriquecer(RANSOMWARE, RANSOM_F, osint.leer_ransomware_live)[0]
        self.assertEqual(m["etiquetas"], [osint.ETQ_SIN_VERIFICAR])
        self.assertIn("Healthcare", m["palabras_clave"])
        self.assertTrue(m["region_latam"] and m["relevante"])


class PruebasAlmacen(unittest.TestCase):
    def test_monitorear_deduplica_y_respeta_simulacion(self):
        respuestas = {"https://a/rss": RSS, "https://b/rss": RSS, "https://c/rl": RANSOMWARE}
        fuentes = [dict(MEDIO_F, tipo="rss", url="https://a/rss"), dict(MEDIO_F, id="m2", tipo="rss", url="https://b/rss"),
                   dict(RANSOM_F, tipo="ransomware_live", url="https://c/rl"),
                   dict(COMUNIDAD_F, tipo="rss", url="https://caida/rss")]
        original = osint.descargar

        def descargar_falso(url, cuerpo=None, tiempo_espera=0):
            if url not in respuestas:
                raise osint.ErrorFuente("limita las peticiones automatizadas (429)", 429)
            return respuestas[url]

        osint.descargar = descargar_falso
        try:
            with tempfile.TemporaryDirectory() as carpeta:
                almacen = Path(carpeta) / "menciones.json"
                log = Path(carpeta) / "osint.log"
                r = osint.monitorear(KEV, ACTIVOS, almacen, log, guardar=False, fuentes=fuentes, hoy=date(2026, 12, 29))
                self.assertFalse(almacen.exists(), "la simulación no escribe el almacén")
                self.assertEqual(len(r["nuevas"]), 3, "2 noticias únicas + 1 víctima; duplicados por enlace fuera")
                self.assertEqual([e["estado"] for e in r["estado_fuentes"]], ["ok", "ok", "ok", "error"])
                self.assertIn("429", log.read_text(encoding="utf-8"))

                osint.guardar_almacen(r["menciones"], r["estado_fuentes"], almacen)
                r2 = osint.monitorear(KEV, ACTIVOS, almacen, log, guardar=True, fuentes=fuentes, hoy=date(2026, 12, 30))
                self.assertEqual(len(r2["nuevas"]), 0, "lo ya visto no vuelve a contar como nuevo")
                self.assertEqual(len(r2["menciones"]), 3)
                r3 = osint.monitorear(KEV, ACTIVOS, almacen, log, guardar=True, fuentes=fuentes[3:], hoy=date(2027, 1, 30))
                self.assertEqual(r3["menciones"], [], "se eliminan las menciones fuera de la ventana")
        finally:
            osint.descargar = original


if __name__ == "__main__":
    unittest.main()
