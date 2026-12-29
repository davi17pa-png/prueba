"""Pruebas sin red de modules/datasets.py (python3 -m unittest discover -s tests)."""

import json
import unittest

from modules import datasets

REPOS = [
    {"full_name": "a/poc", "html_url": "https://github.com/a/poc", "stargazers_count": 12, "pushed_at": "2026-01-02T00:00:00Z"},
    {"full_name": "b/poc", "html_url": "https://github.com/b/poc", "stargazers_count": 40, "pushed_at": "2026-03-05T00:00:00Z"},
]
VULNS = [{"cveID": "CVE-2024-3400"}, {"cveID": "CVE-2026-0001"}, {"cveID": "CVE-2025-1111"}]


class PruebasPoc(unittest.TestCase):
    def test_resumen_sin_enlaces_a_exploits(self):
        r = datasets.resumir_poc("CVE-2024-3400", REPOS)
        self.assertEqual(r, {"cantidad": 2, "estrellas_max": 40, "ultima_actividad": "2026-03-05",
                             "fuente": "https://github.com/nomi-sec/PoC-in-GitHub/blob/master/2024/CVE-2024-3400.json"})
        self.assertNotIn("a/poc", json.dumps(r))
        self.assertEqual(datasets.resumir_poc("CVE-2024-1", [])["cantidad"], 0)

    def test_identificador_invalido(self):
        with self.assertRaises(datasets.ErrorDataset):
            datasets.consultar_poc("../../etc/passwd")

    def test_404_es_cero_poc(self):
        original = datasets._descargar_json
        datasets._descargar_json = lambda url: None
        try:
            self.assertEqual(datasets.consultar_poc("cve-2026-99999999")["cantidad"], 0)
        finally:
            datasets._descargar_json = original

    def test_enriquecer_ok_y_fallos_parciales(self):
        def consultar(cve):
            if cve == "CVE-2025-1111":
                raise datasets.ErrorDataset("HTTP 503")
            return datasets.resumir_poc(cve, REPOS if cve == "CVE-2024-3400" else [])
        salida, estado = datasets.enriquecer_con_poc(VULNS, pausa=0, consultar=consultar,
                                                     verificar_licencia=lambda: (True, ""))
        self.assertEqual(estado["estado"], "ok")
        self.assertEqual((estado["consultados"], estado["con_poc"], estado["fallidos"]), (2, 1, 1))
        self.assertEqual(salida[0]["poc_publicos"]["cantidad"], 2)
        self.assertNotIn("poc_publicos", salida[2])
        self.assertNotIn("poc_publicos", VULNS[0], "no modifica la entrada")

    def test_falla_cerrado_sin_licencia_aprobada(self):
        llamadas = []
        salida, estado = datasets.enriquecer_con_poc(
            VULNS, pausa=0, consultar=lambda c: llamadas.append(c),
            verificar_licencia=lambda: (False, "la fuente no está Aprobada"))
        self.assertEqual(estado["estado"], "omitido")
        self.assertEqual(llamadas, [], "sin licencia aprobada no se consulta nada")
        self.assertTrue(all("poc_publicos" not in v for v in salida))

    def test_todo_falla_es_error(self):
        def caida(cve):
            raise datasets.ErrorDataset("sin conexión")
        _, estado = datasets.enriquecer_con_poc(VULNS, pausa=0, consultar=caida, verificar_licencia=lambda: (True, ""))
        self.assertEqual(estado["estado"], "error")

    def test_limite_de_consultas(self):
        _, estado = datasets.enriquecer_con_poc(VULNS, max_consultas=1, pausa=0,
                                                consultar=lambda c: datasets.resumir_poc(c, []),
                                                verificar_licencia=lambda: (True, ""))
        self.assertEqual(estado["consultados"], 1)


if __name__ == "__main__":
    unittest.main()
