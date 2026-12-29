"""Pruebas del validador de licencias (python3 -m unittest discover -s tests)."""

import copy
import unittest
from datetime import date

from modules import licencias

try:
    import yaml  # noqa: F401
    HAY_YAML = True
except ImportError:
    HAY_YAML = False

BASE = {
    "nombre": "Ejemplo", "plataforma": "GitHub", "url": "https://github.com/ejemplo/datos",
    "tipo_dato": "IOC", "formato": "JSON", "licencia": "MIT", "licencia_spdx": "MIT",
    "url_licencia": "https://github.com/ejemplo/datos/blob/main/LICENSE", "fecha_verificacion": date(2026, 12, 29),
    "uso_comercial": "sí", "exige_atribucion": "sí", "texto_atribucion": "Ejemplo, licencia MIT.",
    "estado": "Aprobada", "integracion": "automatica",
}


def registro(**cambios):
    d = copy.deepcopy(BASE)
    d.update(cambios)
    return {"permitidas": ["MIT"], "datasets": [d]}


class PruebasValidador(unittest.TestCase):
    def test_aprobada_valida(self):
        self.assertEqual(licencias.validar(registro()), [])

    def test_falla_aprobada_con_licencia_no_permitida(self):
        for spdx in ("GPL-3.0", "AGPL-3.0", "LGPL-3.0", "CC-BY-NC-4.0", "CC-BY-SA-4.0", "NONE", "Unlicense", ""):
            with self.subTest(spdx=spdx):
                errores = licencias.validar(registro(licencia_spdx=spdx, licencia=spdx))
                self.assertTrue(any("no permitida" in e for e in errores), errores)

    def test_falla_si_el_texto_contradice_el_spdx(self):
        errores = licencias.validar(registro(licencia="CC BY-NC 4.0", licencia_spdx="CC-BY-4.0"))
        self.assertTrue(any("texto de la licencia" in e for e in errores))

    def test_cc_by_exige_texto_de_atribucion(self):
        errores = licencias.validar(registro(licencia="CC-BY-4.0", licencia_spdx="CC-BY-4.0", texto_atribucion=""))
        self.assertTrue(any("texto_atribucion" in e for e in errores))
        errores = licencias.validar(registro(licencia="CC-BY-4.0", licencia_spdx="CC-BY-4.0", exige_atribucion="no"))
        self.assertTrue(any("exige atribución" in e for e in errores))

    def test_rechazada_con_licencia_prohibida_es_valida(self):
        self.assertEqual(licencias.validar(registro(licencia="GPL-3.0", licencia_spdx="GPL-3.0",
                                                    estado="Rechazada", integracion="ninguna")), [])

    def test_no_se_puede_ampliar_la_lista_permitida(self):
        r = registro()
        r["permitidas"] = ["MIT", "GPL-3.0"]
        self.assertTrue(any("lista cerrada" in e for e in licencias.validar(r)))

    def test_si_no_sin_comillas_se_detecta(self):
        # En YAML 1.1 un `no` sin comillas se convierte en False
        self.assertTrue(licencias.validar(registro(uso_comercial=False)))

    def test_integracion_automatica_restringida(self):
        self.assertTrue(licencias.validar(registro(estado="Pendiente")))
        self.assertTrue(licencias.validar(registro(formato="Parquet")))
        hf = registro(plataforma="Hugging Face", url="https://huggingface.co/datasets/a/b")
        self.assertTrue(any("livianos" in e for e in licencias.validar(hf)))
        hf["datasets"][0].update(liviano=True, datos_actuales=True)
        self.assertEqual(licencias.validar(hf), [])

    def test_aprobada_para_integracion(self):
        self.assertTrue(licencias.aprobada_para_integracion(registro(), BASE["url"]))
        self.assertFalse(licencias.aprobada_para_integracion(registro(integracion="ninguna"), BASE["url"]))
        self.assertFalse(licencias.aprobada_para_integracion(registro(licencia_spdx="GPL-3.0"), BASE["url"]),
                         "un registro inválido no habilita ninguna integración")

    def test_exportar_fechas_como_texto(self):
        datos = licencias.exportar(registro())
        self.assertEqual(datos["datasets"][0]["fecha_verificacion"], "2026-12-29")
        self.assertEqual(datos["validacion"], [])


@unittest.skipUnless(HAY_YAML, "PyYAML no está instalado")
class PruebasRegistroReal(unittest.TestCase):
    def test_fuentes_datasets_yaml_es_valido(self):
        r = licencias.cargar()
        self.assertEqual(licencias.validar(r), [])
        for d in r["datasets"]:
            if d["estado"] == "Aprobada":
                self.assertIn(d["licencia_spdx"], licencias.PERMITIDAS, d["nombre"])


if __name__ == "__main__":
    unittest.main()
