"""Pruebas de modules/configuracion.py: inventario de ejemplo frente a inventario privado."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from modules import configuracion as c

RAIZ_REPO = Path(__file__).resolve().parent.parent


class PruebasModo(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.raiz = Path(self._tmp.name)
        (self.raiz / "config").mkdir()
        (self.raiz / c.INVENTARIO_EJEMPLO).write_text("{}", encoding="utf-8")
        (self.raiz / c.PALABRAS_CLAVE_EJEMPLO).write_text("{}", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def test_modo_publico_por_defecto(self):
        self.assertEqual(c.modo(self.raiz), "publico")
        self.assertEqual(c.ruta_inventario(self.raiz), self.raiz / "config/inventario.ejemplo.json")
        self.assertEqual(c.carpeta_reportes(self.raiz), self.raiz / "reports")
        self.assertEqual(c.ruta_historial(self.raiz), self.raiz / "database/estado_procesados.json")
        self.assertEqual(c.ruta_menciones(self.raiz), self.raiz / "database/menciones.json")
        self.assertEqual(c.ruta_palabras_clave(self.raiz), self.raiz / "config/palabras_clave.json")

    def test_modo_privado_separa_las_salidas(self):
        (self.raiz / c.INVENTARIO_PRIVADO).write_text("{}", encoding="utf-8")
        self.assertTrue(c.es_privado(self.raiz))
        self.assertEqual(c.ruta_inventario(self.raiz), self.raiz / "config/inventario.privado.json")
        self.assertEqual(c.carpeta_reportes(self.raiz), self.raiz / "reports_privados")
        self.assertEqual(c.ruta_historial(self.raiz), self.raiz / "database_privada/estado_procesados.json")
        self.assertEqual(c.ruta_menciones(self.raiz), self.raiz / "database_privada/menciones.json")
        self.assertEqual(c.ruta_inventario_ejemplo(self.raiz), self.raiz / "config/inventario.ejemplo.json")

    def test_palabras_clave_privadas(self):
        (self.raiz / c.PALABRAS_CLAVE_PRIVADO).write_text("{}", encoding="utf-8")
        self.assertEqual(c.ruta_palabras_clave(self.raiz), self.raiz / "config/palabras_clave.privado.json")

    def test_aviso_por_nombre_antiguo(self):
        self.assertEqual(c.avisos(self.raiz), [])
        (self.raiz / c.INVENTARIO_ANTIGUO).write_text("{}", encoding="utf-8")
        self.assertIn("inventario.privado.json", c.avisos(self.raiz)[0])


class PruebasRepositorio(unittest.TestCase):
    """El repositorio es público: lo privado debe estar ignorado y lo de ejemplo, presente."""

    def test_archivos_privados_ignorados_por_git(self):
        rutas = ["config/inventario.privado.json", "config/palabras_clave.privado.json", "config/inventario.json",
                 "reports_privados/boletin.md", "database_privada/menciones.json"]
        resultado = subprocess.run(["git", "check-ignore", *rutas], cwd=RAIZ_REPO, capture_output=True, text=True)
        if resultado.returncode == 128:
            self.skipTest("no es un repositorio git")
        self.assertEqual(sorted(resultado.stdout.split()), sorted(rutas))

    def test_inventario_de_ejemplo_sin_ips_ni_hostnames(self):
        texto = (RAIZ_REPO / c.INVENTARIO_EJEMPLO).read_text(encoding="utf-8")
        self.assertNotRegex(texto, r"\b(\d{1,3}\.){3}\d{1,3}\b", "el ejemplo no debe tener direcciones IP")
        self.assertNotRegex(texto, r"\b[a-z0-9-]+\.(local|lan|corp|internal|intra)\b", "ni hostnames internos")


if __name__ == "__main__":
    unittest.main()
