"""
Rutas de configuración: inventario público de ejemplo o inventario privado.

El repositorio es público. Por eso hay dos inventarios:

    config/inventario.ejemplo.json   PÚBLICO. Se sube al repositorio. Lo usan
                                     GitHub Actions, GitHub Pages y quien clone
                                     el proyecto. Solo datos de ejemplo.
    config/inventario.privado.json   PRIVADO. Lo edita usted con sus activos
                                     reales. Está en .gitignore: nunca se sube.

Si existe el inventario privado, el proyecto trabaja en **modo privado**:
los reportes, el historial y las menciones generados con él se guardan en
carpetas que tampoco se suben (reports_privados/ y database_privada/), porque
nombran sus activos. Si no existe, se usa el de ejemplo (modo público).

Las palabras clave siguen la misma regla: config/palabras_clave.privado.json,
si existe, reemplaza a config/palabras_clave.json (público, de ejemplo).

Este módulo solo usa la biblioteca estándar y no importa otros módulos.
"""

from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent

INVENTARIO_EJEMPLO = Path("config") / "inventario.ejemplo.json"
INVENTARIO_PRIVADO = Path("config") / "inventario.privado.json"
INVENTARIO_ANTIGUO = Path("config") / "inventario.json"  # nombre anterior (ya no se usa)
PALABRAS_CLAVE_EJEMPLO = Path("config") / "palabras_clave.json"
PALABRAS_CLAVE_PRIVADO = Path("config") / "palabras_clave.privado.json"

# Salidas según el modo
REPORTES = {"publico": Path("reports"), "privado": Path("reports_privados")}
DATOS = {"publico": Path("database"), "privado": Path("database_privada")}


def modo(raiz=RAIZ):
    """'privado' si existe config/inventario.privado.json; si no, 'publico'."""
    return "privado" if (Path(raiz) / INVENTARIO_PRIVADO).is_file() else "publico"


def es_privado(raiz=RAIZ):
    return modo(raiz) == "privado"


def ruta_inventario(raiz=RAIZ):
    """Inventario a usar: el privado si existe, si no el de ejemplo."""
    return Path(raiz) / (INVENTARIO_PRIVADO if es_privado(raiz) else INVENTARIO_EJEMPLO)


def ruta_inventario_ejemplo(raiz=RAIZ):
    """Inventario público (el único que se publica en GitHub Pages)."""
    return Path(raiz) / INVENTARIO_EJEMPLO


def ruta_palabras_clave(raiz=RAIZ):
    """Palabras clave privadas si existen; si no, las públicas de ejemplo."""
    privado = Path(raiz) / PALABRAS_CLAVE_PRIVADO
    return privado if privado.is_file() else Path(raiz) / PALABRAS_CLAVE_EJEMPLO


def carpeta_reportes(raiz=RAIZ):
    return Path(raiz) / REPORTES[modo(raiz)]


def ruta_historial(raiz=RAIZ):
    return Path(raiz) / DATOS[modo(raiz)] / "estado_procesados.json"


def ruta_menciones(raiz=RAIZ):
    return Path(raiz) / DATOS[modo(raiz)] / "menciones.json"


def descripcion(raiz=RAIZ):
    """Una línea para mostrar al usuario qué inventario y qué salidas se usan."""
    if es_privado(raiz):
        return (f"Modo privado: inventario {INVENTARIO_PRIVADO.as_posix()} · salidas en "
                f"{REPORTES['privado'].as_posix()}/ y {DATOS['privado'].as_posix()}/ (no se suben al repositorio)")
    return (f"Modo público: inventario de ejemplo {INVENTARIO_EJEMPLO.as_posix()}. "
            f"Para usar sus activos reales cree {INVENTARIO_PRIVADO.as_posix()}")


def avisos(raiz=RAIZ):
    """Advertencias de configuración (por ejemplo, un inventario con el nombre antiguo)."""
    resultado = []
    if (Path(raiz) / INVENTARIO_ANTIGUO).is_file():
        resultado.append(f"Existe {INVENTARIO_ANTIGUO.as_posix()}, que ya no se usa. Si tiene sus activos reales, "
                         f"renómbrelo a {INVENTARIO_PRIVADO.as_posix()} (está en .gitignore).")
    return resultado
