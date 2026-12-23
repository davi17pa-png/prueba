# Consulta del catálogo CISA KEV (`modules/cisa.py`)

Módulo del proyecto **Investigador de Amenazas** que consulta el catálogo oficial **CISA Known Exploited Vulnerabilities (KEV)**, es decir, las vulnerabilidades que se están explotando activamente.

- **Fuente oficial (JSON):** <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
- **Dependencias:** ninguna; solo la biblioteca estándar de Python (`urllib`, `json`, `datetime`).
- **Tiempo máximo de espera:** 30 segundos.

## Campos extraídos de cada vulnerabilidad

`cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse` y `notes`.

Si a una entrada le falta un campo, se deja vacío (`""`). Nunca se rellena con datos inventados.

## Qué hace cada función

### `obtener_catalogo_cisa(url=URL_CISA_KEV, tiempo_espera=30)`

Descarga el catálogo con `urllib` y comprueba que el JSON tenga la lista `vulnerabilities`. Devuelve una lista de diccionarios con los 10 campos anteriores.

Ante cualquier fallo lanza **`ErrorCISA`** con un mensaje en español:

- error de conexión (DNS, red, TLS);
- respuesta HTTP de error (4xx o 5xx);
- tiempo de espera agotado;
- JSON inválido;
- estructura inesperada.

El error original se conserva (`raise ... from error`) para poder depurarlo.

Acepta también URLs `file:` y `data:`, que no tienen código HTTP. Sirven para probar sin red, con una copia local del catálogo.

### `filtrar_vulnerabilidades_nuevas(vulnerabilidades, fecha_desde=None, dias=None, fecha_hasta=None)`

Filtra por fecha de incorporación al catálogo (`dateAdded`) y ordena de la más reciente a la más antigua.

- Se indica **`fecha_desde`** (`"AAAA-MM-DD"` u objeto `date`) o **`dias`** (los últimos N días). Si se dan ambos, manda `fecha_desde`.
- `fecha_hasta` es opcional. Los límites del rango se incluyen.
- Las entradas sin una `dateAdded` válida se descartan.
- Lanza `ValueError` si no se da ningún criterio, si una fecha está mal escrita, si `dias` es negativo o si el rango está invertido.

### `_convertir_fecha(valor)` (interna)

Convierte un texto `AAAA-MM-DD`, un `date` o un `datetime` en `date`. Devuelve `None` si el valor no es válido.

## Resultados de las pruebas (17/12/2026)

| Prueba | Resultado |
|---|---|
| Catálogo real | ✅ 1850 vulnerabilidades descargadas en menos de 1 s, con los 10 campos en todas |
| Filtro de los últimos 30 días | ✅ 69 vulnerabilidades |
| JSON roto | ✅ `ErrorCISA`: "no es un JSON válido" |
| JSON sin `vulnerabilities` | ✅ `ErrorCISA`: "no contiene la lista esperada" |
| Ruta inexistente en cisa.gov | ✅ `ErrorCISA`: "error HTTP 403" (cisa.gov responde 403 a las rutas que no existen, no 404) |
| Dominio inexistente | ✅ `ErrorCISA`: "no se pudo conectar" |
| Filtro por fecha y rango | ✅ incluye los extremos, descarta las entradas sin fecha y rechaza fechas mal escritas, días negativos y rangos invertidos |

**Nota:** con un límite de espera de 0,001 s el error se controla bien, pero en un entorno sin red IPv6 el mensaje puede decir "Network is unreachable" en lugar de "tiempo agotado". Python informa del último intento de conexión, que es el de IPv6.

## Cómo probarlo

```bash
python3 -m modules.cisa
```

Muestra el total del catálogo y las 10 vulnerabilidades más recientes de los últimos 30 días.

```python
from modules.cisa import obtener_catalogo_cisa, filtrar_vulnerabilidades_nuevas, ErrorCISA

catalogo = obtener_catalogo_cisa()
filtrar_vulnerabilidades_nuevas(catalogo, fecha_desde="2026-12-01", fecha_hasta="2026-12-10")
filtrar_vulnerabilidades_nuevas(catalogo, dias=7)

# Sin red, con un JSON de prueba:
obtener_catalogo_cisa(url='data:application/json,{"vulnerabilities":[{"cveID":"CVE-X"}]}')

# Errores controlados:
try:
    obtener_catalogo_cisa(url="https://dominio-inexistente.invalid/x.json")
except ErrorCISA as error:
    print(error)
```

## Código completo

```python
"""
Módulo de consulta del catálogo CISA Known Exploited Vulnerabilities (KEV).

Descarga el catálogo oficial publicado por CISA en formato JSON, extrae los
campos relevantes de cada vulnerabilidad y permite filtrarlas por su fecha de
incorporación al catálogo (dateAdded).

Solo usa la biblioteca estándar de Python (urllib, json, datetime).
"""

import json
import socket
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta

# URL oficial del catálogo KEV de CISA en formato JSON
URL_CISA_KEV = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

# Tiempo máximo de espera de la consulta HTTP, en segundos
TIEMPO_ESPERA = 30

# Campos que se extraen de cada vulnerabilidad del catálogo
CAMPOS_KEV = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "notes",
)

# Formato de fecha que usa CISA en dateAdded y dueDate (AAAA-MM-DD)
FORMATO_FECHA = "%Y-%m-%d"


class ErrorCISA(Exception):
    """Error al obtener o interpretar el catálogo KEV de CISA."""


def obtener_catalogo_cisa(url=URL_CISA_KEV, tiempo_espera=TIEMPO_ESPERA):
    """
    Descarga el catálogo KEV de CISA y devuelve sus vulnerabilidades.

    Args:
        url (str): Dirección del catálogo JSON. Por defecto, la fuente oficial.
        tiempo_espera (int | float): Segundos máximos de espera (30 por defecto).

    Returns:
        list[dict]: Una entrada por vulnerabilidad, solo con los campos de
        CAMPOS_KEV. Si a una entrada le falta un campo, su valor es "".

    Raises:
        ErrorCISA: Si hay un fallo de conexión, se agota el tiempo de espera,
        el servidor responde con un error HTTP, o el JSON no es válido o no
        tiene la estructura esperada.
    """
    # Cabeceras de la petición: cliente genérico y aceptación de JSON
    peticion = urllib.request.Request(
        url,
        headers={
            "User-Agent": "investigador-amenazas/1.0",
            "Accept": "application/json",
        },
    )

    # 1. Consulta HTTP con manejo de errores de red y de respuesta
    try:
        with urllib.request.urlopen(peticion, timeout=tiempo_espera) as respuesta:
            # status es None en URLs sin HTTP (file:, data:), útiles para pruebas
            if respuesta.status not in (200, None):
                raise ErrorCISA(
                    f"Respuesta HTTP inesperada de CISA: {respuesta.status}"
                )
            contenido = respuesta.read()
    except urllib.error.HTTPError as error:
        # El servidor respondió con un código de error (4xx, 5xx)
        raise ErrorCISA(
            f"CISA respondió con error HTTP {error.code}: {error.reason}"
        ) from error
    except urllib.error.URLError as error:
        # urllib puede envolver el tiempo agotado dentro de un URLError
        if isinstance(error.reason, (TimeoutError, socket.timeout)):
            raise ErrorCISA(
                f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar CISA"
            ) from error
        # Fallo de conexión: DNS, red no disponible, certificado TLS, etc.
        raise ErrorCISA(f"No se pudo conectar con CISA: {error.reason}") from error
    except (TimeoutError, socket.timeout) as error:
        # Se superó el tiempo máximo de espera durante la lectura
        raise ErrorCISA(
            f"Se agotó el tiempo de espera ({tiempo_espera} s) al consultar CISA"
        ) from error

    # 2. Decodificación del JSON
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ErrorCISA(f"El catálogo de CISA no es un JSON válido: {error}") from error

    # 3. Validación de la estructura: se espera {"vulnerabilities": [...]}
    if not isinstance(datos, dict) or not isinstance(
        datos.get("vulnerabilities"), list
    ):
        raise ErrorCISA(
            "El JSON de CISA no contiene la lista 'vulnerabilities' esperada"
        )

    # 4. Extracción de los campos requeridos, sin añadir ni inventar datos
    vulnerabilidades = []
    for entrada in datos["vulnerabilities"]:
        if not isinstance(entrada, dict):
            continue  # Se ignoran entradas con formato inesperado
        vulnerabilidades.append(
            {campo: entrada.get(campo, "") for campo in CAMPOS_KEV}
        )

    return vulnerabilidades


def _convertir_fecha(valor):
    """
    Convierte un valor a datetime.date.

    Acepta un objeto date/datetime o un texto con formato AAAA-MM-DD.
    Devuelve None si el valor está vacío o no es una fecha válida.
    """
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str) and valor.strip():
        try:
            return datetime.strptime(valor.strip(), FORMATO_FECHA).date()
        except ValueError:
            return None
    return None


def filtrar_vulnerabilidades_nuevas(
    vulnerabilidades, fecha_desde=None, dias=None, fecha_hasta=None
):
    """
    Filtra las vulnerabilidades por su fecha de incorporación al catálogo.

    Se debe indicar fecha_desde o dias (si se dan ambos, manda fecha_desde).

    Args:
        vulnerabilidades (list[dict]): Resultado de obtener_catalogo_cisa().
        fecha_desde (str | date, opcional): Fecha mínima de dateAdded,
            inclusiva. Texto "AAAA-MM-DD" u objeto date.
        dias (int, opcional): Alternativa a fecha_desde: incluye las
            vulnerabilidades añadidas en los últimos N días, contando hoy.
        fecha_hasta (str | date, opcional): Fecha máxima de dateAdded,
            inclusiva. Si se omite, no hay límite superior.

    Returns:
        list[dict]: Vulnerabilidades dentro del rango, ordenadas de la más
        reciente a la más antigua según dateAdded.

    Raises:
        ValueError: Si no se indica ningún criterio, si una fecha no es
        válida, si dias es negativo o si fecha_desde es posterior a fecha_hasta.
    """
    # Determinar la fecha inicial del rango
    if fecha_desde is not None:
        desde = _convertir_fecha(fecha_desde)
        if desde is None:
            raise ValueError(
                f"fecha_desde no es válida (use AAAA-MM-DD): {fecha_desde!r}"
            )
    elif dias is not None:
        if not isinstance(dias, int) or dias < 0:
            raise ValueError(f"dias debe ser un entero no negativo: {dias!r}")
        desde = date.today() - timedelta(days=dias)
    else:
        raise ValueError("Debe indicar fecha_desde o dias para filtrar")

    # Determinar la fecha final del rango (opcional)
    hasta = None
    if fecha_hasta is not None:
        hasta = _convertir_fecha(fecha_hasta)
        if hasta is None:
            raise ValueError(
                f"fecha_hasta no es válida (use AAAA-MM-DD): {fecha_hasta!r}"
            )
        if desde > hasta:
            raise ValueError("fecha_desde no puede ser posterior a fecha_hasta")

    # Seleccionar las vulnerabilidades cuya dateAdded cae dentro del rango
    seleccionadas = []
    for vulnerabilidad in vulnerabilidades:
        fecha_alta = _convertir_fecha(vulnerabilidad.get("dateAdded"))
        if fecha_alta is None:
            continue  # Sin fecha válida no se puede decidir: se excluye
        if fecha_alta < desde:
            continue
        if hasta is not None and fecha_alta > hasta:
            continue
        seleccionadas.append(vulnerabilidad)

    # Ordenar de la más reciente a la más antigua
    seleccionadas.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
    return seleccionadas


if __name__ == "__main__":
    # Prueba rápida: python3 -m modules.cisa
    try:
        catalogo = obtener_catalogo_cisa()
    except ErrorCISA as error:
        print(f"Error: {error}")
        raise SystemExit(1)

    print(f"Vulnerabilidades en el catálogo KEV: {len(catalogo)}")
    recientes = filtrar_vulnerabilidades_nuevas(catalogo, dias=30)
    print(f"Añadidas en los últimos 30 días: {len(recientes)}")
    for vuln in recientes[:10]:
        print(
            f"  {vuln['dateAdded']}  {vuln['cveID']:<18} "
            f"{vuln['vendorProject']} - {vuln['product']}"
        )
```
