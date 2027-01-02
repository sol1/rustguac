---
source_sha256: f17dfd610ac98f2c831c4e43c4875a5880ce1d40e14150086b4b0e4dc890bcd0
---

# Informes

La página de informes ofrece analítica de uso e historial de sesiones de tu despliegue de rustguac. Está disponible para los usuarios con el rol **poweruser** o superior.

## Tarjetas de resumen

La parte superior de la página de informes muestra cuatro métricas de resumen:

- **Sesiones totales** -- recuento histórico de todas las sesiones (dentro del periodo de retención)
- **Horas totales** -- duración acumulada de las sesiones en horas
- **Usuarios únicos** -- número de usuarios distintos que han creado sesiones
- **Activas ahora** -- sesiones en curso en este momento

## Historial de sesiones

Una tabla con búsqueda y ordenación de todas las sesiones pasadas y actuales. Cada fila incluye el usuario que creó la sesión, la entrada de conexiones y la carpeta (si procede), el tipo de sesión (SSH, RDP, VNC, Web), el nombre de host, la hora de inicio, la duración, el estado y un enlace a la grabación si existe.

Una sesión sigue abierta en el historial hasta que sale su último participante, incluidos quienes se unen con un enlace de compartición o un token de control y se quedan después de que el propietario se haya ido, y su duración va desde la primera conexión del propietario hasta ese momento. `joiners` en `/api/reports/sessions` (y la columna **Joiners** del CSV) cuenta cuántas veces alguien se unió a la sesión mediante un enlace de compartición o un token de control, incluidas las uniones solo para ver. Las grabaciones hechas para esos participantes se describen en [Seguridad: sesiones compartidas](security.md#shared-sessions).

La tabla admite:

- **Filtro de texto** -- escribe en el cuadro de filtro para acotar los resultados en todas las columnas visibles
- **Ordenación por columnas** -- haz clic en el encabezado de cualquier columna para ordenar de forma ascendente/descendente
- **Paginación** -- recorre los resultados de 100 en 100

### Exportación a CSV

Haz clic en el botón **Exportar CSV** junto al campo de filtro para descargar el historial de sesiones completo como archivo CSV. La exportación respeta los mismos filtros disponibles en la API (usuario, entrada, tipo, rango de fechas) y devuelve todas las filas que coinciden (hasta 100 000).

Las columnas del CSV son: Session ID, Type, Hostname, Username, User, Entry, Folder, Started, Ended, Duration (secs), Status, Recording, Joiners.

## Clasificaciones

Dos paneles uno junto a otro en la parte inferior de la página:

- **Conexiones más usadas** -- las conexiones usadas con más frecuencia, ordenadas por número de sesiones, con el total de horas
- **Usuarios más activos** -- los usuarios con más actividad, ordenados por número de sesiones, con el total de horas y la hora de la última sesión

## Control de acceso

Todos los endpoints de informes requieren el rol **poweruser** (nivel 3) o superior. Los usuarios con el rol **operator** o **viewer** recibirán una respuesta 403 Forbidden.

## Retención del historial de sesiones

El historial de sesiones se conserva durante un número de días configurable. Las entradas antiguas se eliminan automáticamente una vez por hora. Configúralo en tu `config.toml`:

```toml
session_history_retention_days = 90   # predeterminado: 90, 0 para conservarlo para siempre
```

## Endpoints de la API

Todos los endpoints requieren autenticación (clave de API, token de usuario o cookie de sesión OIDC) con el rol poweruser o superior.

| Método | Ruta | Descripción |
|--------|------|-------------|
| `GET` | `/api/reports/summary` | Estadísticas de resumen (sesiones totales, horas, usuarios únicos, activas ahora) |
| `GET` | `/api/reports/sessions` | Historial de sesiones paginado con filtros |
| `GET` | `/api/reports/sessions/csv` | Exporta el historial de sesiones como descarga CSV |
| `GET` | `/api/reports/top-connections` | Clasificación de las conexiones más usadas |
| `GET` | `/api/reports/top-users` | Clasificación de los usuarios más activos |

### Parámetros de consulta de los endpoints de sesiones

| Parámetro | Descripción |
|-----------|-------------|
| `user` | Filtra por nombre de usuario (coincidencia parcial) |
| `entry` | Filtra por nombre de la entrada de conexiones (coincidencia parcial) |
| `type` | Filtra por tipo de sesión: `ssh`, `rdp`, `vnc`, `web` |
| `from` | Filtro de fecha inicial: un día completo (`2025-01-01`) o un instante (`2025-01-01T00:00:00Z`) |
| `to` | Filtro de fecha final, mismos formatos. Una fecha sin hora incluye ese día completo |
| `tz_offset` | Minutos que hay que sumar a la hora local para llegar a UTC (`Date.getTimezoneOffset()` de JavaScript). Hace que un `from`/`to` sin zona signifique un día local; si se omite, se usa UTC |
| `limit` | Tamaño de página (predeterminado 100, máximo 1000; se ignora en la exportación a CSV) |
| `offset` | Desplazamiento de página (predeterminado 0; se ignora en la exportación a CSV) |

### Ejemplo: exportar las sesiones SSH del mes pasado

```bash
curl -H "Authorization: Bearer YOUR_API_KEY" \
  "https://console.example.com/api/reports/sessions/csv?type=ssh&from=2025-02-01&to=2025-02-28" \
  -o ssh-sessions.csv
```

Ambos límites son inclusivos, así que `to=2025-02-28` abarca todo el día 28.

### Zonas horarias

El historial de sesiones se guarda en UTC. La página de informes lo muestra en la
hora local del navegador, y la exportación a CSV escribe RFC 3339 con una `Z`
explícita para que una hoja de cálculo no pueda confundirlo con la hora local.

Los filtros de fecha se interpretan como UTC de forma predeterminada, que es lo que
quiere un script. Pasa `tz_offset` para que los valores sin zona se interpreten como
días *locales*, coincidiendo con las horas que muestra la página. Quien llama desde
UTC+10 y pide el día 4 envía `from=2026-09-04&to=2026-09-04&tz_offset=-600`, que
selecciona de `2026-09-03 14:00:00` a `2026-09-04 13:59:59` UTC. Los valores que
llevan su propia zona (`...Z` o `...+10:00`) se convierten desde ella e ignoran
`tz_offset`.

Un `from`/`to` ilegible ahora da un `400` en lugar de un filtro que seleccionaba
en silencio las filas equivocadas.
