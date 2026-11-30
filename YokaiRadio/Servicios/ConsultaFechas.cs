using System.IO;
using System.Net.Http;
using System.Text;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>Resultado de una llamada a la API: estado HTTP (null si no hubo respuesta), cuerpo y, si fallo, el motivo.</summary>
public sealed record RespuestaApi(int? Estado, string? Contenido, string? Error);

/// <summary>
/// Port de Get-GitHubFileDates: fecha del ultimo commit de cada archivo del grupo (API sin autenticar, una llamada por archivo),
/// con su limitacion propia (45 llamadas/h, una tanda por minuto) y la cache de 10 minutos. Usa los mismos archivos que el ps1
/// en la carpeta Client (SRS-GitHub-API-Log.json y SRS-CustomFiles-Cache.json), asi que los dos launchers se cuentan las llamadas.
/// La red, el reloj y el registro se inyectan para poder probarlo sin GitHub. No usa ConfigureAwait(false): el aviso de progreso
/// se llama desde el hilo que llamo (el de la interfaz).
/// </summary>
public sealed class ConsultaFechas
{
    public const string NombreLog = "SRS-GitHub-API-Log.json";
    public const string NombreCache = "SRS-CustomFiles-Cache.json";

    /// <summary>Fecha de "no se supo": el ps1 usa el 2000-01-01 para los errores y los archivos sin commits.</summary>
    public static readonly DateTime SinFecha = new(2000, 1, 1);

    private static readonly UTF8Encoding Utf8 = new(false);

    private readonly string _cliente;
    private readonly Func<string, CancellationToken, Task<RespuestaApi>> _api;
    private readonly Action<string> _log;
    private readonly Func<DateTime> _reloj;
    private readonly TimeSpan _pausa;
    private readonly Action<string>? _alConsultar;

    public ConsultaFechas(string carpetaCliente, Func<string, CancellationToken, Task<RespuestaApi>> api, Action<string> log,
        Func<DateTime> reloj, TimeSpan pausaEntreLlamadas, Action<string>? alConsultar = null)
    {
        _cliente = carpetaCliente;
        _api = api;
        _log = log;
        _reloj = reloj;
        _pausa = pausaEntreLlamadas;
        _alConsultar = alConsultar;
    }

    public async Task<Dictionary<string, DateTime>> ObtenerAsync(IReadOnlyList<string> nombres, CancellationToken ct)
    {
        var ahora = _reloj();
        var fechas = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var rutaLog = Path.Combine(_cliente, NombreLog);
        var rutaCache = Path.Combine(_cliente, NombreCache);
        _log($"Fechas remotas: log de la API {rutaLog}; cache {rutaCache}");

        // Log de llamadas
        var marcas = new List<string>();
        if (File.Exists(rutaLog))
        {
            try
            {
                marcas = LimiteApi.LeerLog(File.ReadAllText(rutaLog));
                _log("Log de la API cargado");
            }
            catch (Exception ex)
            {
                marcas = new List<string>();
                _log($"Error al leer el log de la API, se crea uno nuevo ({ex.Message})");
            }
        }
        else
        {
            _log("No existe el log de la API todavía, se creará");
        }

        var recientes = LimiteApi.Recientes(marcas, ahora);
        var (puede, motivo) = LimiteApi.Evaluar(recientes, nombres.Count, ahora);
        if (!puede) _log($"Limitación propia: {motivo}");
        _log($"Se puede llamar a la API: {puede}");

        // La cache primero
        if (File.Exists(rutaCache))
        {
            try
            {
                var cache = LimiteApi.LeerCache(File.ReadAllText(rutaCache));
                var edad = (ahora - cache.Marca).TotalMinutes;
                if (LimiteApi.CacheValida(cache.Marca, ahora))
                {
                    foreach (var (nombre, fecha) in cache.Fechas) fechas[nombre] = fecha;
                    _log($"Caché válida usada (edad: {edad:0.0} min); no se llama a la API");
                    return fechas;
                }
                _log("Caché caducada, se intentará la API");
            }
            catch (Exception ex)
            {
                _log($"Error al leer la caché, se intentará la API ({ex.Message})");
            }
        }
        else
        {
            _log("No existe la caché todavía");
        }

        if (!puede)
        {
            _log("No se llamó a la API por la limitación");
            _log($"Fechas obtenidas: {fechas.Count}");
            return fechas;
        }

        _log($"Llamando a la API de GitHub para {nombres.Count} archivos...");
        var llamadas = new List<string>();
        var limitado = false;
        var consiguioAlguna = false;
        try
        {
            foreach (var nombre in nombres)
            {
                if (limitado)
                {
                    fechas[nombre] = SinFecha;
                    continue;
                }
                ct.ThrowIfCancellationRequested();
                _alConsultar?.Invoke(nombre);
                llamadas.Add(LimiteApi.Marca(_reloj()));
                try
                {
                    var respuesta = await _api(ArchivosGrupo.UrlApi(nombre), ct);
                    if (respuesta.Estado is not (>= 200 and < 300) || respuesta.Contenido is null)
                        throw new HttpRequestException(respuesta.Error ?? $"HTTP {respuesta.Estado}", null, (System.Net.HttpStatusCode?)respuesta.Estado);
                    var fecha = ArchivosGrupo.ParsearFechaCommit(respuesta.Contenido);
                    if (fecha is not null)
                    {
                        fechas[nombre] = fecha.Value;
                        consiguioAlguna = true;
                        _log($"Fecha remota de {nombre}: {fecha.Value:yyyy-MM-dd HH:mm:ss}");
                    }
                    else
                    {
                        fechas[nombre] = SinFecha;
                        _log($"La API no devolvió ningún commit para {nombre}");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    fechas[nombre] = SinFecha;
                    _log($"Error en la API para {nombre}: {ex.Message}");
                    // 403/429 = GitHub nos ha limitado: no seguir gastando llamadas
                    var estado = (ex as HttpRequestException)?.StatusCode;
                    if (estado is System.Net.HttpStatusCode.Forbidden or System.Net.HttpStatusCode.TooManyRequests)
                    {
                        _log($"GitHub ha limitado las llamadas (HTTP {(int)estado}). Se omiten las restantes.");
                        limitado = true;
                    }
                }
                await Task.Delay(_pausa, ct);
            }
        }
        finally
        {
            // El log se guarda SIEMPRE (también si se cancela): cada llamada cuenta para el límite de GitHub.
            // Solo se conservan las de la última hora para que el archivo no crezca sin fin.
            try
            {
                var conservadas = recientes.Select(LimiteApi.Marca).Concat(llamadas);
                File.WriteAllText(rutaLog, LimiteApi.EscribirLog(conservadas), Utf8);
                _log($"Log de la API guardado: {llamadas.Count} llamadas en esta ejecución");
            }
            catch (Exception ex)
            {
                _log($"No se pudo guardar el log de la API: {ex.Message}");
            }
        }

        // La cache solo si se consiguieron datos reales
        if (consiguioAlguna)
        {
            try
            {
                File.WriteAllText(rutaCache, LimiteApi.EscribirCache(ahora, fechas), Utf8);
                _log("Caché de fechas guardada");
            }
            catch (Exception ex)
            {
                _log($"No se pudo guardar la caché: {ex.Message}");
            }
        }
        else
        {
            _log("No se guardó caché (limitación o errores)");
        }
        _log($"Fechas obtenidas: {fechas.Count}");
        return fechas;
    }
}
