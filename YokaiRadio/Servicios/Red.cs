using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Diagnostics;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public sealed record UltimaVersion(bool Exito, string? Version, string? Error);

/// <param name="NoExiste">El servidor contestó 404: el archivo no está (no es un fallo de red).</param>
/// <param name="Continuada">Se aprovechó un trozo ya bajado (respuesta 206).</param>
public sealed record ResultadoDescarga(bool Exito, string? Ruta, string? Error, bool NoExiste = false, bool Continuada = false);

/// <summary>Un archivo bajado a memoria: bytes si fue bien; si no, el estado HTTP (null = sin respuesta) y el motivo.</summary>
public sealed record RespuestaArchivo(byte[]? Bytes, int? Estado, string? Error)
{
    public bool Exito => Bytes is not null;
}

/// <summary>Red: version mas reciente (por redireccion de releases/latest, sin API), descarga con progreso real y archivos pequeños del repo (raw).</summary>
public static class Red
{
    /// <summary>Mismo minimo que el ps1: un ZIP de menos de 265 MB se considera corrupto.</summary>
    public const long TamanoMinimoZip = 265L * 1024 * 1024;

    internal static readonly HttpClient Http = CrearCliente();

    private static HttpClient CrearCliente()
    {
        var cliente = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0";
        cliente.DefaultRequestHeaders.UserAgent.ParseAdd($"YokaiRadio-Launcher/{version}");
        return cliente;
    }

    /// <summary>Sigue la redireccion de releases/latest y saca la version de la URL final. Maximo 30 s, como el ps1.</summary>
    public static Task<UltimaVersion> ObtenerUltimaAsync(string repo, CancellationToken ct) =>
        ObtenerUltimaDeUrlAsync(Versiones.UrlUltima(repo), 30, ct);

    /// <summary>Lo mismo con la URL de "latest" ya compuesta y su propio limite en segundos (el launcher usa 10, para no retrasar el arranque sin red).</summary>
    public static async Task<UltimaVersion> ObtenerUltimaDeUrlAsync(string url, int segundosLimite, CancellationToken ct)
    {
        Registro.Info($"Consultando {url}");
        try
        {
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limite.CancelAfter(TimeSpan.FromSeconds(segundosLimite));
            using var respuesta = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, limite.Token).ConfigureAwait(false);
            respuesta.EnsureSuccessStatusCode();
            var final = respuesta.RequestMessage?.RequestUri;
            var version = Versiones.ParsearVersionDeUri(final);
            if (version is null) throw new InvalidOperationException($"No se pudo leer la versión de la URL final: {final}");
            Registro.Info($"Última versión en GitHub: {version}");
            return new UltimaVersion(true, version, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Registro.Error($"No se pudo obtener la versión de GitHub: {ex.Message}");
            return new UltimaVersion(false, null, ex.Message);
        }
    }

    /// <summary>
    /// Descarga a "destino.part" y lo renombra al terminar (asi un corte no deja un ZIP a medias que parezca valido).
    /// Cada lectura puede tardar como mucho 30 s. <paramref name="progreso"/> recibe (bytes hechos, total, bytes/s).
    /// </summary>
    public static Task<ResultadoDescarga> DescargarAsync(string url, string destino, IProgress<(long Hecho, long? Total, double Velocidad)> progreso, CancellationToken ct) =>
        DescargarAsync(Http, url, destino, progreso, ct);

    /// <summary>
    /// Lo mismo con el cliente HTTP dado (las pruebas simulan GitHub sin red). Con <paramref name="continuar"/>, el "destino.part" que
    /// quede de un intento cortado se conserva y se pide solo lo que falta (Range); si el servidor no contesta 206 con ese tramo, se
    /// baja desde cero. Quien llama comprueba el contenido (un trozo continuado puede no ser del mismo archivo).
    /// </summary>
    internal static async Task<ResultadoDescarga> DescargarAsync(HttpClient http, string url, string destino, IProgress<(long Hecho, long? Total, double Velocidad)> progreso, CancellationToken ct, bool continuar = false)
    {
        var parcial = destino + ".part";
        try
        {
            Registro.Info($"Descargando {url}");
            Registro.Info($"Destino: {destino}");
            if (!continuar) File.Delete(parcial);
            var desde = File.Exists(parcial) ? new FileInfo(parcial).Length : 0;

            var respuestaInicial = await PedirAsync(http, url, desde, ct).ConfigureAwait(false);
            if (desde > 0 && !EsElTramo(respuestaInicial, desde))
            {
                var estado = respuestaInicial.StatusCode;
                // Ya estaba entero (se bajó y falló el renombrado, p. ej. por un antivirus): se renombra sin pedir nada más.
                // Quien llama comprueba el contenido.
                if (NoQuedaNada(respuestaInicial, desde))
                {
                    respuestaInicial.Dispose();
                    File.Move(parcial, destino, overwrite: true);
                    Registro.Info($"Ya estaba bajado entero ({desde} bytes)");
                    return new ResultadoDescarga(true, destino, null, Continuada: true);
                }
                // Rechaza el Range en sí (no es un fallo de red): guardar el trozo dejaría la descarga atascada para siempre.
                if (estado is HttpStatusCode.PartialContent or HttpStatusCode.RequestedRangeNotSatisfiable or HttpStatusCode.NotImplemented
                    or HttpStatusCode.BadRequest or HttpStatusCode.PreconditionFailed)
                {
                    Registro.Aviso($"No se puede continuar desde el byte {desde} (HTTP {(int)estado}): desde cero");
                    respuestaInicial.Dispose();
                    File.Delete(parcial);
                    desde = 0;
                    respuestaInicial = await PedirAsync(http, url, 0, ct).ConfigureAwait(false);
                }
                else if (estado == HttpStatusCode.OK)
                {
                    Registro.Aviso("El servidor manda el archivo entero: desde cero");
                    desde = 0;
                }
            }

            using var respuesta = respuestaInicial;
            respuesta.EnsureSuccessStatusCode();
            if (desde == 0 && respuesta.StatusCode != HttpStatusCode.OK)
                throw new HttpRequestException($"respuesta inesperada (HTTP {(int)respuesta.StatusCode})");
            if (desde > 0) Registro.Info($"Se continúa desde el byte {desde}");
            var total = desde > 0 ? respuesta.Content.Headers.ContentRange!.Length : respuesta.Content.Headers.ContentLength;
            var reloj = Stopwatch.StartNew();

            long hecho = desde;
            await using (var entrada = await respuesta.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var salida = new FileStream(parcial, desde > 0 ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            {
                var buffer = new byte[1 << 16];
                long ultimoInforme = desde;
                var ultimoTick = 0L;
                double velocidad = 0;
                progreso.Report((hecho, total, 0));
                while (true)
                {
                    using var lectura = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    lectura.CancelAfter(TimeSpan.FromSeconds(30));
                    int leidos;
                    try
                    {
                        leidos = await entrada.ReadAsync(buffer.AsMemory(), lectura.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        throw new TimeoutException("La descarga se quedó sin datos durante 30 segundos.");
                    }
                    if (leidos == 0) break;
                    await salida.WriteAsync(buffer.AsMemory(0, leidos), ct).ConfigureAwait(false);
                    hecho += leidos;

                    var ahora = reloj.ElapsedMilliseconds;
                    if (ahora - ultimoTick >= 150)
                    {
                        var instantanea = (hecho - ultimoInforme) / ((ahora - ultimoTick) / 1000d);
                        velocidad = velocidad == 0 ? instantanea : velocidad * 0.7 + instantanea * 0.3;
                        ultimoInforme = hecho;
                        ultimoTick = ahora;
                        progreso.Report((hecho, total, velocidad));
                    }
                }
                progreso.Report((hecho, total, velocidad));
            }
            if (total is { } esperado && hecho != esperado)
            {
                if (hecho > esperado) File.Delete(parcial);
                throw new IOException($"la descarga se cortó ({hecho} de {esperado} bytes)");
            }

            File.Move(parcial, destino, overwrite: true);
            Registro.Info($"Descarga terminada en {reloj.Elapsed.TotalSeconds:0.0} s");
            return new ResultadoDescarga(true, destino, null, Continuada: desde > 0);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (!continuar) TryBorrar(parcial);
            throw;
        }
        catch (Exception ex)
        {
            var noExiste = ex is HttpRequestException { StatusCode: HttpStatusCode.NotFound };
            if (!continuar || noExiste) TryBorrar(parcial);
            var motivo = ex is OperationCanceledException ? "tiempo de espera agotado" : ex.Message;
            Registro.Error($"Error al descargar: {motivo}");
            return new ResultadoDescarga(false, null, motivo, noExiste);
        }
    }

    /// <summary>GET (desde un byte, si <paramref name="desde"/> &gt; 0) hasta las cabeceras, con 30 s de límite para que contesten.</summary>
    private static async Task<HttpResponseMessage> PedirAsync(HttpClient http, string url, long desde, CancellationToken ct)
    {
        using var peticion = new HttpRequestMessage(HttpMethod.Get, url);
        if (desde > 0) peticion.Headers.Range = new RangeHeaderValue(desde, null);
        using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limite.CancelAfter(TimeSpan.FromSeconds(30));
        return await http.SendAsync(peticion, HttpCompletionOption.ResponseHeadersRead, limite.Token).ConfigureAwait(false);
    }

    /// <summary>True si es un 416 que dice que el archivo mide justo lo que ya se tiene (<c>Content-Range: bytes */N</c>).</summary>
    private static bool NoQuedaNada(HttpResponseMessage respuesta, long desde) =>
        respuesta.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable
        && respuesta.Content.Headers.ContentRange is { Unit: "bytes", HasRange: false, Length: { } total }
        && total == desde;

    /// <summary>True si es un 206 exactamente con lo que falta: desde <paramref name="desde"/> hasta el final.</summary>
    private static bool EsElTramo(HttpResponseMessage respuesta, long desde) =>
        respuesta.StatusCode == HttpStatusCode.PartialContent
        && respuesta.Content.Headers.ContentRange is { Unit: "bytes", From: { } de, To: { } a, Length: { } total }
        && de == desde && a == total - 1;

    /// <summary>Un texto pequeño (canal.txt): null si no se pudo leer en <paramref name="segundosLimite"/> segundos. Nunca lanza salvo si se cancela desde fuera.</summary>
    public static async Task<string?> LeerTextoAsync(string url, int segundosLimite, CancellationToken ct)
    {
        try
        {
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limite.CancelAfter(TimeSpan.FromSeconds(segundosLimite));
            using var respuesta = await Http.GetAsync(url, limite.Token).ConfigureAwait(false);
            respuesta.EnsureSuccessStatusCode();
            return await respuesta.Content.ReadAsStringAsync(limite.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo leer {url}: {ex.Message}");
            return null;
        }
    }

    /// <summary>
    /// Un archivo pequeño del repo (raw.githubusercontent.com, sin API) en memoria, 15 s como máximo. Nunca lanza salvo si se cancela
    /// desde fuera. <paramref name="Estado"/> es el HTTP si hubo respuesta y null si no (sin red, DNS, tiempo agotado).
    /// </summary>
    public static Task<RespuestaArchivo> DescargarBytesAsync(string url, CancellationToken ct) => DescargarBytesAsync(Http, url, ct);

    /// <summary>Lo mismo con el cliente HTTP dado (las pruebas simulan GitHub sin red).</summary>
    internal static async Task<RespuestaArchivo> DescargarBytesAsync(HttpClient http, string url, CancellationToken ct)
    {
        try
        {
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limite.CancelAfter(TimeSpan.FromSeconds(15));
            using var respuesta = await http.GetAsync(url, limite.Token).ConfigureAwait(false);
            var estado = (int)respuesta.StatusCode;
            if (!respuesta.IsSuccessStatusCode) return new RespuestaArchivo(null, estado, $"HTTP {estado} {respuesta.ReasonPhrase}");
            var bytes = await respuesta.Content.ReadAsByteArrayAsync(limite.Token).ConfigureAwait(false);
            return new RespuestaArchivo(bytes, estado, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new RespuestaArchivo(null, null, "tiempo de espera agotado (15 s)");
        }
        catch (Exception ex)
        {
            return new RespuestaArchivo(null, null, ex.Message);
        }
    }

    /// <summary>Descarga un archivo pequeño (máximo 30 s, como el ps1) a "destino.part" y lo renombra al terminar.</summary>
    public static async Task<ResultadoDescarga> DescargarArchivoAsync(string url, string destino, CancellationToken ct)
    {
        var parcial = destino + ".part";
        try
        {
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limite.CancelAfter(TimeSpan.FromSeconds(30));
            using var respuesta = await Http.GetAsync(url, limite.Token).ConfigureAwait(false);
            respuesta.EnsureSuccessStatusCode();
            var bytes = await respuesta.Content.ReadAsByteArrayAsync(limite.Token).ConfigureAwait(false);
            await File.WriteAllBytesAsync(parcial, bytes, ct).ConfigureAwait(false);
            File.Move(parcial, destino, overwrite: true);
            return new ResultadoDescarga(true, destino, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            TryBorrar(parcial);
            throw;
        }
        catch (OperationCanceledException)
        {
            TryBorrar(parcial);
            return new ResultadoDescarga(false, null, "tiempo de espera agotado (30 s)");
        }
        catch (Exception ex)
        {
            TryBorrar(parcial);
            return new ResultadoDescarga(false, null, ex.Message);
        }
    }

    private static void TryBorrar(string ruta)
    {
        try { File.Delete(ruta); } catch { }
    }
}
