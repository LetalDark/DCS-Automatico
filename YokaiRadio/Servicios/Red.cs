using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Diagnostics;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public sealed record UltimaVersion(bool Exito, string? Version, string? Error);

public sealed record ResultadoDescarga(bool Exito, string? Ruta, string? Error);

/// <summary>Red: version mas reciente (por redireccion de releases/latest, sin API) y descarga con progreso real.</summary>
public static class Red
{
    /// <summary>Mismo minimo que el ps1: un ZIP de menos de 265 MB se considera corrupto.</summary>
    public const long TamanoMinimoZip = 265L * 1024 * 1024;

    private static readonly HttpClient Http = CrearCliente();

    private static HttpClient CrearCliente()
    {
        var cliente = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0";
        cliente.DefaultRequestHeaders.UserAgent.ParseAdd($"YokaiRadio-Launcher/{version}");
        return cliente;
    }

    /// <summary>Sigue la redireccion de releases/latest y saca la version de la URL final. Maximo 30 s, como el ps1.</summary>
    public static async Task<UltimaVersion> ObtenerUltimaAsync(string repo, CancellationToken ct)
    {
        var url = Versiones.UrlUltima(repo);
        Registro.Info($"Consultando {url}");
        try
        {
            using var limite = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limite.CancelAfter(TimeSpan.FromSeconds(30));
            using var respuesta = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, limite.Token).ConfigureAwait(false);
            respuesta.EnsureSuccessStatusCode();
            var final = respuesta.RequestMessage?.RequestUri;
            var version = Versiones.ParsearVersionDeUri(final);
            if (version is null) throw new InvalidOperationException($"No se pudo leer la version de la URL final: {final}");
            Registro.Info($"Ultima version en GitHub: {version}");
            return new UltimaVersion(true, version, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Registro.Error($"No se pudo obtener la version de GitHub: {ex.Message}");
            return new UltimaVersion(false, null, ex.Message);
        }
    }

    /// <summary>
    /// Descarga a "destino.part" y lo renombra al terminar (asi un corte no deja un ZIP a medias que parezca valido).
    /// Cada lectura puede tardar como mucho 30 s. <paramref name="progreso"/> recibe (bytes hechos, total, bytes/s).
    /// </summary>
    public static async Task<ResultadoDescarga> DescargarAsync(string url, string destino, IProgress<(long Hecho, long? Total, double Velocidad)> progreso, CancellationToken ct)
    {
        var parcial = destino + ".part";
        try
        {
            Registro.Info($"Descargando {url}");
            Registro.Info($"Destino: {destino}");
            File.Delete(parcial);

            using var respuesta = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            respuesta.EnsureSuccessStatusCode();
            var total = respuesta.Content.Headers.ContentLength;
            var reloj = Stopwatch.StartNew();

            await using (var entrada = await respuesta.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            await using (var salida = new FileStream(parcial, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            {
                var buffer = new byte[1 << 16];
                long hecho = 0;
                long ultimoInforme = 0;
                var ultimoTick = 0L;
                double velocidad = 0;
                progreso.Report((0, total, 0));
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
                        throw new TimeoutException("La descarga se quedo sin datos durante 30 segundos.");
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

            File.Move(parcial, destino, overwrite: true);
            Registro.Info($"Descarga terminada en {reloj.Elapsed.TotalSeconds:0.0} s");
            return new ResultadoDescarga(true, destino, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            TryBorrar(parcial);
            throw;
        }
        catch (Exception ex)
        {
            TryBorrar(parcial);
            Registro.Error($"Error al descargar: {ex.Message}");
            return new ResultadoDescarga(false, null, ex.Message);
        }
    }

    private static void TryBorrar(string ruta)
    {
        try { File.Delete(ruta); } catch { }
    }
}
