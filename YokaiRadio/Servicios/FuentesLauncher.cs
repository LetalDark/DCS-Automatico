using System.Diagnostics;
using System.IO;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>Lo que dice la fuente sobre la ultima version del launcher. Version = "1.0.1" (sin el prefijo del tag).</summary>
public sealed record ConsultaLauncher(bool Exito, string? Version, string? Error);

/// <summary>De donde sale la ultima version del launcher: las releases de GitHub o, para pruebas, una carpeta.</summary>
public interface IFuenteLauncher
{
    string Descripcion { get; }
    /// <summary>Nunca lanza salvo cancelacion: sin red, sin releases o respuesta rara = Exito false.</summary>
    Task<ConsultaLauncher> ConsultarAsync(CancellationToken ct);
    /// <summary>Deja el archivo anunciado (<see cref="ActualizacionLauncher.NombreExe"/> o <see cref="ActualizacionLauncher.NombreHash"/>) de esa version en <paramref name="destino"/>.</summary>
    Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct);
}

/// <summary>
/// Fuente de pruebas: una carpeta con YokaiRadio.exe y YokaiRadio.exe.sha256 (como los archivos de una release).
/// La version anunciada es la primera linea de version.txt si existe (como el tag de una release) o, si no, la del propio exe.
/// </summary>
public sealed class FuenteCarpeta : IFuenteLauncher
{
    private readonly string _carpeta;

    public FuenteCarpeta(string carpeta) => _carpeta = carpeta;

    public string Descripcion => $"carpeta {_carpeta}";

    public Task<ConsultaLauncher> ConsultarAsync(CancellationToken ct)
    {
        try
        {
            var archivoVersion = Path.Combine(_carpeta, "version.txt");
            if (File.Exists(archivoVersion))
            {
                var linea = File.ReadLines(archivoVersion).FirstOrDefault()?.Trim();
                return Task.FromResult(string.IsNullOrEmpty(linea)
                    ? new ConsultaLauncher(false, null, "version.txt vacío")
                    : new ConsultaLauncher(true, linea, null));
            }
            var exe = Path.Combine(_carpeta, ActualizacionLauncher.NombreExe);
            if (!File.Exists(exe)) return Task.FromResult(new ConsultaLauncher(false, null, "la carpeta no tiene YokaiRadio.exe"));
            var v = ActualizacionLauncher.ParsearVersionDeExe(FileVersionInfo.GetVersionInfo(exe).ProductVersion);
            return Task.FromResult(v is null
                ? new ConsultaLauncher(false, null, "el exe de la carpeta no tiene versión legible")
                : new ConsultaLauncher(true, v.ToString(), null));
        }
        catch (Exception ex)
        {
            return Task.FromResult(new ConsultaLauncher(false, null, ex.Message));
        }
    }

    public Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            var origen = Path.Combine(_carpeta, nombre);
            File.Copy(origen, destino, overwrite: true);
            var tam = new FileInfo(destino).Length;
            progreso?.Report((tam, tam, 0));
            return Task.FromResult(new ResultadoDescarga(true, destino, null));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Task.FromResult(new ResultadoDescarga(false, null, ex.Message));
        }
    }
}
