using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>
/// Las releases de GitHub: la ultima por la redireccion de <c>releases/latest</c> (sin API, sin cuota) y los archivos
/// de <c>releases/download/launcher-vX.Y.Z/</c>. "baseRepo" es https://github.com/dueno/nombre (sustituible para pruebas).
/// Ojo: "latest" es la ultima release del repo entero; si algun dia hay releases que no son del launcher, hay que
/// publicarlas como pre-release o este paso dejara de ver el launcher (el tag se comprueba y se ignora lo que no sea launcher-v).
/// </summary>
public sealed class FuenteGitHub : IFuenteLauncher
{
    private const int SegundosConsulta = 10;
    private readonly string _baseRepo;

    public FuenteGitHub(string baseRepo) => _baseRepo = baseRepo.TrimEnd('/');

    public string Descripcion => _baseRepo;

    public async Task<ConsultaLauncher> ConsultarAsync(CancellationToken ct)
    {
        var ultima = await Red.ObtenerUltimaDeUrlAsync(ActualizacionLauncher.UrlUltima(_baseRepo), SegundosConsulta, ct);
        if (!ultima.Exito) return new ConsultaLauncher(false, null, ultima.Error);
        var version = ActualizacionLauncher.VersionDeTag(ultima.Version);
        return version is null
            ? new ConsultaLauncher(false, null, $"la última release ({ultima.Version}) no es del launcher")
            : new ConsultaLauncher(true, version, null);
    }

    public Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct) =>
        Red.DescargarAsync(ActualizacionLauncher.UrlAsset(_baseRepo, version, nombre), destino,
            progreso ?? new Progress<(long, long?, double)>(), ct);

    /// <summary>Carpeta existente = fuente de pruebas; "http(s)://..." = repo alternativo; vacio = el repo del grupo.</summary>
    public static IFuenteLauncher Crear(string? valor)
    {
        if (string.IsNullOrWhiteSpace(valor)) return new FuenteGitHub(ActualizacionLauncher.BaseGitHub(ActualizacionLauncher.RepoPorDefecto));
        if (valor.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || valor.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return new FuenteGitHub(valor);
        return new FuenteCarpeta(valor);
    }
}
