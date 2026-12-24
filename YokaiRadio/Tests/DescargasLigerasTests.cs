using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>GitHub simulado dentro del proceso (ni red ni puertos): sirve por el nombre del archivo y apunta lo que se le pide.</summary>
internal sealed class GitHubFalso : HttpMessageHandler
{
    public readonly Dictionary<string, byte[]> Archivos = new();
    public readonly List<string> Urls = new();
    public Action<string>? AlPedir;
    public IEnumerable<string> Pedidos => Urls.Select(u => u[(u.LastIndexOf('/') + 1)..]);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage peticion, CancellationToken ct)
    {
        var url = peticion.RequestUri!.AbsoluteUri;
        Urls.Add(url);
        var nombre = url[(url.LastIndexOf('/') + 1)..];
        AlPedir?.Invoke(nombre);
        ct.ThrowIfCancellationRequested();
        var respuesta = Archivos.TryGetValue(nombre, out var bytes)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) }
            : new HttpResponseMessage(HttpStatusCode.NotFound);
        return Task.FromResult(respuesta);
    }
}

public class DescargasLigerasTests : IDisposable
{
    private const string Version = "2.5.0.0-sc.99";
    private const string Exe = "Client/SR-ClientRadio.exe";
    private const string Dll = "Client/opus.dll";
    private const string Wav = "Client/AudioEffects/Ambient/A10.wav";
    private const string Json = "SC-Radio-Files-" + Version + ".json";
    private const string ZipExe = "SC-Radio-Exe-" + Version + ".zip";
    private const string ZipCliente = "SC-Radio-Client-" + Version + ".zip";
    private const string ZipCompleto = "DCS-SimpleRadioStandalone-" + Version + ".zip";
    // Contenido inventado: ninguna contraseña real.
    private static readonly string[] DelUsuario =
    {
        "Client/eam-password.dat", "Client/global.cfg", "Client/default.cfg", "Client/FavouriteServers.csv",
        "Client/Global.txt", "Client/awacs-radios-custom.json", "Client/sc-radio-radios.json",
    };

    private readonly string _raiz = Path.Combine(Path.GetTempPath(), "yk-ligeras-" + Guid.NewGuid().ToString("N"));
    private readonly GitHubFalso _github = new();
    private readonly InterfazFalsa _ui = new();
    private int _cierres;
    private bool _cierraBien = true;

    /// <summary>La release nueva. El wav y la dll no cambian respecto a <see cref="Vieja"/> salvo que el test lo diga.</summary>
    private readonly Dictionary<string, string> _nueva = new() { [Exe] = "exe nuevo", [Dll] = "dll", [Wav] = "sonido" };
    private static Dictionary<string, string> Vieja() => new() { [Exe] = "exe viejo", [Dll] = "dll", [Wav] = "sonido" };

    public DescargasLigerasTests() => Directory.CreateDirectory(_raiz);

    public void Dispose()
    {
        try { Directory.Delete(_raiz, true); } catch { }
    }

    private string En(string ruta) => Path.Combine(_raiz, ruta.Replace('/', '\\'));
    private string Temp => Path.Combine(_raiz, "temp");

    private void Escribir(string ruta, string texto)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(En(ruta))!);
        File.WriteAllText(En(ruta), texto);
        File.SetLastWriteTimeUtc(En(ruta), new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
    }

    private void Instalado(Dictionary<string, string> archivos)
    {
        foreach (var (ruta, texto) in archivos) Escribir(ruta, texto);
        foreach (var ruta in DelUsuario) Escribir(ruta, "del usuario: " + ruta);
    }

    private static byte[] Zip(IEnumerable<KeyValuePair<string, string>> archivos)
    {
        using var memoria = new MemoryStream();
        using (var zip = new ZipArchive(memoria, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (ruta, texto) in archivos)
            {
                using var s = zip.CreateEntry(ruta).Open();
                s.Write(Encoding.UTF8.GetBytes(texto));
            }
        return memoria.ToArray();
    }

    private static byte[] Lista(string version, IEnumerable<KeyValuePair<string, string>> archivos) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            version,
            files = archivos.Select(a => new
            {
                path = a.Key,
                size = Encoding.UTF8.GetByteCount(a.Value),
                sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(a.Value))).ToLowerInvariant(),
            }),
        });

    /// <summary>Publica los tres archivos ligeros. El ZIP completo no está: pedirlo acaba en "no se pudo descargar".</summary>
    private void Publicar()
    {
        _github.Archivos[Json] = Lista(Version, _nueva);
        _github.Archivos[ZipExe] = Zip(_nueva.Where(a => a.Key == Exe));
        _github.Archivos[ZipCliente] = Zip(_nueva);
    }

    private Task<string?> Instalar(CancellationToken ct = default, params string[] opciones)
    {
        var args = new[] { "--raiz", _raiz, "--repo", "prueba/fork" }.Concat(opciones);
        // Nunca el cierre real: cerraría la radio abierta en este PC.
        var flujo = new Flujo(_ui, Opciones.Parsear(args), new HttpClient(_github), _ => { _cierres++; return Task.FromResult(_cierraBien); });
        return flujo.InstalarAsync(new UltimaVersion(true, Version, null), ct);
    }

    private void Es(Dictionary<string, string> esperado)
    {
        foreach (var (ruta, texto) in esperado) Assert.Equal(texto, File.ReadAllText(En(ruta)));
    }

    private void UsuarioIntacto()
    {
        foreach (var ruta in DelUsuario)
        {
            Assert.Equal("del usuario: " + ruta, File.ReadAllText(En(ruta)));
            Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), File.GetLastWriteTimeUtc(En(ruta)));
        }
    }

    private void SinRestos()
    {
        Assert.False(Directory.Exists(Path.Combine(Temp, "SC-Radio-paquete")));
        Assert.Empty(Directory.GetFiles(Temp));
    }

    private bool FalloCompleto(string? motivo) => motivo is not null && motivo.StartsWith("no se pudo descargar", StringComparison.Ordinal);

    [Fact]
    public async Task Solo_cambia_el_exe_baja_el_zip_del_exe()
    {
        Instalado(Vieja());
        Publicar();
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Assert.All(_github.Urls, u => Assert.StartsWith($"https://github.com/prueba/fork/releases/download/{Version}/", u));
        Es(_nueva);
        Assert.Equal(1, _cierres);
        UsuarioIntacto();
        SinRestos();
    }

    [Fact]
    public async Task Falta_solo_el_exe_baja_el_zip_del_exe()
    {
        var sinExe = Vieja();
        sinExe.Remove(Exe);
        Instalado(sinExe);
        Publicar();
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Es(_nueva);
    }

    [Theory]
    [InlineData(Dll, "otra dll")]   // mismo tamaño o no, otro contenido
    [InlineData(Wav, "SONIDO")]     // mismo tamaño: solo lo ve el SHA-256
    [InlineData(Dll, null)]         // falta
    public async Task Cambia_otro_archivo_baja_el_zip_de_Client(string ruta, string? local)
    {
        var instalado = Vieja();
        if (local is null) instalado.Remove(ruta);
        else instalado[ruta] = local;
        Instalado(instalado);
        Publicar();
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipCliente }, _github.Pedidos);
        Es(_nueva);
        UsuarioIntacto();
        SinRestos();
    }

    [Fact]
    public async Task Instalacion_nueva_baja_el_zip_de_Client()
    {
        Publicar();
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipCliente }, _github.Pedidos);
        Es(_nueva);
        SinRestos();
    }

    [Fact]
    public async Task Reinstalar_empieza_por_el_zip_de_Client()
    {
        Instalado(_nueva);
        Publicar();
        Assert.Null(await Instalar(default, "-Reinstalar"));
        Assert.Equal(new[] { Json, ZipCliente }, _github.Pedidos);
        Es(_nueva);
        UsuarioIntacto();
    }

    [Theory]
    [InlineData("ausente")]
    [InlineData("roto")]
    [InlineData("vacio")]
    [InlineData("sin files")]
    [InlineData("de otra version")]
    [InlineData("sin el exe")]
    [InlineData("ruta con ..")]
    public async Task Lista_que_no_sirve_va_al_zip_completo_sin_tocar_nada(string caso)
    {
        Instalado(Vieja());
        Publicar();
        switch (caso)
        {
            case "ausente": _github.Archivos.Remove(Json); break;
            case "roto": _github.Archivos[Json] = "<html>no"u8.ToArray(); break;
            case "vacio": _github.Archivos[Json] = Array.Empty<byte>(); break;
            case "sin files": _github.Archivos[Json] = Encoding.UTF8.GetBytes($"{{\"version\":\"{Version}\"}}"); break;
            case "de otra version": _github.Archivos[Json] = Lista("2.5.0.0-sc.98", _nueva); break;
            case "sin el exe": _github.Archivos[Json] = Lista(Version, _nueva.Where(a => a.Key != Exe)); break;
            case "ruta con ..":
                _github.Archivos[Json] = Lista(Version, _nueva.Append(new("Client/../../fuera.txt", "x")));
                break;
        }
        Assert.True(FalloCompleto(await Instalar()));
        Assert.Equal(new[] { Json, ZipCompleto }, _github.Pedidos);
        Es(Vieja());
        Assert.Equal(0, _cierres);
        Assert.False(File.Exists(Path.Combine(_raiz, "..", "fuera.txt")));
        UsuarioIntacto();
    }

    [Theory]
    [InlineData("hash malo")]
    [InlineData("tamaño distinto")]
    [InlineData("no es un zip")]
    [InlineData("no esta")]
    [InlineData("no trae el archivo")]
    public async Task Zip_del_exe_que_no_vale_pasa_al_de_Client(string caso)
    {
        Instalado(Vieja());
        Publicar();
        switch (caso)
        {
            case "hash malo": _github.Archivos[ZipExe] = Zip(new Dictionary<string, string> { [Exe] = "exe MALO!" }); break;
            case "tamaño distinto": _github.Archivos[ZipExe] = Zip(new Dictionary<string, string> { [Exe] = "corto" }); break;
            case "no es un zip": _github.Archivos[ZipExe] = "<html>error</html>"u8.ToArray(); break;
            case "no esta": _github.Archivos.Remove(ZipExe); break;
            case "no trae el archivo": _github.Archivos[ZipExe] = Zip(new Dictionary<string, string> { [Dll] = "dll" }); break;
        }
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe, ZipCliente }, _github.Pedidos);
        Es(_nueva);
        Assert.Equal(1, _cierres);
        UsuarioIntacto();
        SinRestos();
    }

    [Fact]
    public async Task Hash_malo_en_los_dos_pasa_al_completo_sin_tocar_la_instalacion()
    {
        Instalado(Vieja());
        Publicar();
        var malos = new Dictionary<string, string> { [Exe] = "exe MALO!", [Dll] = "dll", [Wav] = "sonido" };
        _github.Archivos[ZipExe] = Zip(malos.Where(a => a.Key == Exe));
        _github.Archivos[ZipCliente] = Zip(malos);
        Assert.True(FalloCompleto(await Instalar()));
        Assert.Equal(new[] { Json, ZipExe, ZipCliente, ZipCompleto }, _github.Pedidos);
        Es(Vieja());
        Assert.Equal(0, _cierres);
        UsuarioIntacto();
        SinRestos();
    }

    [Theory]
    [InlineData(Json, false)]
    [InlineData(ZipExe, false)]
    [InlineData(ZipExe, true)]   // al cancelar, la red falla con otra excepción
    [InlineData(ZipCliente, true)]
    public async Task Cancelar_no_salta_de_paquete(string alPedir, bool otraExcepcion)
    {
        Instalado(Vieja());
        Publicar();
        if (alPedir == ZipCliente) _github.Archivos.Remove(ZipExe);
        using var cts = new CancellationTokenSource();
        _github.AlPedir = nombre =>
        {
            if (nombre != alPedir) return;
            cts.Cancel();
            if (otraExcepcion) throw new HttpRequestException("conexión cortada");
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Instalar(cts.Token));
        Assert.Equal(alPedir, _github.Pedidos.Last());
        Assert.DoesNotContain(ZipCompleto, _github.Pedidos);
        Es(Vieja());
        Assert.Equal(0, _cierres);
    }

    [Fact]
    public async Task Corte_a_media_copia_deja_la_version_vieja_y_se_reintenta_sin_bajar_otra_vez()
    {
        var instalado = Vieja();
        instalado[Dll] = "dll vieja";
        instalado[Wav] = "sonido viejo";
        Instalado(instalado);
        Publicar();
        // El exe va primero en la lista: aun así se copia el último.
        Assert.Equal(Exe, _nueva.Keys.First());

        string? motivo;
        using (new FileStream(En(Wav), FileMode.Open, FileAccess.Read, FileShare.Read)) // no se puede sustituir
            motivo = await Instalar();

        Assert.StartsWith("no se pudo extraer", motivo);
        Assert.Equal("exe viejo", File.ReadAllText(En(Exe)));
        Assert.Equal("dll", File.ReadAllText(En(Dll)));          // lo anterior al corte sí se copió
        Assert.Equal("sonido viejo", File.ReadAllText(En(Wav)));
        Assert.Equal(new[] { Json, ZipCliente }, _github.Pedidos); // con la instalación tocada no se salta a otro
        UsuarioIntacto();

        _github.Urls.Clear();
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipCliente }, new[] { _github.Pedidos.First(), ZipCliente });
        Assert.DoesNotContain(ZipCliente, _github.Pedidos);       // el ZIP que quedó en temp vale
        Es(_nueva);
        SinRestos();
    }

    [Fact]
    public async Task Zip_guardado_que_ya_no_vale_se_baja_de_nuevo()
    {
        Instalado(Vieja());
        Publicar();
        Directory.CreateDirectory(Temp);
        File.WriteAllText(Path.Combine(Temp, ZipExe), "a medias");
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Es(_nueva);
        SinRestos();
    }

    [Fact]
    public async Task Si_SRS_no_se_deja_cerrar_no_se_toca_nada_ni_se_baja_otro()
    {
        Instalado(Vieja());
        Publicar();
        _cierraBien = false;
        Assert.StartsWith("hay que cerrar a mano", await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Es(Vieja());
        UsuarioIntacto();
    }

    [Fact]
    public async Task Del_zip_solo_sale_lo_que_lista_el_json()
    {
        Instalado(Vieja());
        Instalado(new Dictionary<string, string> { [Dll] = "dll vieja" });
        Publicar();
        _github.Archivos[ZipCliente] = Zip(_nueva
            .Append(new("Client/global.cfg", "pisado"))
            .Append(new("Client/eam-password.dat", "pisado"))
            .Append(new("../fuera.txt", "x")));
        Assert.Null(await Instalar());
        Es(_nueva);
        UsuarioIntacto();
        Assert.False(File.Exists(Path.Combine(_raiz, "..", "fuera.txt")));
        SinRestos();
    }

    [Theory]
    [InlineData(Exe, true)]
    [InlineData(Wav, true)]
    [InlineData("Client/..", false)]
    [InlineData("Client/../x.dll", false)]
    [InlineData("Client/a/../../x.dll", false)]
    [InlineData("Client/.. /x.dll", false)]
    [InlineData("Client/./x.dll", false)]
    [InlineData("Client//x.dll", false)]
    [InlineData("Client/x.dll/", false)]
    [InlineData("Client/x.", false)]
    [InlineData("Client\\..\\x.dll", false)]
    [InlineData("Client/a\\..\\..\\x.dll", false)]
    [InlineData("Client/C:/x.dll", false)]
    [InlineData("Client/x.dll:flujo", false)]
    [InlineData("C:/Windows/x.dll", false)]
    [InlineData("/Client/x.dll", false)]
    [InlineData("../Client/x.dll", false)]
    [InlineData("otra/x.dll", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Ruta_valida(string? ruta, bool valida) => Assert.Equal(valida, Paquetes.RutaValida(ruta));

    [Fact]
    public void Lista_con_BOM_tambien_se_lee_y_el_hash_queda_en_minusculas()
    {
        var texto = $"{{\"version\":\"{Version}\",\"files\":[{{\"path\":\"{Exe}\",\"size\":1,\"sha256\":\"{new string('A', 64)}\"}}]}}";
        var json = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(texto)).ToArray();
        var archivo = Assert.Single(Paquetes.LeerLista(json, Version, out _)!);
        Assert.Equal(new string('a', 64), archivo.Sha256);
    }

    [Theory]
    [InlineData("{\"path\":\"Client/SR-ClientRadio.exe\",\"size\":-1,\"sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}")]
    [InlineData("{\"path\":\"Client/SR-ClientRadio.exe\",\"size\":1,\"sha256\":\"00\"}")]
    [InlineData("{\"path\":\"Client/SR-ClientRadio.exe\",\"size\":\"1\",\"sha256\":\"00\"}")]
    [InlineData("{\"path\":\"Client/SR-ClientRadio.exe\",\"size\":1}")]
    [InlineData("\"Client/SR-ClientRadio.exe\"")]
    public void Entrada_mal_formada_invalida_la_lista(string entrada)
    {
        var json = Encoding.UTF8.GetBytes($"{{\"version\":\"{Version}\",\"files\":[{entrada}]}}");
        Assert.Null(Paquetes.LeerLista(json, Version, out var motivo));
        Assert.NotEmpty(motivo);
    }
}
