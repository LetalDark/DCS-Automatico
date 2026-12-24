using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Cuerpo que entrega <c>cuantos</c> bytes y se corta, como una conexión que se cae.</summary>
internal sealed class CuerpoCortado(byte[] datos, int cuantos) : MemoryStream(datos, 0, cuantos)
{
    private void Cortar()
    {
        if (Position >= Length) throw new IOException("conexión cortada");
    }
    public override int Read(byte[] buffer, int offset, int count) { Cortar(); return base.Read(buffer, offset, count); }
    public override int Read(Span<byte> buffer) { Cortar(); return base.Read(buffer); }
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) { Cortar(); return base.ReadAsync(buffer, ct); }
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) { Cortar(); return base.ReadAsync(buffer, offset, count, ct); }
}

/// <summary>Cómo contesta el GitHub falso a una petición con Range.</summary>
internal enum ConRange { Tramo, Entero, OtroTramo, NoSatisfacible }

/// <summary>GitHub simulado dentro del proceso (ni red ni puertos): sirve por el nombre del archivo y apunta lo que se le pide.</summary>
internal sealed class GitHubFalso : HttpMessageHandler
{
    public readonly Dictionary<string, byte[]> Archivos = new();
    public readonly List<string> Urls = new();
    /// <summary>"desde" del Range de cada petición (null = sin Range), en el mismo orden que <see cref="Urls"/>.</summary>
    public readonly List<long?> Rangos = new();
    public Action<string>? AlPedir;
    /// <summary>Cortes pendientes por nombre: cuántos bytes entrega cada respuesta antes de caerse (una entrada por petición).</summary>
    public readonly Dictionary<string, Queue<int>> Cortes = new();
    public ConRange AlRango = ConRange.Tramo;
    public IEnumerable<string> Pedidos => Urls.Select(u => u[(u.LastIndexOf('/') + 1)..]);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage peticion, CancellationToken ct)
    {
        var url = peticion.RequestUri!.AbsoluteUri;
        Urls.Add(url);
        var nombre = url[(url.LastIndexOf('/') + 1)..];
        var desde = peticion.Headers.Range?.Ranges.Single().From;
        Rangos.Add(desde);
        AlPedir?.Invoke(nombre);
        ct.ThrowIfCancellationRequested();
        if (!Archivos.TryGetValue(nombre, out var bytes)) return Responder(HttpStatusCode.NotFound, null);

        var inicio = 0;
        var estado = HttpStatusCode.OK;
        ContentRangeHeaderValue? tramo = null;
        if (desde is { } d && AlRango != ConRange.Entero)
        {
            if (AlRango == ConRange.NoSatisfacible || d >= bytes.Length)
                return Responder(HttpStatusCode.RequestedRangeNotSatisfiable, null);
            inicio = AlRango == ConRange.OtroTramo ? 0 : (int)d;
            estado = HttpStatusCode.PartialContent;
            tramo = new ContentRangeHeaderValue(inicio, bytes.Length - 1, bytes.Length);
        }

        var cuerpo = bytes[inicio..];
        HttpContent contenido = Cortes.TryGetValue(nombre, out var cortes) && cortes.Count > 0
            ? new StreamContent(new CuerpoCortado(cuerpo, Math.Min(cortes.Dequeue(), cuerpo.Length)))
            : new ByteArrayContent(cuerpo);
        contenido.Headers.ContentLength = cuerpo.Length;
        if (tramo is not null) contenido.Headers.ContentRange = tramo;
        return Responder(estado, contenido);
    }

    private static Task<HttpResponseMessage> Responder(HttpStatusCode estado, HttpContent? contenido) =>
        Task.FromResult(new HttpResponseMessage(estado) { Content = contenido ?? new ByteArrayContent(Array.Empty<byte>()) });
}

public class DescargasLigerasTests : IDisposable
{
    private const string Version = "2.5.0.0-sc.99";
    private const string Exe = "Client/SR-ClientRadio.exe";
    private const string Dll = "Client/opus.dll";
    private const string Wav = "Client/AudioEffects/Ambient/A10.wav";
    private const string Licencia = "LICENSE";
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
    private readonly List<TimeSpan> _esperas = new();
    private Action? _alEsperar;

    /// <summary>La release nueva. Solo el exe cambia respecto a <see cref="Vieja"/> salvo que el test diga otra cosa.</summary>
    private readonly Dictionary<string, string> _nueva = new() { [Exe] = "exe nuevo", [Dll] = "dll", [Wav] = "sonido", [Licencia] = "GPL" };
    private static Dictionary<string, string> Vieja() => new() { [Exe] = "exe viejo", [Dll] = "dll", [Wav] = "sonido", [Licencia] = "GPL" };
    /// <summary>El contenido del ZIP del exe: exe y licencia.</summary>
    private static Dictionary<string, string> DelExe(string exe = "exe nuevo", string licencia = "GPL") => new() { [Exe] = exe, [Licencia] = licencia };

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
        _github.Archivos[ZipExe] = Zip(_nueva.Where(a => a.Key is Exe or Licencia));
        _github.Archivos[ZipCliente] = Zip(_nueva);
    }

    private Task<string?> Instalar(CancellationToken ct = default, params string[] opciones)
    {
        var args = new[] { "--raiz", _raiz, "--repo", "prueba/fork" }.Concat(opciones);
        // Nunca el cierre real: cerraría la radio abierta en este PC.
        var flujo = new Flujo(_ui, Opciones.Parsear(args), new HttpClient(_github), _ => { _cierres++; return Task.FromResult(_cierraBien); },
            (cuanto, token) =>
            {
                _esperas.Add(cuanto);
                _alEsperar?.Invoke();
                token.ThrowIfCancellationRequested();
                return Task.CompletedTask;
            });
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
    [InlineData(Licencia, "BSD")]
    [InlineData(Licencia, null)]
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
    [InlineData("otra ruta en la raiz")]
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
            case "otra ruta en la raiz":
                _github.Archivos[Json] = Lista(Version, _nueva.Append(new("Readme.txt", "x")));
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
    [InlineData("licencia mala")]
    [InlineData("sin licencia")]
    public async Task Zip_del_exe_que_no_vale_pasa_al_de_Client(string caso)
    {
        Instalado(Vieja());
        Publicar();
        switch (caso)
        {
            case "hash malo": _github.Archivos[ZipExe] = Zip(DelExe(exe: "exe MALO!")); break;
            case "tamaño distinto": _github.Archivos[ZipExe] = Zip(DelExe(exe: "corto")); break;
            case "licencia mala": _github.Archivos[ZipExe] = Zip(DelExe(licencia: "BSD")); break;
            case "sin licencia": _github.Archivos[ZipExe] = Zip(DelExe().Where(a => a.Key == Exe)); break;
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
        var malos = new Dictionary<string, string>(_nueva) { [Exe] = "exe MALO!" };
        _github.Archivos[ZipExe] = Zip(DelExe(exe: "exe MALO!"));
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
    public async Task El_zip_del_exe_trae_tambien_la_licencia_y_el_exe_se_copia_el_ultimo()
    {
        Instalado(Vieja());
        Publicar();
        using (new FileStream(En(Licencia), FileMode.Open, FileAccess.Read, FileShare.Read)) // no se puede sustituir
            Assert.StartsWith("no se pudo extraer", await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Assert.Equal("exe viejo", File.ReadAllText(En(Exe)));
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

    // ---- fallos de red: nunca suben de tamaño

    private byte[] ZipPublicado => _github.Archivos[ZipExe];
    private string Parcial => Path.Combine(Temp, ZipExe + ".part");

    private void Cortes(string nombre, params int[] bytes) => _github.Cortes[nombre] = new Queue<int>(bytes);

    [Fact]
    public async Task Corte_a_mitad_continua_donde_se_quedo()
    {
        Instalado(Vieja());
        Publicar();
        Cortes(ZipExe, 10, 20);
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe, ZipExe, ZipExe }, _github.Pedidos);
        Assert.Equal(new long?[] { null, null, 10, 30 }, _github.Rangos);
        Assert.Equal(new[] { Flujo.Espera, Flujo.Espera }, _esperas);
        Es(_nueva);
        UsuarioIntacto();
        SinRestos();
    }

    [Theory]
    [InlineData((int)ConRange.Entero)]          // 200 al Range: se aprovecha esa respuesta desde cero
    [InlineData((int)ConRange.OtroTramo)]       // 206 con otro tramo: se vuelve a pedir sin Range
    [InlineData((int)ConRange.NoSatisfacible)]  // 416: igual
    public async Task Si_no_contesta_el_tramo_pedido_se_baja_desde_cero_sin_duplicar(int alRango)
    {
        Instalado(Vieja());
        Publicar();
        _github.AlRango = (ConRange)alRango;
        Cortes(ZipExe, 10);
        Assert.Null(await Instalar());
        var pedidos = (ConRange)alRango == ConRange.Entero ? new long?[] { null, null, 10 } : new long?[] { null, null, 10, null };
        Assert.Equal(pedidos, _github.Rangos);
        Assert.DoesNotContain(ZipCliente, _github.Pedidos);
        Es(_nueva); // con bytes duplicados el ZIP no valdría y habría subido de paquete
        SinRestos();
    }

    [Fact]
    public async Task Tres_cortes_seguidos_dan_error_sin_pedir_nada_mayor()
    {
        Instalado(Vieja());
        Publicar();
        Cortes(ZipExe, 10, 10, 10);
        var motivo = await Instalar();
        Assert.True(FalloCompleto(motivo), motivo);
        Assert.Equal(new[] { Json, ZipExe, ZipExe, ZipExe }, _github.Pedidos);
        Assert.Equal(2, _esperas.Count);
        Es(Vieja());
        Assert.Equal(0, _cierres);
        UsuarioIntacto();
        Assert.Equal(ZipPublicado[..30], File.ReadAllBytes(Parcial)); // queda para otra vez

        // La siguiente vez se continúa desde ahí.
        _github.Urls.Clear();
        _github.Rangos.Clear();
        Assert.Null(await Instalar());
        Assert.Equal(new long?[] { null, 30 }, _github.Rangos);
        Es(_nueva);
        SinRestos();
    }

    [Theory]
    [InlineData("sin conexion")]
    [InlineData("tiempo agotado")]
    [InlineData("503")]
    [InlineData("403")]
    public async Task Fallo_de_red_en_el_zip_no_sube_de_paquete(string caso)
    {
        Instalado(Vieja());
        Publicar();
        _github.AlPedir = nombre =>
        {
            if (nombre != ZipExe) return;
            throw caso switch
            {
                "sin conexion" => new HttpRequestException("sin conexión"),
                "tiempo agotado" => new TaskCanceledException(),
                _ => new HttpRequestException(caso, null, (HttpStatusCode)int.Parse(caso)),
            };
        };
        Assert.True(FalloCompleto(await Instalar()));
        Assert.Equal(new[] { Json, ZipExe, ZipExe, ZipExe }, _github.Pedidos);
        Es(Vieja());
        Assert.Equal(0, _cierres);
    }

    [Theory]
    [InlineData("sin conexion")]
    [InlineData("tiempo agotado")]
    public async Task Json_sin_respuesta_se_reintenta_y_da_error_sin_ir_al_zip_grande(string caso)
    {
        Instalado(Vieja());
        Publicar();
        _github.AlPedir = _ => throw (caso == "sin conexion" ? new HttpRequestException("sin conexión") : new TaskCanceledException());
        Assert.True(FalloCompleto(await Instalar()));
        Assert.Equal(new[] { Json, Json, Json }, _github.Pedidos);
        Assert.Equal(2, _esperas.Count);
        Es(Vieja());
        Assert.Equal(0, _cierres);
    }

    [Fact]
    public async Task Json_cortado_una_vez_se_reintenta_y_sigue()
    {
        Instalado(Vieja());
        Publicar();
        Cortes(Json, 10);
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, Json, ZipExe }, _github.Pedidos);
        Es(_nueva);
    }

    [Fact]
    public async Task Zip_completo_cortado_se_reintenta_desde_cero()
    {
        Instalado(Vieja());
        Publicar();
        _github.Archivos.Remove(Json);
        _github.Archivos[ZipCompleto] = new byte[100];
        Cortes(ZipCompleto, 10, 10, 10);
        Assert.True(FalloCompleto(await Instalar()));
        Assert.Equal(new[] { Json, ZipCompleto, ZipCompleto, ZipCompleto }, _github.Pedidos);
        Assert.All(_github.Rangos, Assert.Null);
        Es(Vieja());
        SinRestos();
    }

    [Theory]
    [InlineData(Json)]
    [InlineData(ZipExe)]
    public async Task Cancelar_durante_la_espera_no_reintenta(string nombre)
    {
        Instalado(Vieja());
        Publicar();
        Cortes(nombre, 10);
        using var cts = new CancellationTokenSource();
        _alEsperar = cts.Cancel;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Instalar(cts.Token));
        Assert.Equal(nombre, _github.Pedidos.Last());
        Assert.Single(_github.Pedidos, p => p == nombre);
        Assert.Single(_esperas);
        Es(Vieja());
        Assert.Equal(0, _cierres);
    }

    [Fact]
    public async Task Trozo_de_otra_version_no_se_usa()
    {
        Instalado(Vieja());
        Publicar();
        Directory.CreateDirectory(Temp);
        File.WriteAllText(Path.Combine(Temp, "SC-Radio-Exe-2.5.0.0-sc.98.zip.part"), "de la versión anterior");
        Assert.Null(await Instalar());
        Assert.All(_github.Rangos, Assert.Null);
        Es(_nueva);
        SinRestos();
    }

    [Theory]
    [InlineData(20)]   // trozo más corto que el archivo: se continúa, no cuadra y se baja entero
    [InlineData(5000)] // más largo que el archivo: 416 y desde cero
    public async Task Trozo_que_no_es_de_este_archivo_no_hace_subir_de_paquete(int largo)
    {
        Instalado(Vieja());
        Publicar();
        Directory.CreateDirectory(Temp);
        File.WriteAllBytes(Parcial, Enumerable.Repeat((byte)7, largo).ToArray());
        Assert.Null(await Instalar());
        Assert.DoesNotContain(ZipCliente, _github.Pedidos);
        Assert.Null(_github.Rangos.Last());
        Es(_nueva);
        SinRestos();
    }

    [Fact]
    public async Task Paquete_malo_tras_continuar_se_baja_entero_antes_de_subir()
    {
        Instalado(Vieja());
        Publicar();
        _github.Archivos[ZipExe] = Zip(DelExe(exe: "exe MALO!"));
        Cortes(ZipExe, 10);
        Assert.Null(await Instalar());
        Assert.Equal(new[] { Json, ZipExe, ZipExe, ZipExe, ZipCliente }, _github.Pedidos);
        Assert.Equal(new long?[] { null, null, 10, null, null }, _github.Rangos);
        Es(_nueva);
        SinRestos();
    }

    [Fact]
    public async Task Fallo_de_este_PC_al_extraer_no_sube_de_paquete_ni_atasca()
    {
        Instalado(Vieja());
        Publicar();
        Directory.CreateDirectory(Temp);
        var estorbo = Path.Combine(Temp, "SC-Radio-paquete");
        File.WriteAllText(estorbo, "un archivo donde iría la carpeta");
        var zip = Path.Combine(Temp, ZipExe);

        Assert.StartsWith("no se pudo extraer", await Instalar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Assert.True(File.Exists(zip)); // recién bajado: se guarda
        Assert.StartsWith("no se pudo extraer", await Instalar());
        Assert.False(File.Exists(zip)); // ya era de antes: fuera, por si era él
        Es(Vieja());
        Assert.Equal(0, _cierres);

        File.Delete(estorbo);
        Assert.Null(await Instalar());
        Es(_nueva);
        Assert.DoesNotContain(ZipCliente, _github.Pedidos);
    }

    [Theory]
    [InlineData(Exe, true)]
    [InlineData(Wav, true)]
    [InlineData(Licencia, true)]
    [InlineData("Client/LICENSE", true)]
    [InlineData("license", false)]
    [InlineData("LICENSE.txt", false)]
    [InlineData("LICENSE/x", false)]
    [InlineData("./LICENSE", false)]
    [InlineData("Readme.txt", false)]
    [InlineData("Scripts/x.lua", false)]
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
