using System.Security.Cryptography;
using System.Text;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Entrega 2: comparacion de versiones, parseo de tags/hash/argumentos y el intercambio de archivos con carpetas reales.</summary>
public class ActualizacionLauncherLogicaTests
{
    [Theory]
    [InlineData("1.0.0", 1, 0, 0)]
    [InlineData("v1.2.3", 1, 2, 3)]
    [InlineData(" 10.20.30 ", 10, 20, 30)]
    public void ParsearVersion_acepta_tres_numeros(string texto, int a, int b, int c) =>
        Assert.Equal(new Version(a, b, c), ActualizacionLauncher.ParsearVersion(texto));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1.0")]
    [InlineData("1.0.0.0")]
    [InlineData("1.0.1-beta")]
    [InlineData("1.0.1+abc")]
    [InlineData("a.b.c")]
    [InlineData("99999999999.0.0")]
    public void ParsearVersion_rechaza_lo_demas(string? texto) => Assert.Null(ActualizacionLauncher.ParsearVersion(texto));

    [Theory]
    [InlineData("1.0.1", 1, 0, 1)]
    [InlineData("1.0.1.0", 1, 0, 1)]
    [InlineData("1.0.1+abc123", 1, 0, 1)]
    [InlineData("2.4.1.0-sc.3", 2, 4, 1)]
    public void ParsearVersionDeExe_toma_los_tres_primeros(string texto, int a, int b, int c) =>
        Assert.Equal(new Version(a, b, c), ActualizacionLauncher.ParsearVersionDeExe(texto));

    [Theory]
    [InlineData("launcher-v1.0.1", "1.0.1")]
    [InlineData("launcher-v10.2.30", "10.2.30")]
    [InlineData("2.4.1.0-sc.3", null)]
    [InlineData("v1.0.1", null)]
    [InlineData("launcher-v1.0.1-beta", null)]
    [InlineData("launcher-v1.0", null)]
    [InlineData("launcher-v", null)]
    [InlineData(null, null)]
    public void VersionDeTag(string? tag, string? esperada) => Assert.Equal(esperada, ActualizacionLauncher.VersionDeTag(tag));

    [Theory]
    [InlineData("1.0.0", "1.0.1", AccionLauncher.Actualizar)]
    [InlineData("1.0.9", "1.0.10", AccionLauncher.Actualizar)] // numerico, no por texto
    [InlineData("1.9.9", "2.0.0", AccionLauncher.Actualizar)]
    [InlineData("1.0.0", "1.0.0", AccionLauncher.Nada)]
    [InlineData("1.0.1", "1.0.0", AccionLauncher.Nada)] // nunca se baja de version
    [InlineData("2.0.0", "1.99.99", AccionLauncher.Nada)]
    [InlineData("1.0.0", "1.0.1-beta", AccionLauncher.Ilegible)]
    [InlineData("1.0.0", "", AccionLauncher.Ilegible)]
    [InlineData("1.0.0", null, AccionLauncher.Ilegible)]
    public void Decidir(string actual, string? remota, AccionLauncher esperada)
    {
        var (accion, version) = ActualizacionLauncher.Decidir(Version.Parse(actual), remota);
        Assert.Equal(esperada, accion);
        Assert.Equal(esperada == AccionLauncher.Ilegible, version is null);
    }

    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Fact]
    public void ParsearHash_formatos()
    {
        Assert.Equal(Hash, ActualizacionLauncher.ParsearHash(Hash));
        Assert.Equal(Hash, ActualizacionLauncher.ParsearHash(Hash + "\n"));
        Assert.Equal(Hash, ActualizacionLauncher.ParsearHash(Hash + "  YokaiRadio.exe\r\n")); // sha256sum
        Assert.Equal(Hash, ActualizacionLauncher.ParsearHash("\uFEFF" + Hash.ToUpperInvariant() + " *YokaiRadio.exe"));
        Assert.Equal(Hash, ActualizacionLauncher.ParsearHash("\n\n  " + Hash));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \n  ")]
    [InlineData("no es un hash")]
    [InlineData("0123456789abcdef")] // corto
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg")] // no hex
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef00")] // largo
    public void ParsearHash_rechaza_lo_que_no_es_un_hash(string? texto) => Assert.Null(ActualizacionLauncher.ParsearHash(texto));

    [Fact]
    public void HashesIguales_ignora_mayusculas_y_nulos()
    {
        Assert.True(ActualizacionLauncher.HashesIguales("abcd", "ABCD"));
        Assert.False(ActualizacionLauncher.HashesIguales("abcd", "abce"));
        Assert.False(ActualizacionLauncher.HashesIguales(null, "abcd"));
        Assert.False(ActualizacionLauncher.HashesIguales("abcd", null));
    }

    [Theory]
    [InlineData(@"C:\Users\x\AppData\Local\Yokai Radio\YokaiRadio.exe", true)]
    [InlineData(@"C:\x\yokairadio.EXE", true)]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", false)]
    [InlineData(@"C:\x\YokaiRadio-prueba.exe", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void EsExeActualizable(string? ruta, bool esperado) => Assert.Equal(esperado, ActualizacionLauncher.EsExeActualizable(ruta));

    [Fact]
    public void Rutas_y_urls()
    {
        Assert.Equal(@"C:\x\YokaiRadio.exe.new", ActualizacionLauncher.RutaNueva(@"C:\x\YokaiRadio.exe"));
        Assert.Equal(@"C:\x\YokaiRadio.exe.sha256.new", ActualizacionLauncher.RutaHashNueva(@"C:\x\YokaiRadio.exe"));
        Assert.Equal(@"C:\x\YokaiRadio.exe.old", ActualizacionLauncher.RutaVieja(@"C:\x\YokaiRadio.exe"));
        var b = ActualizacionLauncher.BaseGitHub("LetalDark/DCS-Automatico");
        Assert.Equal("https://github.com/LetalDark/DCS-Automatico/releases/latest", ActualizacionLauncher.UrlUltima(b));
        Assert.Equal("https://github.com/LetalDark/DCS-Automatico/releases/latest", ActualizacionLauncher.UrlUltima(b + "/"));
        Assert.Equal("https://github.com/LetalDark/DCS-Automatico/releases/download/launcher-v1.0.1/YokaiRadio.exe",
            ActualizacionLauncher.UrlAsset(b, "1.0.1", ActualizacionLauncher.NombreExe));
        Assert.Equal("https://github.com/LetalDark/DCS-Automatico/releases/download/launcher-v1.0.1/YokaiRadio.exe.sha256",
            ActualizacionLauncher.UrlAsset(b, "1.0.1", ActualizacionLauncher.NombreHash));
    }

    [Fact]
    public void Opciones_FuenteLauncher_y_argumentos_originales()
    {
        var o = Opciones.Parsear(new[] { "-Reinstalar", "--fuenteLauncher", @"C:\una carpeta\release", "--raiz=C:\\x" });
        Assert.Equal(@"C:\una carpeta\release", o.FuenteLauncher);
        Assert.True(o.Reinstalar);
        Assert.Equal("C:\\x", o.Raiz);
        Assert.Empty(o.Desconocidos);
        Assert.Equal(new[] { "-Reinstalar", "--fuenteLauncher", @"C:\una carpeta\release", "--raiz=C:\\x" }, o.ArgumentosOriginales);

        Assert.Equal("https://x/y", Opciones.Parsear(new[] { "/fuenteLauncher=https://x/y" }).FuenteLauncher);
        Assert.Null(Opciones.Parsear(Array.Empty<string>()).FuenteLauncher);
        Assert.Empty(Opciones.Parsear(Array.Empty<string>()).ArgumentosOriginales);
    }
}

public sealed class AutoActualizadorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "YokaiRadio-pruebas-" + Guid.NewGuid().ToString("N"));
    private readonly string _exe;
    private readonly string _release;
    private readonly List<(string Exe, string[] Args)> _lanzados = new();

    public AutoActualizadorTests()
    {
        Directory.CreateDirectory(_dir);
        _exe = Path.Combine(_dir, "YokaiRadio.exe");
        _release = Path.Combine(_dir, "release");
        Directory.CreateDirectory(_release);
        File.WriteAllText(_exe, "viejo 1.0.0");
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static string Sha(string texto) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(texto)));

    /// <summary>Publica en la carpeta de "release" un exe de mentira y su hash (bueno por defecto).</summary>
    private void Publicar(string version, string contenido = "nuevo", string? hash = null, string? versionTxt = "")
    {
        File.WriteAllText(Path.Combine(_release, "YokaiRadio.exe"), contenido);
        File.WriteAllText(Path.Combine(_release, "YokaiRadio.exe.sha256"), (hash ?? Sha(contenido)) + "  YokaiRadio.exe\n");
        File.WriteAllText(Path.Combine(_release, "version.txt"), versionTxt == "" ? version : versionTxt);
    }

    // El "ProductVersion" de un exe de mentira: la ultima palabra de su contenido, por ejemplo "nuevo 1.0.1" -> "1.0.1".
    private static string? VersionDeMentira(string ruta) => File.ReadAllText(ruta).Split(' ').Last();

    private AutoActualizador Crear(IFuenteLauncher? fuente = null, string actual = "1.0.0", Action<string, IReadOnlyList<string>>? lanzar = null,
        IReadOnlyList<string>? args = null) =>
        new(_exe, Version.Parse(actual), fuente ?? new FuenteCarpeta(_release), args ?? new[] { "-SinAutoConexion", "--raiz", @"C:\a b" },
            lanzar ?? ((e, a) => _lanzados.Add((e, a.ToArray()))), VersionDeMentira, TimeSpan.FromMilliseconds(10));

    private Task<ResultadoLauncher> Ejecutar(AutoActualizador a, CancellationToken ct = default) => a.ActualizarAsync(null, null, ct);

    private void AssertSinRestos()
    {
        Assert.False(File.Exists(_exe + ".new"));
        Assert.False(File.Exists(_exe + ".new.part"));
        Assert.False(File.Exists(_exe + ".sha256.new"));
        Assert.False(File.Exists(_exe + ".sha256.new.part"));
    }

    [Fact]
    public async Task Version_mayor_sustituye_renombra_y_relanza_con_los_mismos_argumentos()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        var r = await Ejecutar(Crear());

        Assert.Equal(EstadoLauncher.Relanzado, r.Estado);
        Assert.Equal("1.0.1", r.VersionNueva);
        Assert.Equal("nuevo 1.0.1", File.ReadAllText(_exe));
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe + ".old"));
        var lanzado = Assert.Single(_lanzados);
        Assert.Equal(_exe, lanzado.Exe);
        Assert.Equal(new[] { "-SinAutoConexion", "--raiz", @"C:\a b" }, lanzado.Args);
        AssertSinRestos();
    }

    [Fact]
    public async Task Misma_version_o_menor_no_toca_nada()
    {
        Publicar("1.0.0", "nuevo 1.0.0");
        var igual = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.AlDia, igual.Estado);

        Publicar("0.9.0", "nuevo 0.9.0");
        var menor = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.AlDia, menor.Estado);

        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.False(File.Exists(_exe + ".old"));
        Assert.Empty(_lanzados);
        AssertSinRestos();
    }

    [Fact]
    public async Task Hash_malo_no_instala_y_no_deja_restos()
    {
        Publicar("1.0.1", "nuevo 1.0.1", hash: Sha("otra cosa"));
        var r = await Ejecutar(Crear());

        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Contains("hash", r.Detalle);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.False(File.Exists(_exe + ".old"));
        Assert.Empty(_lanzados);
        AssertSinRestos();
    }

    [Fact]
    public async Task Hash_ilegible_no_instala()
    {
        Publicar("1.0.1", "nuevo 1.0.1", hash: "esto no es un hash");
        var r = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.Empty(_lanzados);
        AssertSinRestos();
    }

    [Fact]
    public async Task Sin_archivo_de_hash_no_instala()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        File.Delete(Path.Combine(_release, "YokaiRadio.exe.sha256"));
        var r = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        AssertSinRestos();
    }

    [Fact]
    public async Task Exe_que_dice_otra_version_que_la_release_no_se_instala_para_no_entrar_en_bucle()
    {
        // La release dice 1.0.1 pero el exe es de la 1.0.0 (alguien subio el archivo equivocado).
        Publicar("1.0.1", "nuevo 1.0.0");
        var r = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Contains("1.0.0", r.Detalle);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.Empty(_lanzados);
        AssertSinRestos();
    }

    [Fact]
    public async Task Archivo_viejo_bloqueado_no_rompe_y_sigue_con_la_version_actual()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        File.WriteAllText(_exe + ".old", "restos bloqueados");
        using var bloqueo = new FileStream(_exe + ".old", FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var r = await Ejecutar(Crear());

        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe)); // intacto: el renombrado falla antes de tocar nada
        Assert.Empty(_lanzados);
        AssertSinRestos();
    }

    [Fact]
    public async Task Archivo_nuevo_bloqueado_no_rompe_y_sigue_con_la_version_actual()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        File.WriteAllText(_exe + ".new", "otro proceso lo tiene abierto");
        using var bloqueo = new FileStream(_exe + ".new", FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var r = await Ejecutar(Crear());

        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.False(File.Exists(_exe + ".old"));
        Assert.Empty(_lanzados);
    }

    [Fact]
    public async Task Si_no_se_puede_relanzar_se_deshace_y_el_exe_de_antes_queda_en_su_sitio()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        var r = await Ejecutar(Crear(lanzar: (_, _) => throw new InvalidOperationException("antivirus")));

        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Contains("antivirus", r.Detalle);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        Assert.False(File.Exists(_exe + ".old"));
        AssertSinRestos();
    }

    [Fact]
    public async Task Fuente_sin_datos_sigue_con_la_actual()
    {
        var r = await Ejecutar(Crear(new FuenteFalsa(new ConsultaLauncher(false, null, "sin red"))));
        Assert.Equal(EstadoLauncher.SinComprobar, r.Estado);
        Assert.Contains("sin red", r.Detalle);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
    }

    [Fact]
    public async Task Version_publicada_ilegible_sigue_con_la_actual()
    {
        var r = await Ejecutar(Crear(new FuenteFalsa(new ConsultaLauncher(true, "1.0.1-beta", null))));
        Assert.Equal(EstadoLauncher.SinComprobar, r.Estado);
    }

    [Fact]
    public async Task Una_fuente_que_lanza_una_excepcion_no_tumba_el_arranque()
    {
        var r = await Ejecutar(Crear(new FuenteFalsa(null)));
        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
    }

    [Fact]
    public async Task Descarga_que_falla_no_deja_restos()
    {
        var fuente = new FuenteFalsa(new ConsultaLauncher(true, "1.0.1", null)) { Descarga = new ResultadoDescarga(false, null, "HTTP 404") };
        var r = await Ejecutar(Crear(fuente));
        Assert.Equal(EstadoLauncher.Fallo, r.Estado);
        Assert.Contains("404", r.Detalle);
        AssertSinRestos();
    }

    [Fact]
    public async Task Cancelar_a_mitad_propaga_y_no_deja_restos()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Ejecutar(Crear(), cts.Token));
        Assert.Equal("viejo 1.0.0", File.ReadAllText(_exe));
        AssertSinRestos();
    }

    [Fact]
    public async Task Restos_de_un_intento_anterior_se_limpian()
    {
        File.WriteAllText(_exe + ".new", "resto");
        File.WriteAllText(_exe + ".sha256.new", "resto");
        File.WriteAllText(_exe + ".new.part", "resto");
        Publicar("1.0.0", "nuevo 1.0.0");
        var r = await Ejecutar(Crear());
        Assert.Equal(EstadoLauncher.AlDia, r.Estado);
        AssertSinRestos();
    }

    [Fact]
    public async Task Tras_actualizar_el_proceso_nuevo_borra_el_old_y_ya_no_vuelve_a_actualizar()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        await Ejecutar(Crear());
        Assert.True(File.Exists(_exe + ".old"));

        // El "proceso nuevo" (version 1.0.1) arranca: limpia y comprueba.
        var nuevo = Crear(actual: "1.0.1");
        await nuevo.LimpiarViejoAsync(CancellationToken.None);
        Assert.False(File.Exists(_exe + ".old"));
        var r = await Ejecutar(nuevo);
        Assert.Equal(EstadoLauncher.AlDia, r.Estado);
        Assert.Single(_lanzados);
    }

    [Fact]
    public async Task LimpiarViejo_espera_a_que_el_proceso_anterior_suelte_el_archivo()
    {
        File.WriteAllText(_exe + ".old", "x");
        var bloqueo = new FileStream(_exe + ".old", FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        var liberar = Task.Run(async () => { await Task.Delay(100); bloqueo.Dispose(); });
        await Crear().LimpiarViejoAsync(CancellationToken.None);
        await liberar;
        Assert.False(File.Exists(_exe + ".old"));
    }

    [Fact]
    public async Task LimpiarViejo_sin_old_no_hace_nada_y_con_bloqueo_eterno_se_rinde_sin_lanzar()
    {
        await Crear().LimpiarViejoAsync(CancellationToken.None);
        File.WriteAllText(_exe + ".old", "x");
        using var bloqueo = new FileStream(_exe + ".old", FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        await Crear().LimpiarViejoAsync(CancellationToken.None); // 20 intentos de 10 ms
        Assert.True(File.Exists(_exe + ".old"));
    }

    // === Hilo de la ventana ===

    [Fact]
    public async Task El_callback_de_estado_se_ejecuta_en_el_hilo_que_llamo_aunque_la_red_cambie_de_hilo()
    {
        // Regresion: con una fuente de red (la continuacion vuelve en otro hilo) el texto de estado tocaba la ventana desde un hilo del pool.
        Publicar("1.0.1", "nuevo 1.0.1");
        using var contexto = new ContextoDeUnHilo();
        var hilosDelCallback = new List<int>();
        var fuente = new FuenteQueCambiaDeHilo(new FuenteCarpeta(_release));
        var resultado = await contexto.EjecutarAsync(() => Crear(fuente).ActualizarAsync(_ => hilosDelCallback.Add(Environment.CurrentManagedThreadId), null, default));

        Assert.Equal(EstadoLauncher.Relanzado, resultado.Estado);
        Assert.Equal(new[] { contexto.IdHilo }, hilosDelCallback);
    }

    private sealed class FuenteQueCambiaDeHilo : IFuenteLauncher
    {
        private readonly IFuenteLauncher _real;
        public FuenteQueCambiaDeHilo(IFuenteLauncher real) => _real = real;
        public string Descripcion => "cambia de hilo";
        public async Task<ConsultaLauncher> ConsultarAsync(CancellationToken ct)
        {
            await Task.Delay(20, ct).ConfigureAwait(false); // como HttpClient: la continuacion no vuelve al contexto
            return await _real.ConsultarAsync(ct).ConfigureAwait(false);
        }
        public async Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct)
        {
            await Task.Delay(20, ct).ConfigureAwait(false);
            return await _real.DescargarAsync(version, nombre, destino, progreso, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Un hilo con su SynchronizationContext, como el de la interfaz de WPF.</summary>
    private sealed class ContextoDeUnHilo : SynchronizationContext, IDisposable
    {
        private readonly System.Collections.Concurrent.BlockingCollection<(SendOrPostCallback, object?)> _cola = new();
        private readonly Thread _hilo;
        public int IdHilo { get; }

        public ContextoDeUnHilo()
        {
            _hilo = new Thread(() =>
            {
                SetSynchronizationContext(this);
                foreach (var (accion, estado) in _cola.GetConsumingEnumerable()) accion(estado);
            }) { IsBackground = true };
            _hilo.Start();
            IdHilo = _hilo.ManagedThreadId;
        }

        public override void Post(SendOrPostCallback d, object? state) => _cola.Add((d, state));

        public Task<T> EjecutarAsync<T>(Func<Task<T>> trabajo)
        {
            var tcs = new TaskCompletionSource<T>();
            Post(async _ =>
            {
                try { tcs.SetResult(await trabajo()); }
                catch (Exception ex) { tcs.SetException(ex); }
            }, null);
            return tcs.Task;
        }

        public void Dispose() => _cola.CompleteAdding();
    }

    // === FuenteCarpeta ===

    [Fact]
    public async Task FuenteCarpeta_usa_version_txt_o_la_del_exe()
    {
        Publicar("1.0.1", "nuevo 1.0.1");
        var f = new FuenteCarpeta(_release);
        Assert.Equal(new ConsultaLauncher(true, "1.0.1", null), await f.ConsultarAsync(default));

        File.Delete(Path.Combine(_release, "version.txt"));
        var sinTxt = await f.ConsultarAsync(default); // el exe de mentira no tiene recurso de version
        Assert.False(sinTxt.Exito);

        File.Delete(Path.Combine(_release, "YokaiRadio.exe"));
        Assert.False((await f.ConsultarAsync(default)).Exito);
        Assert.False((await new FuenteCarpeta(Path.Combine(_dir, "no-existe")).ConsultarAsync(default)).Exito);

        File.WriteAllText(Path.Combine(_release, "version.txt"), "");
        Assert.False((await f.ConsultarAsync(default)).Exito);
    }

    [Fact]
    public void Crear_elige_la_fuente_segun_el_valor()
    {
        Assert.IsType<FuenteCarpeta>(FuenteGitHubParaPruebas(@"C:\release"));
        Assert.IsType<FuenteCarpeta>(FuenteGitHubParaPruebas(_release));
    }

    // FuenteGitHub.Crear vive en un archivo que depende de Red (si esta enlazado, aqui tambien).
    private static IFuenteLauncher FuenteGitHubParaPruebas(string valor) => FuenteGitHub.Crear(valor);

    private sealed class FuenteFalsa : IFuenteLauncher
    {
        private readonly ConsultaLauncher? _consulta;
        public ResultadoDescarga? Descarga { get; init; }
        public FuenteFalsa(ConsultaLauncher? consulta) => _consulta = consulta;
        public string Descripcion => "falsa";
        public Task<ConsultaLauncher> ConsultarAsync(CancellationToken ct) =>
            _consulta is null ? throw new InvalidOperationException("la fuente reventó") : Task.FromResult(_consulta);
        public Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, IProgress<(long Hecho, long? Total, double Velocidad)>? progreso, CancellationToken ct) =>
            Task.FromResult(Descarga ?? new ResultadoDescarga(false, null, "no hay"));
    }
}
