using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>1.0.9: Visual C++. PC y GitHub falsos: aquí no se ejecuta ningún instalador.</summary>
public sealed class VisualCTests : IDisposable
{
    private readonly string _temp = Path.Combine(Path.GetTempPath(), "YokaiRadio-vc-" + Guid.NewGuid().ToString("N"));
    private readonly InterfazFalsa _ui = new();
    private readonly GitHubFalso _red = new();
    private readonly byte[] _instalador = { 77, 90, 1, 2, 3 };

    // El PC simulado
    private Version? _antes = new(14, 52);
    private Version? _despues = new(14, 52);
    private bool _instalado;
    private bool _firmaBuena = true;
    private int? _codigo = 0;
    private Func<Task>? _alEjecutar;
    private readonly List<string> _ejecutados = new();
    private readonly List<string> _argumentos = new();
    /// <summary>Lo que hace la segunda ejecución (reparar), si la hay: su código y si repone las DLL.</summary>
    private int? _codigoReparar = 0;
    private bool _repararRepone;
    private Func<bool>? _alComprobarFirma;
    private byte[]? _loEjecutado;
    private bool _sePudoCambiar;

    private string Descargado => Path.Combine(_temp, VisualC.Instalador);
    private string Recuerdo => Path.Combine(_temp + "-cliente", VisualC.Recuerdo);

    public VisualCTests()
    {
        _red.Archivos["vc_redist.x64.exe"] = _instalador;
        Directory.CreateDirectory(_temp + "-cliente");
    }

    public void Dispose()
    {
        if (Directory.Exists(_temp)) Directory.Delete(_temp, true);
        Directory.Delete(_temp + "-cliente", true);
    }

    private Task Asegurar(CancellationToken ct = default) => new ComponenteVisualC(_ui, new HttpClient(_red),
        (_, token) => { token.ThrowIfCancellationRequested(); return Task.CompletedTask; },
        new EquipoVisualC(
            _ => _instalado ? _despues : _antes,
            _ => _alComprobarFirma?.Invoke() ?? _firmaBuena,
            async (ruta, argumentos, _) =>
            {
                _ejecutados.Add(ruta);
                _argumentos.Add(argumentos);
                if (argumentos == VisualC.Reparar)
                {
                    if (_repararRepone) _despues = new Version(14, 52);
                    return _codigoReparar;
                }
                _loEjecutado = File.ReadAllBytes(ruta);
                try { File.WriteAllBytes(ruta, new byte[] { 0 }); _sePudoCambiar = true; }
                catch (IOException) { }
                if (_alEjecutar is not null) await _alEjecutar();
                _instalado = true;
                return _codigo;
            })).AsegurarAsync(_temp, Recuerdo, ct);

    private string Aviso()
    {
        var aviso = Assert.Single(_ui.Avisos);
        Assert.Equal(new[] { "Continuar" }, aviso.Botones);
        return aviso.Texto;
    }

    private void NoQuedaNada()
    {
        Assert.False(File.Exists(Descargado));
        Assert.False(File.Exists(Descargado + ".part"));
        Assert.Null(_ui.Boton);
    }

    [Fact]
    public async Task Presente_no_descarga_nada_ni_dice_nada()
    {
        await Asegurar();
        Assert.Empty(_red.Urls);
        Assert.Empty(_ejecutados);
        Assert.Empty(_ui.Avisos);
        Assert.Empty(_ui.Estados);
        Assert.Empty(_ui.Pasos);
        Assert.False(Directory.Exists(_temp));
    }

    [Theory]
    [InlineData(null)]     // no está
    [InlineData("14.29")]  // demasiado viejo
    public async Task Falta_o_viejo_se_baja_de_Microsoft_y_se_instala(string? version)
    {
        _antes = version is null ? null : Version.Parse(version);
        await Asegurar();
        Assert.Equal(new[] { VisualC.Url }, _red.Urls);
        Assert.Equal(new[] { Descargado }, _ejecutados);
        Assert.Equal(_instalador, _loEjecutado);
        Assert.False(_sePudoCambiar); // entre comprobar la firma y ejecutar no se puede cambiar
        Assert.Empty(_ui.Avisos);
        Assert.Equal(new[] { "Ahora no" }, _ui.Ofrecidos);
        NoQuedaNada();
    }

    [Fact]
    public async Task Firma_mala_no_se_ejecuta()
    {
        _antes = null;
        _firmaBuena = false;
        await Asegurar();
        Assert.Empty(_ejecutados);
        Assert.Equal("No se pudo instalar Visual C++ (la descarga no es válida). La radio puede no funcionar.", Aviso());
        NoQuedaNada();
    }

    [Theory]
    [InlineData(null)]                          // no en el permiso de Windows
    [InlineData(1602)]
    [InlineData(unchecked((int)0x80070642))]
    public async Task Rechazado_avisa_y_sigue(int? codigo)
    {
        _antes = null;
        _despues = null;
        _codigo = codigo;
        await Asegurar();
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
        NoQuedaNada();
    }

    [Fact]
    public async Task Ahora_no_avisa_y_no_ejecuta()
    {
        _antes = null;
        _red.AlPedir = _ => _ui.Pulsar();
        await Asegurar();
        Assert.Empty(_ejecutados);
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
        NoQuedaNada();
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable, 3)]
    [InlineData(HttpStatusCode.NotFound, 1)]
    public async Task Fallo_de_red_avisa_y_sigue(HttpStatusCode estado, int peticiones)
    {
        _antes = null;
        _red.Estados["vc_redist.x64.exe"] = estado;
        await Asegurar();
        Assert.Equal(peticiones, _red.Urls.Count);
        Assert.Empty(_ejecutados);
        Assert.Equal("No se pudo instalar Visual C++ (no se pudo descargar). La radio puede no funcionar.", Aviso());
        NoQuedaNada();
    }

    // === Anterior al mínimo, con todas las DLL: una sola vez y sin avisos ===

    public enum NoInstala { Rechaza, AhoraNo, SinRed, FirmaMala, Error, Tarda, Excepcion }

    [Theory]
    [InlineData(NoInstala.Rechaza)]
    [InlineData(NoInstala.AhoraNo)]
    [InlineData(NoInstala.SinRed)]
    [InlineData(NoInstala.FirmaMala)]
    [InlineData(NoInstala.Error)]
    [InlineData(NoInstala.Tarda)]
    [InlineData(NoInstala.Excepcion)]
    public async Task Anterior_se_ofrece_una_vez_y_no_avisa(NoInstala como)
    {
        _antes = new(14, 29);
        _despues = new(14, 29);
        switch (como)
        {
            case NoInstala.Rechaza: _codigo = null; break;
            case NoInstala.AhoraNo: _red.AlPedir = _ => _ui.Pulsar(); break;
            case NoInstala.SinRed: _red.Estados["vc_redist.x64.exe"] = HttpStatusCode.ServiceUnavailable; break;
            case NoInstala.FirmaMala: _firmaBuena = false; break;
            case NoInstala.Error: _codigo = 1603; break;
            case NoInstala.Tarda: _alEjecutar = () => throw new OperationCanceledException(); break;
            case NoInstala.Excepcion: _alEjecutar = () => throw new InvalidOperationException("fallo"); break;
        }
        await Asegurar();
        Assert.NotEmpty(_red.Urls);
        Assert.Empty(_ui.Avisos);
        Assert.Equal(VisualC.Minima.ToString(), File.ReadAllText(Recuerdo));
        NoQuedaNada();

        _red.Urls.Clear();
        _ejecutados.Clear();
        _ui.Ofrecidos.Clear();
        _ui.Estados.Clear();
        _instalado = false;
        await Asegurar();
        Assert.Empty(_red.Urls);
        Assert.Empty(_ejecutados);
        Assert.Empty(_ui.Ofrecidos);
        Assert.Empty(_ui.Estados);
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task El_recuerdo_no_tapa_que_despues_falte()
    {
        _antes = new(14, 29);
        _codigo = null;
        _despues = new(14, 29);
        await Asegurar();
        Assert.True(File.Exists(Recuerdo));

        _red.Urls.Clear();
        _instalado = false;
        _antes = null; // ahora no está
        _despues = null;
        await Asegurar();
        Assert.Equal(new[] { VisualC.Url }, _red.Urls);
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
    }

    [Fact]
    public async Task Falta_se_ofrece_en_cada_arranque()
    {
        _antes = null;
        _despues = null;
        _codigo = null;
        await Asegurar();
        _instalado = false;
        await Asegurar();
        Assert.Equal(2, _ejecutados.Count);
        Assert.Equal(2, _ui.Avisos.Count);
        Assert.False(File.Exists(Recuerdo));
    }

    [Fact]
    public async Task Con_otro_minimo_se_vuelve_a_ofrecer()
    {
        File.WriteAllText(Recuerdo, "14.30"); // lo que dejó un launcher que pedía menos
        _antes = new(14, 29);
        await Asegurar();
        Assert.Single(_ejecutados);
        Assert.Equal(VisualC.Minima.ToString(), File.ReadAllText(Recuerdo));
    }

    [Fact]
    public async Task Cerrar_la_ventana_no_cuenta_como_ofrecido()
    {
        _antes = new(14, 29);
        using var cts = new CancellationTokenSource();
        _red.AlPedir = _ => cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Asegurar(cts.Token));
        Assert.False(File.Exists(Recuerdo));
    }

    [Theory]
    [InlineData(3010, null)]
    [InlineData(1641, null)]
    [InlineData(3010, "14.29")]
    public async Task Reinicio_pendiente_con_las_dll_ya_puestas_no_avisa(int codigo, string? antes)
    {
        _antes = antes is null ? null : Version.Parse(antes);
        _codigo = codigo; // _despues ya es la nueva: solo quedan copias viejas por borrar
        await Asegurar();
        Assert.Empty(_ui.Avisos);
        Assert.Equal(new[] { VisualC.Argumentos }, _argumentos);
        NoQuedaNada();
    }

    [Theory]
    [InlineData(3010)]
    [InlineData(1641)]
    public async Task Pide_reinicio(int codigo)
    {
        _antes = new(14, 29);
        _despues = new(14, 29); // el archivo en uso no cambia hasta reiniciar
        _codigo = codigo;
        await Asegurar();
        Assert.Equal(ComponenteVisualC.Reinicia, Aviso());
        NoQuedaNada();
    }

    [Fact]
    public async Task Ya_hay_uno_mas_nuevo_1638_y_esta_bien_no_dice_nada()
    {
        _antes = null;
        _codigo = 1638;
        await Asegurar();
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task Error_del_instalador_avisa_sin_reparar()
    {
        _antes = null;
        _despues = null;
        _codigo = 1603;
        await Asegurar();
        Assert.Equal("No se pudo instalar Visual C++ (error 1603). La radio puede no funcionar.", Aviso());
        Assert.Equal(new[] { VisualC.Argumentos }, _argumentos);
    }

    // === DLL borrada o dañada con Visual C++ registrado ===

    [Fact]
    public async Task Instala_con_0_y_sigue_faltando_repara_una_vez()
    {
        _antes = null;
        _despues = null;
        _repararRepone = true;
        await Asegurar();
        Assert.Equal(new[] { VisualC.Argumentos, VisualC.Reparar }, _argumentos);
        Assert.Equal("/repair /quiet /norestart", _argumentos[1]);
        Assert.Empty(_ui.Avisos);
        NoQuedaNada();
    }

    [Theory]
    [InlineData(0)]       // tampoco repara
    [InlineData(null)]    // no al segundo permiso
    [InlineData(1638)]
    public async Task Si_reparar_no_lo_arregla_dice_sin_instalar(int? codigo)
    {
        _antes = null;
        _despues = null;
        _codigoReparar = codigo;
        await Asegurar();
        Assert.Equal(2, _argumentos.Count);
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
    }

    [Fact]
    public async Task Mas_nuevo_registrado_y_falta_no_repara()
    {
        _antes = null;
        _despues = null;
        _codigo = 1638;
        await Asegurar();
        Assert.Equal(new[] { VisualC.Argumentos }, _argumentos);
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
    }

    [Fact]
    public async Task Solo_anterior_no_repara()
    {
        _antes = new(14, 29);
        _despues = new(14, 29);
        await Asegurar();
        Assert.Equal(new[] { VisualC.Argumentos }, _argumentos);
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task Instalador_que_no_termina_no_deja_sin_launcher()
    {
        _antes = null;
        _alEjecutar = () => throw new OperationCanceledException(); // lo que hace la espera al agotarse el tope
        await Asegurar();
        Assert.Contains("tardando", Aviso());
    }

    [Fact]
    public async Task Error_inesperado_avisa_sin_ensenar_el_mensaje_de_Windows()
    {
        _antes = null;
        _alEjecutar = () => throw new UnauthorizedAccessException(@"Access to the path 'C:\algo' is denied.");
        await Asegurar();
        Assert.Equal(ComponenteVisualC.SinInstalar, Aviso());
        NoQuedaNada();
    }

    [Fact]
    public async Task La_firma_se_comprueba_fuera_del_hilo_que_llama()
    {
        _antes = null;
        using var seguir = new ManualResetEventSlim();
        // En el mismo hilo esto no se soltaría nunca: caducaría y daría la firma por mala.
        _alComprobarFirma = () => seguir.Wait(TimeSpan.FromSeconds(10));
        var paso = Asegurar();
        seguir.Set();
        await paso;
        Assert.Single(_ejecutados);
    }

    [Fact]
    public async Task Cerrar_mientras_se_comprueba_la_firma_no_pide_permiso()
    {
        _antes = null;
        using var cts = new CancellationTokenSource();
        _alComprobarFirma = () => { cts.Cancel(); return true; };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Asegurar(cts.Token));
        Assert.Empty(_ejecutados);
        NoQuedaNada();
    }

    [Fact]
    public async Task Cerrar_la_ventana_cierra_el_launcher()
    {
        _antes = null;
        using var cts = new CancellationTokenSource();
        _red.AlPedir = _ => cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Asegurar(cts.Token));
        Assert.Empty(_ejecutados);
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public void Cada_dll_se_mira_por_separado()
    {
        Assert.Equal(new[] { "vcruntime140_1.dll" },
            VisualC.Faltan(dll => dll == "vcruntime140_1.dll" ? null : new Version(14, 41, 34120)));
        Assert.Equal(new[] { "msvcp140.dll" },
            VisualC.Faltan(dll => dll == "msvcp140.dll" ? new Version(14, 40, 33810) : new Version(14, 41)));
    }

    [Theory]
    [InlineData("CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", true)]
    [InlineData("CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", true)]
    [InlineData("CN=Microsoft Corporation, O=Otro, C=US", false)]
    [InlineData("CN=Microsoft Corporation, C=US", false)]
    [InlineData("CN=Microsoft Corporation, O=Microsoft Corporation Ltd", false)]
    [InlineData("CN=\"X, O=Microsoft Corporation\", O=Otro", false)]
    public void Solo_vale_el_firmante_Microsoft(string sujeto, bool vale) =>
        Assert.Equal(vale, VisualC.EsSujetoDeMicrosoft(new X500DistinguishedName(sujeto)));

    // === Lo real, solo leyendo ===

    private static string Dotnet => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");

    [Fact]
    public void Firma_real_de_Microsoft()
    {
        Assert.True(EquipoVisualCReal.EsDeMicrosoft(Dotnet));
    }

    [Fact]
    public void Firma_real_archivo_sin_firma_o_alterado_no_vale()
    {
        Directory.CreateDirectory(_temp);
        var sinFirma = Path.Combine(_temp, "sin-firma.exe");
        File.WriteAllBytes(sinFirma, _instalador);
        Assert.False(EquipoVisualCReal.EsDeMicrosoft(sinFirma));

        var alterado = Path.Combine(_temp, "alterado.exe");
        var bytes = File.ReadAllBytes(Dotnet);
        bytes[bytes.Length / 2] ^= 0xFF; // el certificado sigue dentro, pero el contenido ya no es el firmado
        File.WriteAllBytes(alterado, bytes);
        Assert.False(EquipoVisualCReal.EsDeMicrosoft(alterado));
    }

    [Theory]
    [InlineData(0)]   // vacía
    [InlineData(5)]   // dañada, sin versión
    public void Dll_sin_version_cuenta_como_que_falta(int bytes)
    {
        Directory.CreateDirectory(_temp);
        var dll = Path.Combine(_temp, "vcruntime140.dll");
        File.WriteAllBytes(dll, _instalador.Take(bytes).ToArray());
        Assert.Null(EquipoVisualCReal.VersionDeArchivo(dll));
    }

    [Fact]
    public void Version_real_de_una_dll_de_Windows()
    {
        Assert.NotNull(EquipoVisualCReal.VersionDll("kernel32.dll"));
        Assert.Null(EquipoVisualCReal.VersionDll("no-existe-yokai.dll"));
    }
}
