using System.Net;
using System.Net.Http;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>1.0.8: una versión nueva se instala sin preguntar, no deja sin radio y no cierra nada en uso.</summary>
public partial class DescargasLigerasTests
{
    private const string Anterior = "2.5.0.0-sc.98";
    private readonly List<string> _avisos = new();
    /// <summary>Procesos "abiertos" en el PC simulado.</summary>
    private readonly HashSet<string> _abiertos = new();

    private Flujo Nuevo(Func<CancellationToken, Task<DecisionCliente>>? resolver = null) =>
        new(_ui, Opciones.Parsear(new[] { "--raiz", _raiz, "--repo", "prueba/fork" }), new HttpClient(_github),
            _ => { _cierres++; return Task.FromResult(true); },
            (_, token) => { _alEsperar?.Invoke(); token.ThrowIfCancellationRequested(); return Task.CompletedTask; },
            _abiertos.Contains, resolver);

    private Task<bool?> Arrancar(string? instalada = Anterior, CancellationToken ct = default) =>
        Nuevo().PasoScRadioAsync(new InstalacionActual(instalada is not null, instalada, instalada is null ? null : En(Exe)),
            new UltimaVersion(true, Version, null), _avisos, ct);

    private void SigueLaInstalada()
    {
        Es(Vieja());
        UsuarioIntacto();
        Assert.Equal(0, _cierres);
        Assert.Empty(_ui.Avisos); // ninguna pantalla que pare el arranque
        Assert.Null(_ui.Boton);
    }

    [Fact]
    public async Task Version_nueva_se_instala_sin_preguntar_ni_cerrar_nada()
    {
        Instalado(Vieja());
        Publicar();
        Assert.Null(await Arrancar());
        Assert.Equal(new[] { Json, ZipExe }, _github.Pedidos);
        Es(_nueva);
        UsuarioIntacto();
        SinRestos();
        Assert.Empty(_ui.Avisos);
        Assert.Empty(_avisos);
        Assert.Equal(0, _cierres);
        Assert.Equal(new[] { "Ahora no" }, _ui.Ofrecidos);
        Assert.Null(_ui.Boton);
        Assert.Equal((Paso.ScRadio, EstadoPaso.Hecho), _ui.Pasos[^1]);
    }

    [Fact]
    public async Task Mientras_copia_ya_no_se_puede_saltar()
    {
        Instalado(Vieja());
        Publicar();
        var habiaBoton = true;
        var flujo = new Flujo(_ui, Opciones.Parsear(new[] { "--raiz", _raiz, "--repo", "prueba/fork" }), new HttpClient(_github),
            _ => Task.FromResult(true), (_, _) => Task.CompletedTask, _ => { habiaBoton = _ui.Boton is not null; return false; });
        await flujo.PasoScRadioAsync(new InstalacionActual(true, Anterior, En(Exe)), new UltimaVersion(true, Version, null), _avisos, default);
        Assert.False(habiaBoton);
        Es(_nueva);
    }

    [Theory]
    [InlineData(Json)]
    [InlineData(ZipExe)]
    public async Task Fallo_de_red_sigue_con_la_instalada(string cual)
    {
        Instalado(Vieja());
        Publicar();
        _github.Estados[cual] = HttpStatusCode.ServiceUnavailable;
        Assert.Null(await Arrancar());
        Assert.StartsWith("No se pudo actualizar SC-Radio: no se pudo descargar", _avisos[0]);
        Assert.StartsWith("Sigue instalada la versión", _avisos[1]);
        Assert.Equal((Paso.ScRadio, EstadoPaso.Error), _ui.Pasos[^1]);
        SigueLaInstalada();
    }

    [Fact]
    public async Task Error_inesperado_al_actualizar_sigue_con_la_instalada()
    {
        Instalado(Vieja());
        Publicar();
        File.WriteAllText(Temp, "donde iría la carpeta temp hay un archivo");
        Assert.Null(await Arrancar());
        Assert.StartsWith("No se pudo actualizar SC-Radio: ", _avisos[0]);
        SigueLaInstalada();
    }

    [Theory]
    [InlineData(Json, false)]
    [InlineData(ZipExe, false)]
    [InlineData(ZipExe, true)]   // al cancelar, la red falla con otra excepción
    public async Task Ahora_no_sigue_con_la_instalada(string alPedir, bool otraExcepcion)
    {
        Instalado(Vieja());
        Publicar();
        _github.AlPedir = nombre =>
        {
            if (nombre != alPedir) return;
            _ui.Pulsar();
            if (otraExcepcion) throw new HttpRequestException("conexión cortada");
        };
        Assert.Null(await Arrancar());
        Assert.Empty(_avisos);
        Assert.Equal((Paso.ScRadio, EstadoPaso.Omitido), _ui.Pasos[^1]);
        Assert.Equal(alPedir, _github.Pedidos.Last());
        SigueLaInstalada();
    }

    [Fact]
    public async Task Ahora_no_entre_reintentos_sigue_con_la_instalada()
    {
        Instalado(Vieja());
        Publicar();
        _github.Estados[ZipExe] = HttpStatusCode.ServiceUnavailable;
        _alEsperar = () => _ui.Pulsar();
        Assert.Null(await Arrancar());
        Assert.Empty(_avisos);
        SigueLaInstalada();
    }

    [Fact]
    public async Task Cerrar_la_ventana_mientras_actualiza_cierra_el_launcher()
    {
        Instalado(Vieja());
        Publicar();
        using var cts = new CancellationTokenSource();
        _github.AlPedir = nombre => { if (nombre == ZipExe) cts.Cancel(); };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Arrancar(ct: cts.Token));
        Es(Vieja());
        Assert.Equal(0, _cierres);
    }

    [Fact]
    public async Task Al_dia_no_baja_nada()
    {
        Instalado(Vieja());
        Publicar();
        Assert.Null(await Arrancar(instalada: Version));
        Assert.Empty(_github.Urls);
        Assert.Empty(_ui.Ofrecidos);
        SigueLaInstalada();
    }

    [Fact]
    public async Task Radio_abierta_al_arrancar_no_se_toca()
    {
        Instalado(Vieja());
        Publicar();
        _abiertos.Add("SR-ClientRadio");
        await Nuevo(_ => Task.FromResult(DecisionCliente.Terminar)).EjecutarAsync(default);
        Assert.Empty(_github.Urls);
        SigueLaInstalada();
    }

    [Fact]
    public async Task Radio_abierta_durante_la_descarga_no_se_cierra_ni_se_actualiza()
    {
        Instalado(Vieja());
        Publicar();
        _github.AlPedir = nombre => { if (nombre == ZipExe) _abiertos.Add("SR-ClientRadio"); };
        Assert.False(await Arrancar()); // otra vuelta: la trae al frente
        Es(Vieja());
        UsuarioIntacto();
        Assert.Equal(0, _cierres);
        Assert.Empty(_ui.Avisos);
        Assert.True(File.Exists(Path.Combine(Temp, ZipExe))); // no se vuelve a bajar

        _abiertos.Clear();
        _github.Urls.Clear();
        _github.AlPedir = null;
        Assert.Null(await Arrancar());
        Assert.Equal(new[] { Json }, _github.Pedidos);
        Es(_nueva);
    }

    [Fact]
    public async Task Servidor_abierto_se_actualiza_sin_cerrarlo()
    {
        Instalado(Vieja());
        Publicar();
        _abiertos.Add("SRS-Server");
        Assert.Null(await Arrancar());
        Es(_nueva);
        Assert.Equal(0, _cierres);
        Assert.Empty(_avisos);
    }

    [Fact]
    public async Task Servidor_abierto_con_el_zip_completo_no_se_cierra_y_sigue_la_instalada()
    {
        Instalado(Vieja()); // sin lista de archivos en la release: paquete completo
        _abiertos.Add("SRS-Server");
        Directory.CreateDirectory(Temp);
        using (var zip = File.Create(Path.Combine(Temp, ZipCompleto))) zip.SetLength(Red.TamanoMinimoZip); // ya bajado; no llega a abrirse
        Assert.Null(await Arrancar());
        Assert.Contains("SRS-Server.exe", _avisos[0]);
        SigueLaInstalada();
    }

    [Theory]
    [InlineData(null)]           // instalación nueva
    [InlineData("2.3.0.0")]      // SRS oficial
    public async Task Instalacion_nueva_u_oficial_igual_que_antes(string? instalada)
    {
        if (instalada is not null) Instalado(Vieja());
        Publicar();
        Assert.Null(await Arrancar(instalada));
        Es(_nueva);
        Assert.Equal(1, _cierres);
        Assert.Empty(_ui.Ofrecidos);
    }
}
