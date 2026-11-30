using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

public class ClienteAbiertoTests
{
    private static InfoCliente Visible(int pid = 100, long ventana = 777) => new(pid, new DateTime(2026, 11, 28, 22, 40, 5), 3, 2, true, ventana);
    private static InfoCliente SinVentanas(int pid = 9672) => new(pid, new DateTime(2026, 11, 28, 22, 40, 5), 0, 0, true, 0);

    /// <summary>El sistema, simulado: lista de radios, qué pasa al cerrarlas y si se puede traer una al frente.</summary>
    private sealed class Escenario
    {
        public List<InfoCliente> Radios = new();
        public bool CierraBien = true;
        public bool AlFrentePuede = true;
        public bool AlFrenteLanza;
        public int Cierres, Pausas;
        public long? Traida;
        public InterfazFalsa Ui = new();

        public ControlClienteAbierto Control() => new(Ui,
            () => Radios,
            _ => { Cierres++; if (CierraBien) Radios.Clear(); return Task.FromResult(CierraBien); },
            v => { if (AlFrenteLanza) throw new InvalidOperationException("denegado"); Traida = v; return AlFrentePuede; },
            _ => { Pausas++; return Task.CompletedTask; });
    }

    [Fact]
    public void NoSeVe_sin_ventanas_visibles() => Assert.True(SinVentanas().NoSeVe);

    [Fact]
    public void NoSeVe_con_ventanas_ocultas_solo() =>
        Assert.True(new InfoCliente(1, null, 1, 0, true, 0).NoSeVe); // p. ej. solo la ventana oculta del icono de bandeja

    [Fact]
    public void NoSeVe_si_la_visible_esta_colgada() =>
        Assert.True(new InfoCliente(1, null, 2, 1, false, 5).NoSeVe);

    [Fact]
    public void Se_ve_con_una_ventana_visible_que_responde() => Assert.False(Visible().NoSeVe);

    [Fact]
    public void Describir_lleva_pid_inicio_y_ventanas()
    {
        var t = SinVentanas().Describir();
        Assert.Contains("PID 9672", t);
        Assert.Contains("2026-11-28 22:40:05", t);
        Assert.Contains("0 ventanas (0 visibles)", t);
        Assert.Contains("no se ve", t);
    }

    [Fact]
    public void Describir_sin_hora_de_inicio_lo_dice()
    {
        Assert.Contains("inicio desconocida", new InfoCliente(5, null, 2, 1, true, 3).Describir());
    }

    [Fact]
    public async Task Sin_radio_abierta_sigue_sin_preguntar()
    {
        var e = new Escenario();
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Empty(e.Ui.Avisos);
        Assert.Equal(0, e.Pausas);
    }

    [Fact]
    public async Task Radio_con_ventana_se_trae_al_frente_y_el_launcher_termina()
    {
        var e = new Escenario();
        e.Radios.Add(Visible(ventana: 4242));
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Equal(4242, e.Traida);
        Assert.Contains(ControlClienteAbierto.TextoAlFrente, e.Ui.Estados);
        Assert.Empty(e.Ui.Avisos);          // no se pregunta nada
        Assert.Equal(0, e.Cierres);          // y no se toca la radio
        Assert.Equal(1, e.Pausas);
        Assert.Contains((Paso.ScRadio, EstadoPaso.Omitido), e.Ui.Pasos);
    }

    [Fact]
    public async Task Radio_con_ventana_que_no_se_puede_traer_deja_el_aviso_de_siempre()
    {
        var e = new Escenario { AlFrentePuede = false };
        e.Radios.Add(Visible());
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Contains(ControlClienteAbierto.TextoYaAbierta, e.Ui.Estados);
        Assert.DoesNotContain(ControlClienteAbierto.TextoAlFrente, e.Ui.Estados);
        Assert.Contains((Paso.ScRadio, EstadoPaso.Error), e.Ui.Pasos);
        Assert.Equal(0, e.Cierres);
        Assert.Equal(1, e.Pausas);
    }

    [Fact]
    public async Task Radio_con_ventana_si_traerla_lanza_deja_el_aviso_de_siempre()
    {
        var e = new Escenario { AlFrenteLanza = true };
        e.Radios.Add(Visible());
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Contains(ControlClienteAbierto.TextoYaAbierta, e.Ui.Estados);
        Assert.Equal(0, e.Cierres);
    }

    [Fact]
    public async Task Radio_que_no_se_ve_pregunta_con_los_textos_pedidos()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(1); // Salir
        await e.Control().ResolverAsync(default);
        var aviso = Assert.Single(e.Ui.Avisos);
        Assert.Equal("Hay una SC-Radio abierta que no se ve.", aviso.Texto);
        Assert.True(aviso.Error);
        Assert.Equal(new[] { "Cerrarla y seguir", "Salir" }, aviso.Botones);
    }

    [Fact]
    public async Task Radio_que_no_se_ve_Salir_no_toca_nada()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(1);
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Equal(0, e.Cierres);
        Assert.Null(e.Traida);
        Assert.Single(e.Radios);
    }

    [Fact]
    public async Task Radio_que_no_se_ve_Cerrarla_y_seguir_la_cierra_y_sigue()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(0);
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Equal(1, e.Cierres);
        Assert.Empty(e.Radios);
        Assert.Single(e.Ui.Avisos);          // solo la pregunta: no hay aviso de error
        Assert.Equal((Paso.ScRadio, EstadoPaso.Pendiente), e.Ui.Pasos[^1]); // el paso se limpia para el recorrido normal
    }

    [Fact]
    public async Task Radio_que_no_se_ve_y_no_se_deja_cerrar_da_el_aviso_y_Salir_termina()
    {
        var e = new Escenario { CierraBien = false };
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(0); // Cerrarla y seguir
        e.Ui.Elecciones.Enqueue(1); // Salir
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Equal(2, e.Ui.Avisos.Count);
        Assert.Equal("No se ha podido cerrar. Reinicia el PC o ciérrala desde el Administrador de tareas (Detalles, SR-ClientRadio.exe).", e.Ui.Avisos[1].Texto);
        Assert.True(e.Ui.Avisos[1].Error);
        Assert.Equal(new[] { "Reintentar", "Salir" }, e.Ui.Avisos[1].Botones);
    }

    [Fact]
    public async Task Si_no_se_pudo_cerrar_Reintentar_vuelve_a_empezar()
    {
        var e = new Escenario { CierraBien = false };
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(0);
        e.Ui.Elecciones.Enqueue(0); // Reintentar
        Assert.Equal(DecisionCliente.Reintentar, await e.Control().ResolverAsync(default));
        Assert.Equal(1, e.Cierres);
    }

    [Fact]
    public async Task Radio_colgada_cuenta_como_que_no_se_ve()
    {
        var e = new Escenario();
        e.Radios.Add(new InfoCliente(7, null, 2, 1, false, 9));
        e.Ui.Elecciones.Enqueue(0);
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Null(e.Traida);
        Assert.Equal(1, e.Cierres);
    }

    [Fact]
    public async Task Una_fantasma_junto_a_una_radio_que_si_se_ve_no_molesta()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas(1));
        e.Radios.Add(Visible(2, ventana: 55));
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Equal(55, e.Traida);
        Assert.Empty(e.Ui.Avisos);
        Assert.Equal(0, e.Cierres);
    }

    [Fact]
    public async Task Varias_fantasmas_se_ofrecen_cerrar_juntas()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas(1));
        e.Radios.Add(SinVentanas(2));
        e.Ui.Elecciones.Enqueue(0);
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Single(e.Ui.Avisos);
        Assert.Equal(1, e.Cierres);
    }
}
