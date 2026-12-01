using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

public class ClienteAbiertoTests
{
    private static readonly DateTime Hoy = new(2026, 11, 30, 12, 0, 0);
    private static readonly TimeSpan DosDias = TimeSpan.FromDays(2);

    private static InfoCliente Visible(int pid = 100, long ventana = 777) => new(pid, Hoy - DosDias, 3, 2, true, ventana);
    /// <summary>Sin ventanas visibles; por defecto vieja (como la de webo, de hace dos días).</summary>
    private static InfoCliente SinVentanas(int pid = 9672, TimeSpan? edad = null) => new(pid, Hoy - (edad ?? DosDias), 0, 0, true, 0);

    /// <summary>El sistema, simulado: radios, mutex, reloj (cada espera lo adelanta) y qué pasa al cerrar o traer al frente.</summary>
    private sealed class Escenario
    {
        public List<InfoCliente> Radios = new();
        public bool Mutex;
        public bool CierraBien = true;
        public bool AlFrentePuede = true;
        public bool AlFrenteLanza;
        public int Cierres, Esperas;
        public DateTime Ahora = Hoy;
        public long? Traida;
        public Action<int>? AlEsperar; // recibe cuántas esperas van (para que aparezca una ventana, salga el proceso...)
        public InterfazFalsa Ui = new();
        public Func<InfoCliente, CancellationToken, Task<string>>? Diagnostico;

        public ControlClienteAbierto Control() => new(Ui,
            () => Radios.ToList(),
            () => Mutex,
            _ => { Cierres++; if (CierraBien) Radios.Clear(); return Task.FromResult(CierraBien); },
            v => { if (AlFrenteLanza) throw new InvalidOperationException("denegado"); Traida = v; return AlFrentePuede; },
            () => Ahora,
            (t, _) => { Esperas++; Ahora += t; AlEsperar?.Invoke(Esperas); return Task.CompletedTask; },
            Diagnostico);
    }

    [Fact]
    public void NoSeVe_sin_ventanas_visibles() => Assert.True(SinVentanas().NoSeVe);

    [Fact]
    public void NoSeVe_con_ventanas_ocultas_solo() =>
        Assert.True(new InfoCliente(1, Hoy, 1, 0, true, 0).NoSeVe); // p. ej. solo la ventana oculta del icono de bandeja

    [Fact]
    public void NoSeVe_si_la_visible_esta_colgada() =>
        Assert.True(new InfoCliente(1, Hoy, 2, 1, false, 5).NoSeVe);

    [Fact]
    public void Se_ve_con_una_ventana_visible_que_responde() => Assert.False(Visible().NoSeVe);

    [Fact]
    public void Describir_lleva_pid_inicio_y_ventanas()
    {
        var t = new InfoCliente(9672, new DateTime(2026, 11, 28, 22, 40, 5), 0, 0, true, 0).Describir();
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
        Assert.Equal(0, e.Esperas);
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
        Assert.Equal(1, e.Esperas); // los 3 s para leer el aviso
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
        Assert.Equal(1, e.Esperas); // los 3 s para leer el aviso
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
        e.Radios.Add(new InfoCliente(7, Hoy - DosDias, 2, 1, false, 9));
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

    // ---- Diagnostico de la radio que no se ve (1.0.4) ----

    [Fact]
    public async Task Diagnostico_se_hace_por_cada_radio_que_no_se_ve_y_antes_de_preguntar()
    {
        var e = new Escenario();
        var orden = new List<string>();
        e.Radios.Add(SinVentanas(1));
        e.Radios.Add(SinVentanas(2));
        e.Diagnostico = (c, _) => { orden.Add($"diag {c.Pid}"); return Task.FromResult($"Diagnóstico de la SR-ClientRadio PID {c.Pid}: hilos 1 hilo"); };
        e.Ui.AlPreguntar = () => orden.Add("pregunta");
        e.Ui.Elecciones.Enqueue(1);
        await e.Control().ResolverAsync(default);
        Assert.Equal(new[] { "diag 1", "diag 2", "pregunta" }, orden.OrderBy(x => x == "pregunta" ? 1 : 0).ThenBy(x => x).ToArray());
        Assert.Equal("pregunta", orden[^1]);
    }

    [Fact]
    public async Task Diagnostico_no_se_hace_si_hay_una_radio_que_se_ve_ni_si_no_hay_radios()
    {
        var llamadas = 0;
        var e = new Escenario { Diagnostico = (_, _) => { llamadas++; return Task.FromResult("x"); } };
        await e.Control().ResolverAsync(default);                     // sin radios
        e.Radios.Add(SinVentanas(1));
        e.Radios.Add(Visible(2));
        await e.Control().ResolverAsync(default);                     // una se ve: se trae al frente
        Assert.Equal(0, llamadas);
    }

    [Fact]
    public async Task Diagnostico_que_lanza_no_estorba_ni_cambia_la_decision()
    {
        var e = new Escenario { Diagnostico = (_, _) => throw new InvalidOperationException("boom") };
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(0);
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Equal(1, e.Cierres);
        Assert.Equal(new[] { "Cerrarla y seguir", "Salir" }, Assert.Single(e.Ui.Avisos).Botones);
    }

    [Fact]
    public async Task Diagnostico_no_cambia_los_textos_que_ve_el_usuario()
    {
        var e = new Escenario { Diagnostico = (c, _) => Task.FromResult("Diagnóstico ...") };
        e.Radios.Add(SinVentanas());
        e.Ui.Elecciones.Enqueue(1);
        await e.Control().ResolverAsync(default);
        var aviso = Assert.Single(e.Ui.Avisos);
        Assert.Equal(ControlClienteAbierto.TextoNoSeVe, aviso.Texto);
        Assert.DoesNotContain(e.Ui.Estados, s => s.Contains("Diagnóstico"));
    }

    [Fact]
    public async Task Diagnostico_deja_una_linea_AVISO_por_proceso_en_el_log()
    {
        var dir = Path.Combine(Path.GetTempPath(), "yokai-log-" + Guid.NewGuid().ToString("N"));
        try
        {
            Registro.Iniciar(dir);
            var e = new Escenario { Diagnostico = (c, _) => Task.FromResult($"Diagnóstico de la SR-ClientRadio PID {c.Pid}: LINEA-UNICA-{c.Pid}") };
            e.Radios.Add(SinVentanas(11));
            e.Radios.Add(SinVentanas(12));
            e.Ui.Elecciones.Enqueue(1);
            await e.Control().ResolverAsync(default);
            // otros tests escriben en el mismo registro a la vez: se lee sin bloquearles
            using var fs = new FileStream(Path.Combine(dir, "launcher-log.txt"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs);
            var lineas = sr.ReadToEnd().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
            Assert.Single(lineas, l => l.Contains("LINEA-UNICA-11"));
            Assert.Single(lineas, l => l.Contains("LINEA-UNICA-12"));
            Assert.All(lineas.Where(l => l.Contains("LINEA-UNICA")), l => Assert.Contains("[AVISO]", l));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ---- Radio que esta arrancando (1.0.2): nunca se ofrece cerrarla antes de la gracia ----

    [Fact]
    public void EsReciente_es_menor_que_la_gracia_y_sin_hora_cuenta_como_reciente()
    {
        var g = ControlClienteAbierto.Gracia;
        Assert.Equal(TimeSpan.FromSeconds(90), g);
        Assert.True(new InfoCliente(1, Hoy - TimeSpan.FromSeconds(89), 0, 0, true, 0).EsReciente(Hoy, g));
        Assert.False(new InfoCliente(1, Hoy - TimeSpan.FromSeconds(90), 0, 0, true, 0).EsReciente(Hoy, g));
        Assert.False(new InfoCliente(1, Hoy - DosDias, 0, 0, true, 0).EsReciente(Hoy, g));
        Assert.True(new InfoCliente(1, null, 0, 0, true, 0).EsReciente(Hoy, g));
    }

    [Fact]
    public async Task Radio_que_arranca_con_mutex_y_sin_ventana_espera_sin_ofrecer_cerrarla_y_la_trae_al_frente_cuando_sale()
    {
        var e = new Escenario { Mutex = true };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(8)));
        e.AlEsperar = n => { if (n == 20) { e.Radios.Clear(); e.Radios.Add(Visible(5, ventana: 321)); } };
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Contains(ControlClienteAbierto.TextoAbriendose, e.Ui.Estados);
        Assert.Contains(ControlClienteAbierto.TextoAlFrente, e.Ui.Estados);
        Assert.Equal(321, e.Traida);
        Assert.Empty(e.Ui.Avisos);  // ni pregunta ni [Cerrarla y seguir]
        Assert.Equal(0, e.Cierres);
        Assert.Equal(21, e.Esperas); // 20 sondeos + los 3 s de leer el aviso
    }

    [Fact]
    public async Task Radio_que_arranca_y_acaba_saliendo_deja_seguir_el_arranque()
    {
        var e = new Escenario { Mutex = true };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(8)));
        e.AlEsperar = n => { if (n == 10) e.Radios.Clear(); }; // la oculta no llego a conectar y salio sola
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Empty(e.Ui.Avisos);
        Assert.Equal(0, e.Cierres);
        Assert.Equal((Paso.ScRadio, EstadoPaso.Pendiente), e.Ui.Pasos[^1]);
    }

    [Fact]
    public async Task Sin_mutex_pero_de_menos_de_90_s_tampoco_se_trata_como_fantasma()
    {
        var e = new Escenario { Mutex = false };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(10)));
        e.AlEsperar = n => { if (n == 6) e.Radios[0] = Visible(5, ventana: 9); };
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Empty(e.Ui.Avisos);
        Assert.Equal(0, e.Cierres);
        Assert.Equal(9, e.Traida);
    }

    [Fact]
    public async Task Si_la_que_arranca_sigue_sin_ventana_pasados_los_90_s_se_ofrece_cerrarla()
    {
        var e = new Escenario { Mutex = true };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(10))); // cumple 90 s a los 80 s de espera
        e.Ui.Elecciones.Enqueue(1); // Salir
        await e.Control().ResolverAsync(default);
        var aviso = Assert.Single(e.Ui.Avisos);
        Assert.Equal(ControlClienteAbierto.TextoNoSeVe, aviso.Texto);
        Assert.Equal(160, e.Esperas);   // 80 s a 0,5 s
        Assert.Equal(0, e.Cierres);
    }

    [Fact]
    public async Task Con_mutex_y_vieja_se_ofrece_cerrarla_sin_esperar()
    {
        var e = new Escenario { Mutex = true };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(90))); // justo en el limite: ya no es reciente
        e.Ui.Elecciones.Enqueue(0);
        Assert.Equal(DecisionCliente.Seguir, await e.Control().ResolverAsync(default));
        Assert.Equal(0, e.Esperas);
        Assert.Equal(1, e.Cierres);
    }

    [Fact]
    public async Task Sin_hora_de_inicio_la_espera_se_acota_a_la_gracia()
    {
        var e = new Escenario();
        e.Radios.Add(new InfoCliente(5, null, 0, 0, true, 0));
        e.Ui.Elecciones.Enqueue(1);
        await e.Control().ResolverAsync(default);
        Assert.Single(e.Ui.Avisos);
        Assert.Equal(180, e.Esperas); // 90 s a 0,5 s
    }

    [Fact]
    public async Task Una_reciente_sin_ventana_junto_a_una_que_se_ve_no_hace_esperar()
    {
        var e = new Escenario();
        e.Radios.Add(SinVentanas(1, TimeSpan.FromSeconds(5)));
        e.Radios.Add(Visible(2, ventana: 66));
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Equal(66, e.Traida);
        Assert.Equal(1, e.Esperas); // solo los 3 s de leer el aviso
    }

    [Fact]
    public async Task Radio_que_se_abre_mientras_se_espera_y_no_se_puede_traer_al_frente_dice_que_la_busque_sin_pedir_cerrarla()
    {
        var e = new Escenario { Mutex = true, AlFrentePuede = false };
        e.Radios.Add(SinVentanas(5, TimeSpan.FromSeconds(8)));
        e.AlEsperar = n => { if (n == 4) e.Radios[0] = Visible(5, ventana: 9); };
        Assert.Equal(DecisionCliente.Terminar, await e.Control().ResolverAsync(default));
        Assert.Contains(ControlClienteAbierto.TextoAbiertaBuscala, e.Ui.Estados);
        Assert.DoesNotContain(ControlClienteAbierto.TextoYaAbierta, e.Ui.Estados);
        Assert.Equal(0, e.Cierres);
    }
}
