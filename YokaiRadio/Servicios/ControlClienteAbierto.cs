using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public enum DecisionCliente
{
    /// <summary>No había radio abierta, o se cerró o salió: el arranque sigue.</summary>
    Seguir,
    /// <summary>Hay una radio abierta que se queda como está (o el usuario eligió Salir): el launcher termina.</summary>
    Terminar,
    /// <summary>No se pudo cerrar y el usuario quiere volver a intentarlo.</summary>
    Reintentar,
}

/// <summary>
/// Qué hacer si al arrancar ya hay un SR-ClientRadio:
/// con ventana visible (y que responde) se trae al frente y se sale;
/// sin ventana y de menos de <see cref="Gracia"/> se supone que está arrancando (una radio lanzada con -ocultoHastaConectar no tiene
/// ventanas hasta conectar, hasta unos 55 s): se espera a que aparezca, sin ofrecer cerrarla;
/// sin ventana y pasada la gracia ("abierta que no se ve": retenida antes de arrancar, o colgada tras salir) se ofrece cerrarla.
/// Todo lo del sistema entra inyectado, para probar los caminos sin procesos reales.
/// </summary>
public sealed class ControlClienteAbierto
{
    /// <summary>Un proceso más joven que esto nunca se trata como retenido. La radio oculta se cierra sola a los 55 s (fork, ScRadioHidden.cs).</summary>
    public static readonly TimeSpan Gracia = TimeSpan.FromSeconds(90);
    public static readonly TimeSpan Sondeo = TimeSpan.FromMilliseconds(500);

    public const string TextoAbriendose = "SC-Radio se está abriendo, espera un momento.";
    public const string TextoNoSeVe = "Hay una SC-Radio abierta que no se ve.";
    public const string TextoNoSePudoCerrar = "No se ha podido cerrar. Reinicia el PC o ciérrala desde el Administrador de tareas (Detalles, SR-ClientRadio.exe).";
    public const string TextoAlFrente = "SC-Radio ya está abierta. Te la pongo delante.";
    /// <summary>Si la radio acaba de abrirse mientras se esperaba y Windows no deja traerla al frente: "ciérralo antes" no tendría sentido.</summary>
    public const string TextoAbiertaBuscala = "SC-Radio ya está abierta. Búscala en la barra de tareas.";
    public const string TextoYaAbierta = "SR-ClientRadio ya está abierto. Ciérralo antes de ejecutar el launcher. Esta ventana se cerrará ahora.";

    private readonly IInterfaz _ui;
    private readonly Func<IReadOnlyList<InfoCliente>> _buscar;
    private readonly Func<bool> _hayMutex;
    private readonly Func<CancellationToken, Task<bool>> _cerrar;
    private readonly Func<long, bool> _traerAlFrente;
    private readonly Func<DateTime> _ahora;
    private readonly Func<TimeSpan, CancellationToken, Task> _espera;
    private readonly Func<InfoCliente, CancellationToken, Task<string>>? _diagnosticar;

    /// <param name="diagnosticar">Opcional (1.0.4): devuelve la línea de diagnóstico de una radio que no se ve, para dejarla en el log antes de preguntar.</param>
    public ControlClienteAbierto(IInterfaz ui, Func<IReadOnlyList<InfoCliente>> buscar, Func<bool> hayMutex,
        Func<CancellationToken, Task<bool>> cerrar, Func<long, bool> traerAlFrente, Func<DateTime> ahora,
        Func<TimeSpan, CancellationToken, Task> espera, Func<InfoCliente, CancellationToken, Task<string>>? diagnosticar = null)
    {
        _ui = ui;
        _buscar = buscar;
        _hayMutex = hayMutex;
        _cerrar = cerrar;
        _traerAlFrente = traerAlFrente;
        _ahora = ahora;
        _espera = espera;
        _diagnosticar = diagnosticar;
    }

    /// <summary>La versión real: procesos y ventanas de Windows, reloj y esperas de verdad. <paramref name="carpetaCliente"/> = Client\ de la instalación (para el diagnóstico).</summary>
    public static ControlClienteAbierto Real(IInterfaz ui, string? carpetaCliente = null) => Real(ui, DiagnosticoProceso.Real(carpetaCliente));

    private static ControlClienteAbierto Real(IInterfaz ui, DiagnosticoProceso diagnostico) => new(
        ui,
        Instalacion.ClientesAbiertos,
        Instalacion.HayMutexRadio,
        ct => Instalacion.CerrarProcesosAsync(ct, new[] { "SR-ClientRadio" }),
        Ventanas.TraerAlFrente,
        () => DateTime.Now,
        Task.Delay,
        (c, ct) => diagnostico.DiagnosticarAsync(c.Pid, c.Inicio, ct));

    public async Task<DecisionCliente> ResolverAsync(CancellationToken ct)
    {
        var limite = _ahora() + Gracia; // la espera nunca pasa de aquí, aunque no se sepa cuándo empezó el proceso
        var esperando = false;
        IReadOnlyList<InfoCliente> abiertos;
        while (true)
        {
            abiertos = _buscar();
            if (abiertos.Count == 0)
            {
                if (esperando)
                {
                    Registro.Info("La SC-Radio que se estaba abriendo ha salido: se sigue con el arranque");
                    _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Pendiente);
                }
                return DecisionCliente.Seguir;
            }
            if (!esperando) Registrar(abiertos);

            // Basta una radio que se vea y responda para que el usuario esté bien servido: otra "fantasma" no le estorba.
            var buena = abiertos.FirstOrDefault(c => !c.NoSeVe);
            if (buena is not null)
            {
                if (esperando) Registrar(abiertos);
                return await AlFrenteAsync(buena, esperando, ct);
            }

            var ahora = _ahora();
            if (ahora >= limite || !abiertos.Any(c => c.EsReciente(ahora, Gracia))) break;

            if (!esperando)
            {
                esperando = true;
                Registro.Info($"SC-Radio sin ventanas y de menos de {Gracia.TotalSeconds:0} s: se supone que está arrancando, se espera (sin ofrecer cerrarla)");
                _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Activo, "abriéndose");
                _ui.Estado(TextoAbriendose);
                _ui.Progreso(null, null);
            }
            await _espera(Sondeo, ct);
        }

        if (esperando) Registrar(abiertos);
        return await OfrecerCerrarAsync(abiertos, ct);
    }

    private static void Registrar(IReadOnlyList<InfoCliente> abiertos)
    {
        foreach (var c in abiertos) Registro.Aviso($"SR-ClientRadio ya está en ejecución ({c.Describir()})");
    }

    private async Task<DecisionCliente> AlFrenteAsync(InfoCliente buena, bool trasEsperar, CancellationToken ct)
    {
        var alFrente = false;
        try { alFrente = _traerAlFrente(buena.Ventana); }
        catch (Exception ex) { Registro.Aviso($"No se pudo traer SC-Radio al frente: {ex.Message}"); }
        Registro.Info(alFrente ? $"SC-Radio (PID {buena.Pid}) traída al frente" : $"SC-Radio (PID {buena.Pid}) no se pudo traer al frente");
        _ui.Progreso(0, null);
        if (alFrente)
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Omitido, "ya está abierta");
            _ui.Estado(TextoAlFrente);
        }
        else
        {
            _ui.MarcarPaso(Paso.ScRadio, trasEsperar ? EstadoPaso.Omitido : EstadoPaso.Error, trasEsperar ? "ya está abierta" : "ya está abierto");
            _ui.Estado(trasEsperar ? TextoAbiertaBuscala : TextoYaAbierta);
        }
        await _espera(TimeSpan.FromSeconds(3), ct);
        return DecisionCliente.Terminar;
    }

    /// <summary>Una línea [AVISO] por radio que no se ve (hilos, módulos, exe, padre...), antes de que el usuario pueda cerrarla. Nunca estorba al flujo.</summary>
    private async Task DiagnosticarAsync(IReadOnlyList<InfoCliente> abiertos, CancellationToken ct)
    {
        if (_diagnosticar is null) return;
        var tareas = abiertos.Select(async c =>
        {
            try { return await _diagnosticar(c, ct); }
            catch (Exception ex) { return $"Diagnóstico de la SR-ClientRadio PID {c.Pid}: no se pudo hacer ({ex.GetType().Name})"; }
        }).ToList();
        foreach (var linea in await Task.WhenAll(tareas)) Registro.Aviso(linea);
    }

    private async Task<DecisionCliente> OfrecerCerrarAsync(IReadOnlyList<InfoCliente> abiertos, CancellationToken ct)
    {
        // El mutex solo es una pista (no dice de qué proceso es): sin él es el caso de webo (retenida antes de arrancar);
        // con él, una radio que se quedó viva sin ventanas tras intentar salir.
        Registro.Info($"Mutex de instancia única de SC-Radio: {(_hayMutex() ? "existe" : "no existe")}");
        await DiagnosticarAsync(abiertos, ct);
        _ui.Progreso(0, null);
        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "abierta sin ventana");
        var eleccion = await _ui.ElegirAsync(TextoNoSeVe, true, "Cerrarla y seguir", "Salir");
        if (eleccion != 0)
        {
            Registro.Info("SC-Radio que no se ve: el usuario elige salir");
            return DecisionCliente.Terminar;
        }

        Registro.Info("SC-Radio que no se ve: el usuario elige cerrarla");
        _ui.Estado("Cerrando SC-Radio...");
        _ui.Progreso(null, null);
        var cerrada = await _cerrar(ct);
        _ui.Progreso(0, null);
        if (cerrada)
        {
            Registro.Info("SC-Radio que no se veía: cerrada, se sigue con el arranque");
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Pendiente);
            return DecisionCliente.Seguir;
        }

        Registro.Error("SC-Radio que no se veía: no se pudo cerrar");
        var otra = await _ui.ElegirAsync(TextoNoSePudoCerrar, true, "Reintentar", "Salir");
        return otra == 0 ? DecisionCliente.Reintentar : DecisionCliente.Terminar;
    }
}
