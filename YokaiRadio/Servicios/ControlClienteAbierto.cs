using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public enum DecisionCliente
{
    /// <summary>No había radio abierta, o se cerró: el arranque sigue.</summary>
    Seguir,
    /// <summary>Hay una radio abierta que se queda como está (o el usuario eligió Salir): el launcher termina.</summary>
    Terminar,
    /// <summary>No se pudo cerrar y el usuario quiere volver a intentarlo.</summary>
    Reintentar,
}

/// <summary>
/// Qué hacer si al arrancar ya hay un SR-ClientRadio. Con ventana visible (y que responde) se trae al frente y se sale;
/// sin ventana visible o colgado ("abierta que no se ve": un proceso retenido antes de arrancar no se puede cerrar desde ningún sitio)
/// se ofrece cerrarlo. Todo lo del sistema entra inyectado, para probar los caminos sin procesos reales.
/// </summary>
public sealed class ControlClienteAbierto
{
    public const string TextoNoSeVe = "Hay una SC-Radio abierta que no se ve.";
    public const string TextoNoSePudoCerrar = "No se ha podido cerrar. Reinicia el PC o ciérrala desde el Administrador de tareas (Detalles, SR-ClientRadio.exe).";
    public const string TextoAlFrente = "SC-Radio ya está abierta. Te la pongo delante.";
    public const string TextoYaAbierta = "SR-ClientRadio ya está abierto. Ciérralo antes de ejecutar el launcher. Esta ventana se cerrará ahora.";

    private readonly IInterfaz _ui;
    private readonly Func<IReadOnlyList<InfoCliente>> _buscar;
    private readonly Func<CancellationToken, Task<bool>> _cerrar;
    private readonly Func<long, bool> _traerAlFrente;
    private readonly Func<CancellationToken, Task> _pausa;

    public ControlClienteAbierto(IInterfaz ui, Func<IReadOnlyList<InfoCliente>> buscar, Func<CancellationToken, Task<bool>> cerrar,
        Func<long, bool> traerAlFrente, Func<CancellationToken, Task> pausa)
    {
        _ui = ui;
        _buscar = buscar;
        _cerrar = cerrar;
        _traerAlFrente = traerAlFrente;
        _pausa = pausa;
    }

    /// <summary>La versión real: procesos y ventanas de Windows, y 3 s para leer el aviso antes de que se cierre la ventana.</summary>
    public static ControlClienteAbierto Real(IInterfaz ui) => new(
        ui,
        Instalacion.ClientesAbiertos,
        ct => Instalacion.CerrarProcesosAsync(ct, new[] { "SR-ClientRadio" }),
        Ventanas.TraerAlFrente,
        ct => Task.Delay(3000, ct));

    public async Task<DecisionCliente> ResolverAsync(CancellationToken ct)
    {
        var abiertos = _buscar();
        if (abiertos.Count == 0) return DecisionCliente.Seguir;

        // Basta una radio que se vea y responda para que el usuario esté bien servido: otra "fantasma" no le estorba.
        var buena = abiertos.FirstOrDefault(c => !c.NoSeVe);
        if (buena is not null)
        {
            var alFrente = false;
            try { alFrente = _traerAlFrente(buena.Ventana); }
            catch (Exception ex) { Registro.Aviso($"No se pudo traer SC-Radio al frente: {ex.Message}"); }
            Registro.Info(alFrente ? $"SC-Radio (PID {buena.Pid}) traída al frente" : $"SC-Radio (PID {buena.Pid}) no se pudo traer al frente");
            if (alFrente)
            {
                _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Omitido, "ya está abierta");
                _ui.Estado(TextoAlFrente);
            }
            else
            {
                _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "ya está abierto");
                _ui.Estado(TextoYaAbierta);
            }
            await _pausa(ct);
            return DecisionCliente.Terminar;
        }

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
