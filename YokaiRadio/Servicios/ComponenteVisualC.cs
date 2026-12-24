using System.IO;
using System.Net.Http;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>Lo que <see cref="ComponenteVisualC"/> necesita del PC; las pruebas lo sustituyen entero.</summary>
/// <param name="VersionDll">Versión de una DLL de System32, o null si no está o no tiene versión (vacía o dañada).</param>
/// <param name="EsDeMicrosoft">El archivo tiene una firma válida de Microsoft.</param>
/// <param name="Ejecutar">
/// Ejecuta el instalador (ruta, argumentos) como administrador y devuelve su código; null = permiso de Windows rechazado.
/// </param>
public sealed record EquipoVisualC(
    Func<string, Version?> VersionDll,
    Func<string, bool> EsDeMicrosoft,
    Func<string, string, CancellationToken, Task<int?>> Ejecutar);

/// <summary>
/// Antes de abrir la radio: el runtime de Visual C++ x64 se baja de Microsoft y se instala si hace falta. Nunca deja sin radio.
/// Falta alguna DLL: se ofrece en cada arranque y, si se rechaza o falla, se avisa y se sigue.
/// Están todas pero anteriores a <see cref="VisualC.Minima"/> (la radio quizá funcione): se ofrece una sola vez por cada mínimo y,
/// si no se instala, se abre la radio sin decir nada.
/// </summary>
public sealed class ComponenteVisualC
{
    private const string PuedeFallar = "La radio puede no funcionar.";
    internal const string SinInstalar = "Visual C++ sin instalar. " + PuedeFallar;
    internal const string Reinicia = "Reinicia el PC para terminar de instalar Visual C++.";
    private static readonly TimeSpan TopeInstalador = TimeSpan.FromMinutes(10);

    private readonly IInterfaz _ui;
    private readonly HttpClient _http;
    private readonly Func<TimeSpan, CancellationToken, Task> _esperar;
    private readonly EquipoVisualC _equipo;

    public ComponenteVisualC(IInterfaz ui, HttpClient http, Func<TimeSpan, CancellationToken, Task> esperar, EquipoVisualC equipo)
    {
        _ui = ui;
        _http = http;
        _esperar = esperar;
        _equipo = equipo;
    }

    /// <param name="recuerdo">Archivo con el último mínimo ya ofrecido a un PC que solo tiene un runtime anterior.</param>
    public async Task AsegurarAsync(string carpetaTemp, string recuerdo, CancellationToken ct)
    {
        string? aviso;
        var soloAnterior = false;
        try
        {
            var faltan = VisualC.Faltan(_equipo.VersionDll);
            if (faltan.Count == 0)
            {
                Registro.Info("Visual C++: instalado");
                return;
            }
            Registro.Info($"Visual C++: falta o es anterior a {VisualC.Minima}: {string.Join(", ", faltan)}");
            // El recuerdo solo cuenta si están todas: una que falta se ofrece siempre.
            soloAnterior = !AlgunaAusente();
            if (soloAnterior && YaOfrecido(recuerdo))
            {
                Registro.Info($"Visual C++: la {VisualC.Minima} ya se ofreció; no se vuelve a ofrecer");
                return;
            }
            _ui.MarcarPaso(Paso.Radio, EstadoPaso.Activo);
            aviso = await InstalarAsync(carpetaTemp, ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Registro.Error($"Visual C++: {ex}"); // el motivo (en inglés y con rutas) solo al registro
            aviso = SinInstalar;
        }
        ct.ThrowIfCancellationRequested();
        _ui.Progreso(0, null);
        if (soloAnterior)
        {
            // Sea cual sea el resultado, ya se ha ofrecido (con un reinicio pendiente la DLL puede seguir siendo la anterior).
            // Cerrar la ventana a medias no cuenta: se sale antes de llegar aquí.
            Recordar(recuerdo);
            if (aviso != Reinicia) return;
        }
        if (aviso is null) return;
        await _ui.ElegirAsync(aviso, true, "Continuar");
    }

    private static bool YaOfrecido(string recuerdo)
    {
        try { return File.Exists(recuerdo) && File.ReadAllText(recuerdo).Trim() == VisualC.Minima.ToString(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Registro.Aviso($"No se pudo leer {recuerdo}: {ex.Message}");
            return false;
        }
    }

    private static void Recordar(string recuerdo)
    {
        try { File.WriteAllText(recuerdo, VisualC.Minima.ToString()); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Registro.Aviso($"No se pudo guardar {recuerdo}: {ex.Message}");
        }
    }

    private static string Fallo(string motivo) => $"No se pudo instalar Visual C++ ({motivo}). {PuedeFallar}";

    private bool AlgunaAusente() => VisualC.Dlls.Any(dll => _equipo.VersionDll(dll) is null);

    /// <summary>Null = instalado, nada que contar.</summary>
    private async Task<string?> InstalarAsync(string carpetaTemp, CancellationToken ct)
    {
        Directory.CreateDirectory(carpetaTemp);
        var ruta = Path.Combine(carpetaTemp, VisualC.Instalador);
        try
        {
            // Mientras se baja se puede saltar, como al actualizar SC-Radio.
            using (var salto = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                _ui.OfrecerBoton("Ahora no", salto.Cancel);
                try
                {
                    if (!await DescargarAsync(ruta, salto.Token)) return Fallo("no se pudo descargar");
                }
                catch (Exception) when (salto.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    Registro.Info("Visual C++: saltado por el usuario");
                    return SinInstalar;
                }
                finally
                {
                    _ui.QuitarBoton();
                }
            }

            // Abierto sin permitir escritura hasta que termine: lo que se ejecuta como administrador es lo comprobado.
            using var candado = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.Read);
            // Lee el instalador entero: fuera del hilo de la ventana.
            var deMicrosoft = await Task.Run(() => _equipo.EsDeMicrosoft(ruta), CancellationToken.None);
            ct.ThrowIfCancellationRequested(); // si se cerró la ventana entretanto, no se pide permiso
            if (!deMicrosoft)
            {
                Registro.Error("Visual C++: la descarga no tiene la firma de Microsoft; no se ejecuta");
                return Fallo("la descarga no es válida");
            }

            var (codigo, tarda) = await EjecutarInstaladorAsync(ruta, VisualC.Argumentos, ct);
            // Acaba bien y sigue sin estar: borrada o dañada con Visual C++ registrado. Una vez, reparando (pide permiso otra vez).
            if (!tarda && codigo == 0 && AlgunaAusente())
                (codigo, tarda) = await EjecutarInstaladorAsync(ruta, VisualC.Reparar, ct);

            if (tarda) return Fallo("está tardando demasiado");
            if (codigo is null || VisualC.Cancelado(codigo.Value)) return SinInstalar;
            var reinicio = VisualC.PideReinicio(codigo.Value);
            if (!reinicio && !VisualC.Termino(codigo.Value)) return Fallo($"error {codigo}");
            // Con un reinicio pendiente las DLL pueden estar ya puestas (solo quedan copias por borrar): se mira.
            var faltan = VisualC.Faltan(_equipo.VersionDll);
            if (faltan.Count == 0) return null;
            Registro.Error($"Visual C++: tras instalar sigue faltando {string.Join(", ", faltan)}");
            return reinicio ? Reinicia : SinInstalar;
        }
        finally
        {
            try { File.Delete(ruta); }
            catch (Exception ex) { Registro.Aviso($"No se pudo borrar {ruta}: {ex.Message}"); }
        }
    }

    /// <summary>Codigo null = permiso rechazado. Tarda = no ha terminado en <see cref="TopeInstalador"/> y ya no se espera.</summary>
    private async Task<(int? Codigo, bool Tarda)> EjecutarInstaladorAsync(string ruta, string argumentos, CancellationToken ct)
    {
        _ui.Progreso(null, null);
        _ui.Estado("Instalando Visual C++. Acepta el permiso de Windows.");
        using var tope = CancellationTokenSource.CreateLinkedTokenSource(ct);
        tope.CancelAfter(TopeInstalador);
        try
        {
            var codigo = await _equipo.Ejecutar(ruta, argumentos, tope.Token);
            Registro.Info($"Visual C++: instalador {argumentos}, {(codigo is null ? "permiso rechazado" : $"código {codigo}")}");
            return (codigo, false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Registro.Error("Visual C++: el instalador no termina; se sigue sin esperar");
            return (null, true);
        }
    }

    private async Task<bool> DescargarAsync(string ruta, CancellationToken ct)
    {
        _ui.Estado("Descargando Visual C++...");
        for (var intento = 1; ; intento++)
        {
            _ui.Progreso(0, "Conectando...");
            var progreso = new Progress<(long Hecho, long? Total, double Velocidad)>(p =>
                _ui.Progreso(p.Total is > 0 ? (double)p.Hecho / p.Total.Value : null, Formato.Progreso(p.Hecho, p.Total, p.Velocidad)));
            var descarga = await Red.DescargarAsync(_http, VisualC.Url, ruta, progreso, ct);
            ct.ThrowIfCancellationRequested();
            if (descarga.Exito) return true;
            if (descarga.NoExiste || intento == Flujo.Intentos) return false;
            Registro.Aviso($"Visual C++, intento {intento} de {Flujo.Intentos} fallido: se reintenta");
            await _esperar(Flujo.Espera, ct);
        }
    }
}
