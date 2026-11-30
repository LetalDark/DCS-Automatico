using System.Diagnostics;
using System.IO;
using System.Text;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>Resultado de abrir SC-Radio y conectar. Mensaje = null si todo fue bien; si no, el texto para mostrar al usuario.</summary>
public sealed record ResultadoConexion(bool Correcto, string? Mensaje);

/// <summary>
/// Start-SRSAutoConnect del ps1: elegir argumentos según el fork, contraseña EAM (favorito > guardada > pedirla), abrir SC-Radio con
/// la contraseña solo en el entorno del proceso hijo (SRS_EAM_PASSWORD) y esperar hasta 60 s la línea "SC-Radio EAM: ..." de clientlog.txt.
/// La ventana se oculta al lanzar; si algo falla, se vuelve a mostrar.
/// </summary>
public sealed class Conector
{
    /// <summary>TimeoutSec (30) + 30 del ps1.</summary>
    public static readonly TimeSpan Espera = TimeSpan.FromSeconds(60);
    public const string VariableContrasena = "SRS_EAM_PASSWORD";
    /// <summary>Texto exacto pedido por Albert para la pregunta de la contraseña (nada más).</summary>
    public const string TextoPregunta = "Introduce la contraseña del servidor de radio Yokai:";

    private static readonly TimeSpan PausaAbrir = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PausaLectura = TimeSpan.FromMilliseconds(500);
    private const int LineasCola = 300;
    private const int BytesCola = 256 * 1024;

    private readonly IInterfaz _ui;
    private readonly Opciones _opciones;
    private readonly Action<ProcessStartInfo> _iniciar;
    private readonly Func<DateTime> _ahora;
    private readonly Func<TimeSpan, CancellationToken, Task> _esperar;

    /// <param name="iniciar">Solo pruebas: sustituye a Process.Start.</param>
    /// <param name="ahora">Solo pruebas: reloj.</param>
    /// <param name="esperar">Solo pruebas: pausas.</param>
    public Conector(IInterfaz ui, Opciones opciones, Action<ProcessStartInfo>? iniciar = null, Func<DateTime>? ahora = null,
        Func<TimeSpan, CancellationToken, Task>? esperar = null)
    {
        _ui = ui;
        _opciones = opciones;
        _iniciar = iniciar ?? (psi => Process.Start(psi)?.Dispose());
        _ahora = ahora ?? (() => DateTime.Now);
        _esperar = esperar ?? Task.Delay;
    }

    /// <param name="exe">Ruta de SR-ClientRadio.exe.</param>
    /// <param name="version">ProductVersion del exe (decide los argumentos).</param>
    public async Task<ResultadoConexion> EjecutarAsync(string exe, string? version, CancellationToken ct)
    {
        var carpeta = Path.GetDirectoryName(exe)!;
        var archivoPass = Path.Combine(carpeta, ContrasenaEam.NombreArchivo);
        _ui.MarcarPaso(Paso.Radio, EstadoPaso.Activo);
        _ui.Progreso(null, null);

        if (_opciones.SinAutoConexion)
        {
            Registro.Info("Opción -SinAutoConexion: se abre SC-Radio sin conectar");
            var fallo = await AbrirAsync(exe, carpeta, Array.Empty<string>(), null, ct);
            return Terminar(fallo is null, fallo);
        }

        // --- Qué fork hay instalado, a qué servidor conectar y con qué argumentos ---
        var cfg = Path.Combine(carpeta, "global.cfg");
        var lastServer = File.Exists(cfg) ? Conexion.LeerLastServer(File.ReadLines(cfg)) : null;
        var csv = Path.Combine(carpeta, "FavouriteServers.csv");
        var favs = File.Exists(csv) ? Conexion.LeerFavoritos(File.ReadLines(csv)) : new List<Favorito>();
        var plan = Conexion.Planear(version, favs, lastServer);
        Registro.Info($"SC-Radio {version}, modo de conexión: {plan.Modo}, argumentos: {string.Join(' ', plan.Args)}");

        if (plan.Modo == ModoConexion.SinServidor)
        {
            Registro.Aviso("No hay último servidor en global.cfg: se abre SC-Radio sin conexión automática");
            var fallo = await AbrirAsync(exe, carpeta, plan.Args, null, ct);
            return Terminar(false, fallo ?? "No hay último servidor en global.cfg: SC-Radio se ha abierto sin conexión automática.");
        }

        // --- Contraseña EAM: favorito > guardada en este PC > pedirla (antes de abrir SC-Radio) ---
        string? guardada = null;
        if (_opciones.CambiarContrasenaEAM) ContrasenaEam.Borrar(archivoPass);
        if (plan.NecesitaPass)
        {
            guardada = Leer(archivoPass);
            if (string.IsNullOrEmpty(guardada)) guardada = await PedirAsync(archivoPass, plan.Modo == ModoConexion.Favorito);
        }

        if (plan.Modo == ModoConexion.Favorito && plan.Fav is not null)
            Registro.Info($"Abriendo SC-Radio y conectando al servidor favorito '{plan.Fav.Nombre}' ({plan.Server}) (servidor + EAM)...");
        else if (plan.Modo == ModoConexion.Favorito)
            Registro.Aviso("No hay servidores favoritos: SC-Radio se abre y avisa");
        else
            Registro.Info($"Abriendo SC-Radio y conectando a {plan.Server} (servidor + EAM)...");

        var logFile = Path.Combine(carpeta, "clientlog.txt");
        var inicio = DateTime.MinValue;
        var falloAbrir = await AbrirAsync(exe, carpeta, plan.Args, guardada, ct, momento => inicio = momento);
        if (falloAbrir is not null) return Terminar(false, falloAbrir);

        // SC-Radio deja el resultado en clientlog.txt: "SC-Radio EAM: conectado como <nombre>", "no conectado (...)",
        // "no disponible (...)", "sin contrasena (...)" o "sin favorito (...)".
        string? texto = null;
        var limite = inicio + Espera;
        while (texto is null && _ahora() < limite)
        {
            await _esperar(PausaLectura, ct);
            texto = Conexion.BuscarResultadoEam(LeerCola(logFile), inicio);
        }

        var manual = Conexion.AvisoConexionManual(plan.Modo == ModoConexion.Favorito);
        if (texto is null)
        {
            Registro.Aviso($"No se ha podido confirmar la conexión en {Espera.TotalSeconds:0} s");
            return Terminar(false, $"No se ha podido confirmar la conexión en {Espera.TotalSeconds:0} s.\nSC-Radio sigue abierto: {manual}");
        }
        if (texto.StartsWith("conectado como", StringComparison.OrdinalIgnoreCase))
        {
            Registro.Info(plan.Server is not null
                ? $"Conectado al servidor {plan.Server} y al EAM {texto[10..]}"
                : $"Conectado al EAM {texto[10..]}");
            return Terminar(true, null);
        }
        if (texto.StartsWith("sin favorito", StringComparison.OrdinalIgnoreCase))
        {
            Registro.Aviso($"SC-Radio EAM: {texto}");
            return Terminar(false, "No hay ningún servidor favorito al que conectar.\n"
                + "Añade uno en la pestaña Servidores de SC-Radio y márcalo con la estrella (el favorito por defecto).\n"
                + "SC-Radio sigue abierto: cuando tengas el favorito, pulsa el icono de conexión del panel.");
        }
        // Textos en llano: el usuario no sabe qué es EAM. La línea original del fork va solo al registro (Detalles).
        Registro.Aviso($"SC-Radio EAM: {texto}");
        const string NoConecta = "No se pudo conectar al servidor de radio Yokai";
        if (texto.StartsWith("no conectado", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(guardada))
        {
            ContrasenaEam.Borrar(archivoPass);
            Registro.Aviso("Se borra la contraseña guardada: la próxima vez se pedirá de nuevo");
            return Terminar(false, $"{NoConecta}: la contraseña guardada parece incorrecta (se ha borrado y se pedirá de nuevo la próxima vez).\n"
                + $"SC-Radio sigue abierto: {manual}");
        }
        if (texto.StartsWith("no conectado", StringComparison.OrdinalIgnoreCase))
            return Terminar(false, $"{NoConecta}: contraseña incorrecta.\nSC-Radio sigue abierto: {manual}");
        if (texto.StartsWith("sin contrasena", StringComparison.OrdinalIgnoreCase))
            return Terminar(false, $"{NoConecta}: falta la contraseña.\nSC-Radio sigue abierto: {manual}");
        if (texto.StartsWith("no disponible", StringComparison.OrdinalIgnoreCase))
            return Terminar(false, $"{NoConecta}: no hay conexión con el servidor o no tiene activado este modo de radio.\nSC-Radio sigue abierto: {manual}");
        return Terminar(false, "No se pudo completar la conexión automática (el motivo está en Detalles).\n"
            + $"SC-Radio sigue abierto: {manual}");
    }

    private ResultadoConexion Terminar(bool correcto, string? mensaje)
    {
        _ui.MarcarPaso(Paso.Radio, correcto ? EstadoPaso.Hecho : EstadoPaso.Error);
        if (correcto) return new ResultadoConexion(true, null);
        _ui.Mostrar();
        return new ResultadoConexion(false, mensaje);
    }

    private static string? Leer(string archivo)
    {
        var pass = ContrasenaEam.Leer(archivo, out var problema);
        if (problema is not null) Registro.Aviso(problema + ": se pedirá de nuevo");
        return pass;
    }

    /// <summary>Request-EAMPassword: pregunta en la ventana, guarda cifrada y devuelve la leída de vuelta (o null si [Ahora no]).</summary>
    private async Task<string?> PedirAsync(string archivo, bool forkNuevo)
    {
        var nueva = await _ui.PedirContrasenaAsync(TextoPregunta);
        if (string.IsNullOrEmpty(nueva))
        {
            Registro.Aviso(forkNuevo
                ? $"Sin contraseña: el EAM no se conecta solo. Después: {Conexion.AvisoConexionManual(true)}"
                : "Sin contraseña: el EAM se conecta a mano");
            return null;
        }
        try
        {
            ContrasenaEam.Guardar(archivo, nueva);
        }
        catch (Exception ex)
        {
            // El ps1 no sigue si Set-Content falla; aqui se sigue con la escrita (no se podra guardar) y se avisa.
            Registro.Error($"No se pudo guardar {ContrasenaEam.NombreArchivo}: {ex.GetType().Name}");
            return nueva;
        }
        Registro.Info("Contraseña EAM guardada en este PC");
        return Leer(archivo);
    }

    /// <summary>
    /// "Abriendo SC-Radio…" ~1 s, lanza y oculta la ventana. La contraseña va solo en el entorno del proceso hijo
    /// (no en la línea de comandos, que puede ver cualquier programa). Devuelve null si fue bien o el error.
    /// </summary>
    private async Task<string?> AbrirAsync(string exe, string carpeta, IReadOnlyList<string> args, string? contrasena, CancellationToken ct,
        Action<DateTime>? alLanzar = null)
    {
        _ui.Estado("Abriendo SC-Radio…");
        await _esperar(PausaAbrir, ct);

        var psi = new ProcessStartInfo(exe) { WorkingDirectory = carpeta, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (!string.IsNullOrEmpty(contrasena)) psi.Environment[VariableContrasena] = contrasena;

        var momento = _ahora();
        alLanzar?.Invoke(momento);
        try
        {
            _iniciar(psi);
        }
        catch (Exception ex)
        {
            Registro.Error($"No se pudo abrir SC-Radio: {ex.Message}");
            return $"No se pudo abrir SC-Radio: {ex.Message}";
        }
        Registro.Info($"SC-Radio lanzado: {exe} {string.Join(' ', args)}");
        _ui.Ocultar();
        return null;
    }

    /// <summary>Últimas 300 líneas de clientlog.txt (Get-Content -Tail 300). Se lee solo el final del archivo, con SC-Radio escribiendo.</summary>
    private static List<string> LeerCola(string archivo)
    {
        try
        {
            using var fs = new FileStream(archivo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var inicio = Math.Max(0, fs.Length - BytesCola);
            fs.Seek(inicio, SeekOrigin.Begin);
            using var lector = new StreamReader(fs, new UTF8Encoding(false));
            var lineas = new List<string>();
            string? l;
            while ((l = lector.ReadLine()) is not null) lineas.Add(l);
            if (inicio > 0 && lineas.Count > 0) lineas.RemoveAt(0); // la primera puede estar cortada
            return lineas.Count > LineasCola ? lineas.GetRange(lineas.Count - LineasCola, LineasCola) : lineas;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new List<string>(); // sin archivo todavia (o bloqueado un instante): se vuelve a intentar
        }
    }
}
