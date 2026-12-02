using System.Diagnostics;
using System.IO;
using System.Text;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>
/// Resultado de abrir SC-Radio y conectar. Mensaje = null si todo fue bien; si no, el texto para mostrar al usuario.
/// UsuarioSalio: el usuario ya eligió [Salir] en una pantalla del propio conector (no hay nada más que contarle).
/// </summary>
public sealed record ResultadoConexion(bool Correcto, string? Mensaje, bool UsuarioSalio = false);

/// <summary>
/// Start-SRSAutoConnect del ps1: elegir argumentos según el fork, contraseña EAM (favorito > guardada > pedirla), abrir SC-Radio con
/// la contraseña solo en el entorno del proceso hijo (SRS_EAM_PASSWORD) y esperar hasta 60 s la línea "SC-Radio EAM: ..." de clientlog.txt.
/// La ventana se oculta al lanzar; si algo falla, se vuelve a mostrar.
/// Entrega 1d: con SC-Radio >= 2.4.1.0-sc.4 (<see cref="Conexion.EsForkOculto"/>) el camino es otro (<see cref="EjecutarOcultoAsync"/>):
/// pide nombre y contraseña solo si faltan, SC-Radio arranca oculto hasta saber si conecta y la ventana del launcher sigue
/// visible mientras tanto; con la contraseña mal se borra y se vuelve a pedir sin que la radio llegue a verse.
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
    private readonly Func<ProcessStartInfo, IProceso?> _iniciar;
    private readonly Func<DateTime> _ahora;
    private readonly Func<TimeSpan, CancellationToken, Task> _esperar;

    /// <param name="iniciar">Solo pruebas: sustituye a Process.Start (devuelve el proceso lanzado, o null si no se puede seguir).</param>
    /// <param name="ahora">Solo pruebas: reloj.</param>
    /// <param name="esperar">Solo pruebas: pausas.</param>
    public Conector(IInterfaz ui, Opciones opciones, Func<ProcessStartInfo, IProceso?>? iniciar = null, Func<DateTime>? ahora = null,
        Func<TimeSpan, CancellationToken, Task>? esperar = null)
    {
        _ui = ui;
        _opciones = opciones;
        _iniciar = iniciar ?? (psi => Process.Start(psi) is { } p ? new ProcesoLanzado(p) : null);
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
        // "Ajustes" de la splash: cuenta si se pulsó antes de llegar aquí. Con SC-Radio >= sc.4 el enlace sigue vivo mientras se
        // conecta (y en los errores); en los demás caminos desaparece aquí.
        var ajustes = _ui.TomarAjustes();

        if (_opciones.SinAutoConexion)
        {
            _ui.OcultarAjustes();
            if (ajustes) Registro.Aviso("Ajustes pedidos, pero con -SinAutoConexion no se conecta: no se cambia nada");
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
            _ui.OcultarAjustes();
            Registro.Aviso("No hay último servidor en global.cfg: se abre SC-Radio sin conexión automática");
            var fallo = await AbrirAsync(exe, carpeta, plan.Args, null, ct);
            return Terminar(false, fallo ?? "No hay último servidor en global.cfg: SC-Radio se ha abierto sin conexión automática.");
        }

        // --- Fork >= sc.4: arranque oculto hasta saber si conecta, nombre y contraseña pedidos solo si faltan (1d) ---
        if (plan.Modo == ModoConexion.Favorito && Conexion.EsForkOculto(version))
            return await EjecutarOcultoAsync(exe, carpeta, archivoPass, cfg, plan, ajustes, ct);

        // --- Fork anterior (comportamiento de la 1c): contraseña EAM: favorito > guardada en este PC > pedirla (antes de abrir SC-Radio) ---
        // "Ajustes" equivale a -CambiarContrasenaEAM: con un fork anterior no hay forma de fijar el nombre desde el launcher.
        _ui.OcultarAjustes();
        string? guardada = null;
        if (ajustes) Registro.Info("Ajustes: con este SC-Radio solo se puede cambiar la contraseña");
        if (_opciones.CambiarContrasenaEAM || ajustes) ContrasenaEam.Borrar(archivoPass);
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

    // === Entrega 1d: fork >= 2.4.1.0-sc.4 ===

    private const string NoConecta = "No se pudo conectar al servidor de radio Yokai";
    public const string AvisoContrasenaIncorrecta = "Contraseña incorrecta";
    /// <summary>Avisos del fork con aviso de expulsión/baneo: título y, en el baneo, una línea. Cortos y llanos (regla de textos de Albert).</summary>
    public const string TextoBaneado = "Estás baneado de este servidor\nHabla con un administrador.";
    public const string TextoExpulsado = "Te han expulsado del servidor";
    private static readonly TimeSpan EsperaSalida = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MargenRelanzar = TimeSpan.FromSeconds(1.2);

    /// <summary>
    /// Nombre y contraseña solo si faltan (o si el usuario pidió "Ajustes"), SC-Radio con -eam -ocultoHastaConectar (+ -eamNombre= si
    /// se pidió el nombre en esta ejecución) y la ventana del launcher visible mientras la radio comprueba la conexión. Conectada:
    /// la radio se muestra sola y el launcher se oculta. Contraseña rechazada: se borra la guardada, "Contraseña incorrecta" y se
    /// vuelve a pedir y relanzar, sin que la radio llegue a verse. Cualquier otro fallo: error en llano con [Reintentar]/[Salir] (la
    /// contraseña no se toca). Solo se cierra a la fuerza el proceso que lanzó este launcher.
    /// </summary>
    private async Task<ResultadoConexion> EjecutarOcultoAsync(string exe, string carpeta, string archivoPass, string cfg, PlanConexion plan,
        bool ajustes, CancellationToken ct)
    {
        var fav = plan.Fav;
        var necesitaClave = plan.NecesitaPass; // el favorito existe y no trae contraseña: hace falta la de este PC
        var logFile = Path.Combine(carpeta, "clientlog.txt");
        var etiqueta = fav is not null ? $"favorito '{fav.Nombre}' ({plan.Server})" : "sin favorito";
        Registro.Info($"SC-Radio {etiqueta}: arranque oculto hasta conectar (fork >= {Conexion.MinimaForkOculto})");

        if (ajustes) Registro.Info("Ajustes pedidos por el usuario");
        if (_opciones.CambiarContrasenaEAM) ContrasenaEam.Borrar(archivoPass);

        var ultimoResultado = DateTime.MinValue;
        string? nombreNuevo = null; // escrito en esta ejecución: se pasa con -eamNombre= en cada intento (SC-Radio lo guarda)
        string? aviso = null;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            if (_ui.TomarAjustes()) ajustes = true; // pulsado durante la espera o en un aviso de error
            var nombreCfg = Conexion.LeerNombre(LeerLineas(cfg));
            var nombre = nombreNuevo ?? nombreCfg;
            // "Apodo" es el marcador del global.cfg del grupo, no un nombre: se trata como si no hubiera ninguno (se pide, y la
            // caja sale vacía en vez de con "Apodo" escrito).
            if (Conexion.FaltaNombre(nombre))
            {
                if (nombre is not null) Registro.Info($"El nombre guardado es '{nombre}' (marcador, no un nombre elegido): se pide uno");
                nombre = null;
            }
            var clave = necesitaClave ? Leer(archivoPass) : null;
            // Sin favorito no se pide nada: SC-Radio dirá "sin favorito" enseguida.
            var faltaNombre = fav is not null && nombre is null;
            var faltaClave = necesitaClave && string.IsNullOrEmpty(clave);

            if (ajustes || faltaNombre || faltaClave)
            {
                var pedirClave = faltaClave || (ajustes && necesitaClave);
                var solicitud = new SolicitudDatos(
                    PedirNombre: ajustes || faltaNombre,
                    NombreInicial: nombre,
                    PedirContrasena: pedirClave,
                    ContrasenaOpcional: ajustes && !faltaClave,
                    Aviso: aviso,
                    Titulo: !ajustes ? null : pedirClave && !faltaClave ? "Ajustes · deja la contraseña vacía para no cambiarla" : "Ajustes",
                    BotonSecundario: ajustes ? "Cancelar" : "Salir");
                aviso = null;
                var datos = await _ui.PedirDatosAsync(solicitud);
                if (datos is null)
                {
                    if (ajustes)
                    {
                        Registro.Info("Ajustes cancelados");
                        ajustes = false;
                        continue; // si algo falta se vuelve a pedir, ya con [Salir]
                    }
                    Registro.Aviso("El usuario sale sin dar los datos: no se abre SC-Radio");
                    return Terminar(false, null, usuarioSalio: true);
                }
                ajustes = false;

                if (solicitud.PedirNombre && !string.IsNullOrWhiteSpace(datos.Nombre) && !Conexion.EsNombrePorDefecto(datos.Nombre) && datos.Nombre.Trim() != nombre)
                {
                    nombreNuevo = datos.Nombre.Trim();
                    Registro.Info($"Nombre elegido por el usuario: {nombreNuevo}");
                }
                if (solicitud.PedirContrasena && !string.IsNullOrEmpty(datos.Contrasena))
                    clave = Guardar(archivoPass, datos.Contrasena);

                if ((faltaNombre && string.IsNullOrEmpty(nombreNuevo)) || (faltaClave && string.IsNullOrEmpty(clave)))
                {
                    Registro.Aviso("La pantalla devolvió datos incompletos: no se abre SC-Radio");
                    return Terminar(false, null, usuarioSalio: true);
                }
            }

            // --- Lanzar oculta y esperar el resultado con la ventana visible ---
            var args = Conexion.ArgumentosOculto(nombreNuevo);
            _ui.Estado("Conectando con el servidor de radio…");
            _ui.Progreso(null, null);
            var psi = new ProcessStartInfo(exe) { WorkingDirectory = carpeta, UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            if (necesitaClave && !string.IsNullOrEmpty(clave)) psi.Environment[VariableContrasena] = clave;

            // La hora del log va al segundo y se acepta 1 s de margen: antes de relanzar se deja pasar ese margen desde el
            // resultado anterior, para no leer como nuevo el "no conectado" del intento previo.
            var falta = (ultimoResultado + MargenRelanzar) - _ahora();
            if (falta > TimeSpan.Zero) await _esperar(falta, ct);
            var inicio = _ahora();
            IProceso? proceso;
            try
            {
                proceso = _iniciar(psi);
            }
            catch (Exception ex)
            {
                Registro.Error($"No se pudo abrir SC-Radio: {ex.Message}");
                if (await PreguntarAsync($"No se pudo abrir SC-Radio: {ex.Message}", "Reintentar", "Salir") is 0 or Ajustes) continue;
                return Terminar(false, null, usuarioSalio: true);
            }
            Registro.Info($"SC-Radio lanzado (oculto): {exe} {string.Join(' ', args)}");

            // SC-Radio escribe "SC-Radio EAM: ..." en clientlog.txt y, salvo si conecta, se cierra solo. Se mira también si el
            // proceso ha salido (código 3 = ya había otra instancia, que puede no llegar a escribir la línea).
            string? texto = null;
            var limite = inicio + Espera;
            var cambiarAjustes = false;
            try
            {
                while (texto is null && _ahora() < limite)
                {
                    await _esperar(PausaLectura, ct);
                    texto = Conexion.BuscarResultadoEam(LeerCola(logFile), inicio);
                    if (texto is null && _ui.AjustesSolicitados)
                    {
                        cambiarAjustes = true; // el usuario quiere cambiar nombre o contraseña: se deja este intento
                        break;
                    }
                    if (texto is null && proceso?.HaSalido == true)
                    {
                        texto = Conexion.BuscarResultadoEam(LeerCola(logFile), inicio); // por si la línea llegó justo antes de salir
                        break;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                proceso?.Matar(); // la ventana se cerró a mitad: la radio oculta que lanzamos no debe quedarse sin verse
                proceso?.Dispose();
                throw;
            }

            if (cambiarAjustes)
            {
                Registro.Info("Ajustes pedidos mientras se conectaba: se cancela este intento");
                await CerrarLanzadoAsync(proceso, esperarSalida: false, ct);
                continue; // arriba se toma la petición y se muestran las cajas
            }

            var codigo = proceso?.CodigoSalida;
            Conexion.ResultadoEam? resultado = texto is not null ? Conexion.Clasificar(texto)
                : codigo == Conexion.CodigoOtraInstancia ? Conexion.ResultadoEam.OtraInstancia : null;
            if (texto is not null) Registro.Info($"SC-Radio EAM: {texto}");
            else Registro.Aviso(proceso?.HaSalido == true ? $"SC-Radio salió sin dar resultado (código {codigo})" : $"Sin resultado de SC-Radio en {Espera.TotalSeconds:0} s");

            if (resultado == Conexion.ResultadoEam.Conectado)
            {
                Registro.Info(plan.Server is not null ? $"Conectado al servidor {plan.Server} y al EAM {texto![10..]}" : $"Conectado al EAM {texto![10..]}");
                proceso?.Dispose(); // la radio sigue viva y se muestra sola
                _ui.Ocultar();
                return Terminar(true, null);
            }

            // Cualquier otro resultado: la radio (oculta) ya debería haber salido; si no, se cierra la que lanzamos.
            var sinResultadoYVivo = texto is null && proceso?.HaSalido != true; // pasaron los 60 s y sigue oculta y muda
            ultimoResultado = _ahora();
            await CerrarLanzadoAsync(proceso, esperarSalida: !sinResultadoYVivo, ct);

            if (resultado == Conexion.ResultadoEam.ContrasenaIncorrecta && necesitaClave)
            {
                ContrasenaEam.Borrar(archivoPass);
                Registro.Aviso("Contraseña rechazada por el servidor: se borra la guardada y se vuelve a pedir");
                aviso = AvisoContrasenaIncorrecta;
                continue;
            }

            // La contraseña rechazada era la del favorito de SC-Radio. SC-Radio usa la del favorito antes que la del launcher, así que
            // se vacía en el archivo (SC-Radio ya ha salido) y, a partir de aquí, manda la del launcher: se pide en esta ventana igual
            // que la guardada. Si no se puede vaciar, se queda como antes (abrir SC-Radio para cambiarla allí).
            if (resultado == Conexion.ResultadoEam.ContrasenaIncorrecta && fav is not null && VaciarContrasenaDelFavorito(carpeta, fav))
            {
                fav = fav with { TienePass = false };
                necesitaClave = true;
                aviso = AvisoContrasenaIncorrecta;
                continue;
            }

            string mensaje;
            var abrirSinConectar = false; // el fallo se arregla dentro de SC-Radio: se ofrece abrirla (visible, sin conectar)
            var sinReintento = false;     // baneado o expulsado: reintentar no sirve y abrir la radio sin conectar tampoco
            switch (resultado)
            {
                case Conexion.ResultadoEam.Baneado:
                    mensaje = TextoBaneado;
                    sinReintento = true;
                    break;
                case Conexion.ResultadoEam.Expulsado:
                    mensaje = TextoExpulsado;
                    sinReintento = true;
                    break;
                case Conexion.ResultadoEam.ContrasenaIncorrecta:
                    mensaje = "La contraseña guardada en el servidor favorito de SC-Radio no es correcta.\n"
                        + "Cámbiala en Ajustes > Servidores, dentro de SC-Radio.";
                    abrirSinConectar = true;
                    break;
                case Conexion.ResultadoEam.SinFavorito:
                    mensaje = "No hay ningún servidor favorito al que conectar.\n"
                        + "Añade uno en la pestaña Servidores de SC-Radio y márcalo con la estrella (el favorito por defecto).";
                    abrirSinConectar = true;
                    break;
                case Conexion.ResultadoEam.ServidorInaccesible:
                    mensaje = $"{NoConecta}: no hay conexión con el servidor.\n"
                        + "Comprueba tu conexión a internet; si sigue igual, puede que el servidor esté apagado o tenga otra versión.";
                    break;
                case Conexion.ResultadoEam.DireccionNoValida:
                    mensaje = $"{NoConecta}: la dirección del servidor no es válida.";
                    break;
                case Conexion.ResultadoEam.EamDesactivado:
                    mensaje = $"{NoConecta}: el servidor no tiene activado este modo de radio.";
                    break;
                case Conexion.ResultadoEam.SinRespuesta:
                    mensaje = $"{NoConecta}: el servidor no ha respondido a la contraseña. Vuelve a intentarlo.";
                    break;
                case Conexion.ResultadoEam.TiempoAgotado:
                    mensaje = $"{NoConecta}: se agotó el tiempo de espera.";
                    break;
                case Conexion.ResultadoEam.OtraInstancia:
                    mensaje = "SC-Radio ya está abierto. Ciérralo y vuelve a intentarlo.";
                    break;
                case null when sinResultadoYVivo:
                    mensaje = $"{NoConecta}: se agotó el tiempo de espera ({Espera.TotalSeconds:0} s).";
                    break;
                default: // error inesperado, "no disponible" desconocido, sin contraseña o salida sin resultado
                    mensaje = $"{NoConecta}: error inesperado (el motivo está en Detalles).";
                    break;
            }

            _ui.MarcarPaso(Paso.Radio, EstadoPaso.Error);
            _ui.Mostrar();
            if (sinReintento)
            {
                _ui.OcultarAjustes(); // cambiar nombre o contraseña no arregla un baneo: el enlace no sirve aquí
                await _ui.ElegirAsync(mensaje, true, "Salir");
                return Terminar(false, null, usuarioSalio: true);
            }
            if (abrirSinConectar)
            {
                _ui.OcultarAjustes(); // el arreglo está dentro de SC-Radio: cambiar nombre o contraseña aquí no lo resuelve
                if (await PreguntarAsync(mensaje, "Abrir SC-Radio", "Salir") != 0) return Terminar(false, null, usuarioSalio: true);
                var fallo = await AbrirAsync(exe, carpeta, Array.Empty<string>(), null, ct);
                return fallo is null ? Terminar(true, null) : Terminar(false, fallo);
            }
            if (await PreguntarAsync(mensaje, "Reintentar", "Salir") is 0 or Ajustes)
            {
                _ui.MarcarPaso(Paso.Radio, EstadoPaso.Activo);
                continue; // con Ajustes, arriba se toma la petición y se muestran las cajas
            }
            return Terminar(false, null, usuarioSalio: true);
        }
    }

    /// <summary>Valor que devuelve <see cref="PreguntarAsync"/> si se pulsa "Ajustes" en vez de un botón.</summary>
    private const int Ajustes = IInterfaz.EleccionAjustes;

    /// <summary>Pregunta con botones; "Ajustes" también responde (devuelve <see cref="Ajustes"/> y la petición queda para <c>TomarAjustes</c>).</summary>
    private async Task<int> PreguntarAsync(string texto, params string[] botones)
    {
        _ui.MarcarPaso(Paso.Radio, EstadoPaso.Error);
        _ui.Mostrar();
        return await _ui.ElegirOAjustesAsync(texto, true, botones);
    }

    /// <summary>Vacía la contraseña del favorito rechazado en FavouriteServers.csv. False si no había nada que vaciar o no se pudo.</summary>
    private static bool VaciarContrasenaDelFavorito(string carpeta, Favorito fav)
    {
        try
        {
            var filas = Favoritos.VaciarContrasenaEnArchivo(Path.Combine(carpeta, "FavouriteServers.csv"), fav.Direccion);
            if (filas == 0) return false;
            Registro.Aviso($"La contraseña del favorito '{fav.Nombre}' no es correcta: se vacía en SC-Radio y se pide de nuevo aquí");
            return true;
        }
        catch (Exception ex)
        {
            Registro.Error($"No se pudo vaciar la contraseña del favorito: {ex.GetType().Name}");
            return false;
        }
    }

    /// <summary>Espera unos segundos a que el proceso que lanzamos salga solo (nada si ya estaba colgado) y, si no, lo cierra (solo ese). Lo libera.</summary>
    private async Task CerrarLanzadoAsync(IProceso? proceso, bool esperarSalida, CancellationToken ct)
    {
        if (proceso is null) return;
        var limite = _ahora() + (esperarSalida ? EsperaSalida : TimeSpan.Zero);
        while (!proceso.HaSalido && _ahora() < limite) await _esperar(PausaLectura, ct);
        if (!proceso.HaSalido)
        {
            Registro.Aviso("SC-Radio no ha salido solo: se cierra el proceso lanzado por este launcher");
            proceso.Matar();
        }
        proceso.Dispose();
    }

    private ResultadoConexion Terminar(bool correcto, string? mensaje, bool usuarioSalio = false)
    {
        _ui.MarcarPaso(Paso.Radio, correcto ? EstadoPaso.Hecho : EstadoPaso.Error);
        if (correcto) return new ResultadoConexion(true, null);
        _ui.Mostrar();
        return new ResultadoConexion(false, mensaje, usuarioSalio);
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
        return Guardar(archivo, nueva);
    }

    /// <summary>Guarda cifrada y devuelve la contraseña leída de vuelta (o la escrita si no se pudo guardar).</summary>
    private string? Guardar(string archivo, string nueva)
    {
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
            _iniciar(psi)?.Dispose(); // en el flujo anterior no se sigue el proceso: solo se mira clientlog.txt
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

    /// <summary>Líneas de un archivo de texto sin impedir que otro programa lo tenga abierto (SC-Radio acaba de salir y escribe global.cfg). Vacío si no se puede.</summary>
    private static List<string> LeerLineas(string archivo)
    {
        try
        {
            using var fs = new FileStream(archivo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var lector = new StreamReader(fs, new UTF8Encoding(false));
            var lineas = new List<string>();
            string? l;
            while ((l = lector.ReadLine()) is not null) lineas.Add(l);
            return lineas;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new List<string>();
        }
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
