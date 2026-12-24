using System.IO;
using System.Net.Http;
using System.Reflection;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>
/// Flujo de SRS-Launcher.ps1, mismo orden y mismas decisiones. Entrega 1a (SC-Radio):
/// abierto -> sale, versión instalada, última, decidir, descargar, cerrar procesos, extraer, borrar Server, desbloquear, borrar ZIP.
/// Entrega 1b: radios y frecuencias (<see cref="ActualizadorArchivos"/>).
/// Entrega 1c: contraseña EAM, abrir SC-Radio y conectar (<see cref="Conector"/>).
/// Entrega 2: antes de todo, el paso "Launcher" (<see cref="AutoActualizador"/>): si hay una release mayor, el exe se sustituye y se relanza.
/// Entrega 1d: con SC-Radio >= sc.4, nombre y contraseña solo si faltan y, con contraseña incorrecta, repregunta sin que la radio se vea.
/// 1.0.7: instalar o actualizar baja solo lo necesario (<see cref="Paquetes"/>).
/// 1.0.8: una versión nueva de SC-Radio se instala sola, sin preguntar y sin cerrar nada que esté en uso.
/// 1.0.9: antes de abrir la radio se instala Visual C++ si falta (<see cref="ComponenteVisualC"/>).
/// </summary>
public sealed class Flujo
{
    public const string RepoPorDefecto = "LetalDark/DCS-SimpleRadioStandalone";
    /// <summary>Veces que se pide cada archivo si falla la red, y la espera entre ellas.</summary>
    internal const int Intentos = 3;
    internal static readonly TimeSpan Espera = TimeSpan.FromSeconds(3);

    private readonly IInterfaz _ui;
    private readonly Opciones _opciones;
    private readonly Instalacion _instalacion;
    private readonly string _repo;
    private readonly HttpClient _http;
    private readonly Func<CancellationToken, Task<bool>> _cerrarSrs;
    private readonly Func<TimeSpan, CancellationToken, Task> _esperar;
    private readonly Func<string, bool> _hayProceso;
    private readonly Func<CancellationToken, Task<DecisionCliente>> _resolverCliente;
    /// <summary>Null solo en pruebas que no van de esto.</summary>
    private readonly ComponenteVisualC? _visualC;
    /// <summary>La radio se abrió mientras se bajaba la actualización: no se ha instalado nada.</summary>
    private bool _radioAbiertaAlInstalar;

    public Flujo(IInterfaz ui, Opciones opciones)
        : this(ui, opciones, Red.Http, Instalacion.CerrarProcesosAsync, Task.Delay, Instalacion.HayProceso,
            visualC: EquipoVisualCReal.Crear())
    {
    }

    /// <summary>Para pruebas: GitHub falso, procesos que no sean los del PC (ni cerrarlos ni mirarlos) y sin esperas.</summary>
    internal Flujo(IInterfaz ui, Opciones opciones, HttpClient http, Func<CancellationToken, Task<bool>> cerrarSrs,
        Func<TimeSpan, CancellationToken, Task> esperar, Func<string, bool> hayProceso,
        Func<CancellationToken, Task<DecisionCliente>>? resolverCliente = null, EquipoVisualC? visualC = null)
    {
        _visualC = visualC is null ? null : new ComponenteVisualC(ui, http, esperar, visualC);
        _ui = ui;
        _opciones = opciones;
        _repo = opciones.Repo ?? RepoPorDefecto;
        _instalacion = new Instalacion(opciones.Raiz);
        _http = http;
        _cerrarSrs = cerrarSrs;
        _esperar = esperar;
        _hayProceso = hayProceso;
        _resolverCliente = resolverCliente ?? (ct => ControlClienteAbierto.Real(_ui, _instalacion.Cliente).ResolverAsync(ct));
    }

    /// <summary>Devuelve cuando el usuario sale (o el launcher se cierra solo porque SRS ya estaba abierto).</summary>
    public async Task EjecutarAsync(CancellationToken ct)
    {
        Registro.Info("=== INICIO ===");
        Registro.Info($"Repo del fork: {_repo}");
        Registro.Info($"Carpeta de instalación: {_instalacion.Raiz}");
        Registro.Info($"Opciones: Reinstalar={_opciones.Reinstalar} SinAutoConexion={_opciones.SinAutoConexion} CambiarContrasenaEAM={_opciones.CambiarContrasenaEAM}");
        foreach (var d in _opciones.Desconocidos) Registro.Aviso($"Argumento desconocido (se ignora): {d}");

        // Launcher: una sola vez por arranque (un Reintentar no vuelve a comprobarlo).
        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Radio, EstadoPaso.Pendiente);
        if (await VolverAlPs1Async(ct))
        {
            Registro.Info("=== FIN (devuelto a SRS-Launcher.cmd) ===");
            return;
        }
        if (await ActualizarLauncherAsync(ct))
        {
            Registro.Info("=== FIN (relanzado con la versión nueva) ===");
            return;
        }

        while (true)
        {
            var terminar = await IntentoAsync(ct);
            if (terminar) break;
        }
        Registro.Info("=== FIN ===");
    }

    /// <summary>
    /// Migracion (entrega 3): si canal.txt de la rama main dice "ps1", se devuelven los accesos directos que cambio el ps1 migrador,
    /// se lanza SRS-Launcher.cmd y este proceso sale (True). Sin red o con un canal ilegible el exe sigue. Con <c>--raiz</c> (pruebas) no se mira
    /// salvo que se pase tambien <c>--canal</c>: asi un exe de prueba nunca lanza el launcher de verdad por un canal.txt publicado.
    /// </summary>
    private async Task<bool> VolverAlPs1Async(CancellationToken ct)
    {
        if (_opciones.Raiz is not null && _opciones.FuenteCanal is null)
        {
            Registro.Info("Canal del launcher: no se comprueba (--raiz sin --canal)");
            return false;
        }
        var exe = Environment.ProcessPath;
        var carpetaExe = (exe is null ? null : Path.GetDirectoryName(exe)) ?? AppContext.BaseDirectory;
        // Con --raiz el .cmd es el de la carpeta de prueba y nunca se baja el de GitHub (no se lanzaria el de verdad).
        Func<string, string, CancellationToken, Task<bool>>? descargar = _opciones.Raiz is null ? null : (_, _, _) => Task.FromResult(false);
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(_opciones.FuenteCanal, carpetaExe, _instalacion.Cliente, ct, descargarCmd: descargar);
        switch (r.Estado)
        {
            case EstadoVuelta.Vuelto:
                _ui.Ocultar();
                return true;
            case EstadoVuelta.Fallo:
                Registro.Aviso($"El canal dice ps1 pero {r.Detalle}: el launcher sigue.");
                return false;
            default:
                return false;
        }
    }

    /// <summary>
    /// Paso "Launcher". True = el exe se ha sustituido y relanzado: este proceso debe salir sin hacer nada mas.
    /// Cualquier otro resultado (al dia, sin red, fallo) deja seguir con la version actual.
    /// </summary>
    private async Task<bool> ActualizarLauncherAsync(CancellationToken ct)
    {
        var exe = Environment.ProcessPath;
        var actual = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(0, 0, 0);
        var actual3 = new Version(actual.Major, actual.Minor, Math.Max(actual.Build, 0));
        if (!ActualizacionLauncher.EsExeActualizable(exe))
        {
            Registro.Info($"Launcher: no se comprueba (el proceso es {exe ?? "?"}, no {ActualizacionLauncher.NombreExe})");
            _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Omitido, "no aplica");
            return false;
        }

        var fuente = FuenteGitHub.Crear(_opciones.FuenteLauncher);
        Registro.Info($"Launcher {actual3}: fuente {fuente.Descripcion}");
        var actualizador = new AutoActualizador(exe!, actual3, fuente, _opciones.ArgumentosOriginales);

        _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Activo);
        _ui.Estado("Comprobando el launcher...");
        _ui.Progreso(null, null);
        await actualizador.LimpiarViejoAsync(ct);

        var progreso = new Progress<(long Hecho, long? Total, double Velocidad)>(p =>
            _ui.Progreso(p.Total is > 0 ? (double)p.Hecho / p.Total.Value : null, Formato.Progreso(p.Hecho, p.Total, p.Velocidad)));
        // Entre renombrar el exe y arrancar el nuevo no se puede cerrar la ventana a medias.
        _ui.BloquearCierre(true);
        ResultadoLauncher r;
        try
        {
            r = await actualizador.ActualizarAsync(texto => _ui.Estado(texto), progreso, ct);
        }
        finally
        {
            _ui.BloquearCierre(false);
        }
        _ui.Progreso(0, null);

        switch (r.Estado)
        {
            case EstadoLauncher.Relanzado:
                _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Hecho, $"actualizado a {r.VersionNueva}");
                _ui.Ocultar(); // la ventana del exe nuevo ya esta arrancando
                return true;
            case EstadoLauncher.Fallo:
                _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Error, "no se pudo actualizar");
                break;
            case EstadoLauncher.SinComprobar:
                _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Omitido, "sin comprobar");
                break;
            default:
                _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Hecho, actual3.ToString());
                break;
        }
        return false;
    }

    /// <summary>Un recorrido completo. True = terminar; false = el usuario pidio Reintentar.</summary>
    private async Task<bool> IntentoAsync(CancellationToken ct)
    {
        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Radio, EstadoPaso.Pendiente);
        _ui.Progreso(null, null);

        // Si SR-ClientRadio ya esta abierto: con ventana se trae al frente y se sale (el ps1 esperaba 3 s y salia);
        // sin ventana visible se ofrece cerrarla (un proceso retenido antes de arrancar bloqueaba el launcher para siempre).
        // Va antes de actualizar: una radio en uso no se toca.
        switch (await _resolverCliente(ct))
        {
            case DecisionCliente.Terminar: return true;
            case DecisionCliente.Reintentar: return false;
        }

        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Activo);
        _ui.Estado("Comprobando SC-Radio...");

        var instalada = _instalacion.Leer();
        var ultima = await Red.ObtenerUltimaAsync(_repo, ct);
        Registro.Info($"SRS instalado: {instalada.Instalada}; versión instalada: {instalada.Version}; última: {(ultima.Exito ? ultima.Version : "(no se pudo saber)")}");

        // Problemas que no impiden seguir (como en el ps1): se cuentan al final, solo si hay algo que contar.
        var avisos = new List<string>();
        var terminar = await PasoScRadioAsync(instalada, ultima, avisos, ct);
        if (terminar is not null) return terminar.Value;
        var final = _instalacion.Leer();

        // Radios y frecuencias: el ps1 sigue con esto aunque la actualización haya fallado, si queda una versión instalada.
        var archivos = await new ActualizadorArchivos(_ui, _instalacion.Cliente).EjecutarAsync(ct);
        if (archivos.Fallidos.Count > 0)
            avisos.Add($"No se pudo descargar: {string.Join(", ", archivos.Fallidos)}.");
        else if (archivos.SinDatos)
            Registro.Info("Radios y frecuencias: sin datos de GitHub esta vez, se dejan como están.");

        // La radio necesita Visual C++. Si no se puede instalar, se sigue igual (con aviso si falta del todo).
        if (_visualC is not null)
            await _visualC.AsegurarAsync(_instalacion.CarpetaTemp, Path.Combine(_instalacion.Cliente, VisualC.Recuerdo), ct);

        // Abrir SC-Radio y conectar (1c). Si todo va bien la ventana se oculta y el proceso sale en silencio al terminar.
        var conexion = await new Conector(_ui, _opciones).EjecutarAsync(final.Ruta!, final.Version, ct);
        if (conexion.UsuarioSalio)
        {
            // Ya eligió [Salir] en una pantalla del conector (sin datos, o tras un error de conexión): no hay otra pantalla.
            if (avisos.Count > 0) Registro.Info(string.Join(' ', avisos));
            return true;
        }
        if (conexion.Mensaje is not null) avisos.Add(conexion.Mensaje);

        if (avisos.Count == 0) return true;
        var mensaje = string.Join('\n', avisos);
        Registro.Info(mensaje.Replace('\n', ' '));
        _ui.Mostrar();
        _ui.OcultarAjustes();
        await _ui.ElegirAsync(mensaje, true, "Salir");
        return true;
    }

    /// <summary>
    /// Instala o actualiza SC-Radio si hace falta. Null = hay una radio instalada y se sigue con ella. True = el launcher termina.
    /// False = otra vuelta (Reintentar, o la radio se abrió mientras se actualizaba y la vuelta la trae al frente).
    /// </summary>
    internal async Task<bool?> PasoScRadioAsync(InstalacionActual instalada, UltimaVersion ultima, List<string> avisos, CancellationToken ct)
    {
        _radioAbiertaAlInstalar = false;
        var accion = Versiones.Decidir(_opciones.Reinstalar, instalada.Instalada, instalada.Version, ultima.Exito, ultima.Version);
        Registro.Info($"Decisión: {accion}");

        string? falloInstalacion = null;
        var saltada = false;
        switch (accion)
        {
            case AccionInstalacion.Instalar:
                falloInstalacion = await InstalarAsync(ultima, ct);
                break;
            case AccionInstalacion.SustituirOficial:
                _ui.Estado($"Cambiando del SRS oficial a SC-Radio {ultima.Version} (panel de radios y conexión automática)...");
                falloInstalacion = await InstalarAsync(ultima, ct);
                break;
            case AccionInstalacion.Actualizar:
                (falloInstalacion, saltada) = await ActualizarScRadioAsync(ultima, ct);
                break;
        }
        if (_radioAbiertaAlInstalar) return false;

        // Estado final: se vuelve a leer lo instalado, como hace el ps1.
        var final = _instalacion.Leer();
        if (!final.Instalada)
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "no se pudo instalar");
            _ui.Progreso(0, null);
            var motivo = falloInstalacion is null ? "La instalación parece haber fallado." : $"No se pudo instalar SC-Radio: {falloInstalacion}";
            Registro.Error(motivo);
            var eleccion = await _ui.ElegirAsync(motivo, true, "Reintentar", "Salir");
            return eleccion != 0;
        }

        _ui.Progreso(0, null);
        if (falloInstalacion is not null)
        {
            // Hay una versión anterior instalada: el ps1 sigue adelante con ella.
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "no se pudo actualizar");
            avisos.Add($"No se pudo actualizar SC-Radio: {falloInstalacion}");
            avisos.Add($"Sigue instalada la versión {final.Version}.");
        }
        else if (saltada)
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Omitido, "sin actualizar");
            Registro.Info($"Sigue SC-Radio {final.Version}; la {ultima.Version} queda para la próxima vez.");
        }
        else
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Hecho, final.Version);
            Registro.Info(accion != AccionInstalacion.Nada ? $"SC-Radio {final.Version} instalado."
                : !ultima.Exito ? $"SC-Radio {final.Version} instalado (no se pudo comprobar si hay una versión nueva)."
                : $"SC-Radio {final.Version} ya está instalado y actualizado.");
        }
        return null;
    }

    /// <summary>
    /// Actualizar no pregunta ni puede dejar sin radio: mientras se baja hay un [Ahora no] y cualquier fallo deja la instalada.
    /// Cerrar la ventana sigue cerrando el launcher.
    /// </summary>
    private async Task<(string? Fallo, bool Saltada)> ActualizarScRadioAsync(UltimaVersion ultima, CancellationToken ct)
    {
        using var salto = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _ui.OfrecerBoton("Ahora no", salto.Cancel);
        try
        {
            return (await InstalarAsync(ultima, salto.Token, sinCerrarNada: true), false);
        }
        catch (Exception) when (salto.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            Registro.Info("Actualización saltada por el usuario");
            return (null, true);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            Registro.Error($"Error al actualizar: {ex}");
            return (ex.Message, false);
        }
        finally
        {
            _ui.QuitarBoton();
        }
    }

    /// <summary>
    /// Instala o actualiza SC-Radio bajando lo menos posible. Devuelve null si fue bien o el motivo si fallo.
    /// Con la lista de archivos de la release (SC-Radio-Files-&lt;tag&gt;.json) se prueba el ZIP del exe o el de Client y, si ese
    /// paquete está mal (404, roto o no coincide), el siguiente mayor. Sin lista, el ZIP completo. Un fallo de red nunca sube de
    /// tamaño: se reintenta lo mismo y, si no hay manera, error sin tocar la instalación. Cancelar no pasa al siguiente.
    /// Con <paramref name="sinCerrarNada"/> (actualizar sin preguntar) no se cierra ningún proceso: con la radio abierta no se instala.
    /// </summary>
    internal async Task<string?> InstalarAsync(UltimaVersion ultima, CancellationToken ct, bool sinCerrarNada = false)
    {
        // Como el ps1: si no se supo la última versión, se vuelve a preguntar antes de rendirse.
        var version = ultima.Exito ? ultima.Version : null;
        if (version is null)
        {
            _ui.Estado("Consultando la última versión de SC-Radio...");
            var otra = await Red.ObtenerUltimaAsync(_repo, ct);
            version = otra.Exito ? otra.Version : null;
        }
        if (version is null)
        {
            Registro.Error("No se pudo obtener el enlace de descarga");
            return "no se pudo saber la última versión (sin conexión o GitHub no responde).";
        }

        Directory.CreateDirectory(_instalacion.CarpetaTemp);
        _instalacion.BorrarPaquetesHuerfanos();
        _ui.Estado("Comprobando SC-Radio...");
        _ui.Progreso(null, null);
        var (lista, errorLista) = await LeerListaAsync(version, ct);
        if (errorLista is not null) return errorLista;
        IReadOnlyList<ArchivoPaquete> distintos = Array.Empty<ArchivoPaquete>();
        if (lista is not null)
        {
            distintos = await Task.Run(() => _instalacion.Distintos(lista, ct), ct);
            Registro.Info($"Comparación con lo instalado: {distintos.Count} de {lista.Count} archivos faltan o difieren: "
                + string.Join(", ", distintos.Take(8).Select(a => a.Ruta)) + (distintos.Count > 8 ? "..." : ""));
        }

        try
        {
            var orden = Paquetes.Orden(lista, distintos, _opciones.Reinstalar);
            // Un intento anterior pudo dejar en temp el ZIP de Client (p. ej. falló solo la copia del exe): antes de bajar el del
            // exe se prueba con ese. Si no vale, el orden normal.
            if (orden[0] == Paquete.Exe && File.Exists(Path.Combine(_instalacion.CarpetaTemp, Paquetes.Nombre(Paquete.Cliente, version))))
            {
                Registro.Info($"{Paquetes.Nombre(Paquete.Cliente, version)} ya está en temp: se prueba antes de bajar nada");
                var (listo, error) = await PrepararAsync(version, Paquete.Cliente, lista!, ct, soloGuardado: true);
                if (error is not null) return error;
                if (listo) return await CerrarEInstalarAsync(version, () => _instalacion.Copiar(lista!), sinCerrarNada, false, ct);
            }

            foreach (var paquete in orden)
            {
                ct.ThrowIfCancellationRequested();
                Registro.Info($"Paquete: {Paquetes.Nombre(paquete, version)}");
                if (paquete == Paquete.Completo) break;

                IReadOnlyList<ArchivoPaquete> archivos = paquete == Paquete.Exe ? lista!.Where(a => a.EnZipDelExe).ToList() : lista!;
                var (listo, error) = await PrepararAsync(version, paquete, archivos, ct);
                if (error is not null) return error;
                if (listo) return await CerrarEInstalarAsync(version, () => _instalacion.Copiar(archivos), sinCerrarNada, false, ct);
                Registro.Aviso($"{Paquetes.Nombre(paquete, version)} está mal: se prueba con el siguiente");
            }
        }
        finally
        {
            _instalacion.BorrarPaquete();
        }
        return await InstalarCompletoAsync(version, sinCerrarNada, ct);
    }

    /// <summary>
    /// La lista de archivos de la release. Lista null y Error null = paquete completo (releases viejas sin ella, no se entiende o es de
    /// otra versión). Error = no se pudo bajar por la red: no se sigue.
    /// </summary>
    private async Task<(IReadOnlyList<ArchivoPaquete>? Lista, string? Error)> LeerListaAsync(string version, CancellationToken ct)
    {
        var url = Versiones.UrlAsset(_repo, version, Paquetes.NombreLista(version));
        for (var intento = 1; ; intento++)
        {
            var respuesta = await Red.DescargarBytesAsync(_http, url, ct);
            ct.ThrowIfCancellationRequested();
            if (respuesta.Exito)
            {
                var lista = Paquetes.LeerLista(respuesta.Bytes!, version, out var motivo);
                if (lista is null) Registro.Aviso($"Lista de archivos no válida ({motivo}): paquete completo");
                return (lista, null);
            }
            if (respuesta.Estado == 404)
            {
                Registro.Info("Sin lista de archivos en esta versión: paquete completo");
                return (null, null);
            }
            Registro.Aviso($"Lista de archivos, intento {intento} de {Intentos}: {respuesta.Error}");
            if (intento == Intentos) return (null, $"no se pudo descargar ({respuesta.Error}).");
            await _esperar(Espera, ct);
        }
    }

    /// <summary>
    /// Baja un ZIP ligero y deja sus archivos extraídos y comprobados, sin tocar la instalación. Listo = preparado. Listo false sin
    /// error = el paquete está mal (se puede probar el siguiente). Error = red o este PC: no se sigue con otro. Un ZIP que ya estaba
    /// en temp o que se continuó desde un trozo y no pasa la comprobación se baja una vez más entero antes de dar el paquete por malo,
    /// salvo con <paramref name="soloGuardado"/> (se prueba el que ya hay y, si no vale, se borra sin bajar nada).
    /// </summary>
    private async Task<(bool Listo, string? Error)> PrepararAsync(string version, Paquete paquete, IReadOnlyList<ArchivoPaquete> archivos,
        CancellationToken ct, bool soloGuardado = false)
    {
        var nombre = Paquetes.Nombre(paquete, version);
        var zip = Path.Combine(_instalacion.CarpetaTemp, nombre);
        var repetido = false;
        while (true)
        {
            var deAntes = File.Exists(zip);
            if (!deAntes)
            {
                deAntes = File.Exists(zip + ".part");
                var descarga = await DescargarAsync(version, nombre, zip, continuar: true, ct);
                if (descarga.NoExiste) return (false, null);
                if (!descarga.Exito) return (false, $"no se pudo descargar ({descarga.Error}).");
                deAntes |= descarga.Continuada;
            }
            try
            {
                _ui.Progreso(null, null);
                _ui.Estado($"Instalando SC-Radio {version}...");
                await Task.Run(() => _instalacion.Preparar(zip, archivos, ct), ct);
                return (true, null);
            }
            catch (Exception ex) when (ex is InvalidDataException or NotSupportedException or EndOfStreamException)
            {
                Registro.Error($"{nombre}: {ex.Message}");
                try { File.Delete(zip); } catch { /* se ignora: no se da por bueno sin comprobarlo */ }
                if (soloGuardado || repetido || !deAntes || File.Exists(zip)) return (false, null);
                repetido = true;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Fallo de este PC (disco, permisos, antivirus). El ZIP recién bajado se guarda para otra vez; si ya era de antes
                // se borra, por si es él la causa y se quedaría atascado.
                Registro.Error($"{nombre}: {ex.Message}");
                if (deAntes) try { File.Delete(zip); } catch { /* se ignora */ }
                return (false, $"no se pudo extraer ({ex.Message}).");
            }
        }
    }

    /// <summary>Baja un archivo de la release, hasta <see cref="Intentos"/> veces si falla la red (un 404 no se reintenta).</summary>
    private async Task<ResultadoDescarga> DescargarAsync(string version, string nombre, string destino, bool continuar, CancellationToken ct)
    {
        var url = Versiones.UrlAsset(_repo, version, nombre);
        _ui.Estado($"Descargando SC-Radio {version}...");
        for (var intento = 1; ; intento++)
        {
            _ui.Progreso(0, "Conectando...");
            var progreso = new Progress<(long Hecho, long? Total, double Velocidad)>(p =>
                _ui.Progreso(p.Total is > 0 ? (double)p.Hecho / p.Total.Value : null, Formato.Progreso(p.Hecho, p.Total, p.Velocidad)));
            var descarga = await Red.DescargarAsync(_http, url, destino, progreso, ct, continuar);
            // Al cancelar, la red puede fallar con otra excepción: no es un fallo que reintentar.
            ct.ThrowIfCancellationRequested();
            if (descarga.Exito || descarga.NoExiste || intento == Intentos) return descarga;
            Registro.Aviso($"{nombre}, intento {intento} de {Intentos} fallido: se reintenta");
            await _esperar(Espera, ct);
        }
    }

    /// <summary>El ZIP completo de siempre.</summary>
    private async Task<string?> InstalarCompletoAsync(string version, bool sinCerrarNada, CancellationToken ct)
    {
        var zip = Path.Combine(_instalacion.CarpetaTemp, Versiones.NombreZip(version));

        // ZIP que ya está y parece bueno: se reutiliza; si es pequeño, se borra y se baja otra vez.
        var reutilizar = false;
        if (File.Exists(zip))
        {
            var tam = new FileInfo(zip).Length;
            if (tam < Red.TamanoMinimoZip)
            {
                Registro.Aviso($"ZIP encontrado pero corrupto ({tam / 1048576d:0.0} MB). Se borra y se vuelve a descargar.");
                File.Delete(zip);
            }
            else
            {
                Registro.Info($"El ZIP ya existe y parece correcto ({tam / 1048576d:0.0} MB). Se omite la descarga.");
                reutilizar = true;
            }
        }

        if (!reutilizar)
        {
            var descarga = await DescargarAsync(version, Versiones.NombreZip(version), zip, continuar: false, ct);
            if (!descarga.Exito)
                return $"no se pudo descargar ({descarga.Error}).";

            var tam = new FileInfo(zip).Length;
            if (tam < Red.TamanoMinimoZip)
            {
                Registro.Error($"Descarga terminada pero parece corrupta ({tam / 1048576d:0.0} MB)");
                File.Delete(zip);
                return $"la descarga parece corrupta ({tam / 1048576d:0.0} MB).";
            }
            Registro.Info($"Descarga completada correctamente ({tam / 1048576d:0.0} MB)");
        }

        return await CerrarEInstalarAsync(version, () => _instalacion.Extraer(zip), sinCerrarNada, true, ct);
    }

    /// <summary>
    /// Cierra SRS, pone los archivos (<paramref name="instalar"/>), desbloquea y borra los ZIP. No se puede cerrar la ventana a medias.
    /// Con <paramref name="sinCerrarNada"/> no cierra: con la radio abierta no instala; SRS-Server solo estorba al ZIP completo, el
    /// único que trae archivos del servidor.
    /// </summary>
    private async Task<string?> CerrarEInstalarAsync(string version, Action instalar, bool sinCerrarNada, bool traeServidor,
        CancellationToken ct)
    {
        const string hayQueCerrar = "hay que cerrar a mano SRS-Server.exe o SR-ClientRadio.exe y reintentarlo.";
        // Desde aquí ya no se puede saltar.
        ct.ThrowIfCancellationRequested();
        if (sinCerrarNada)
        {
            _ui.QuitarBoton();
            if (_hayProceso("SR-ClientRadio"))
            {
                Registro.Aviso("SR-ClientRadio se ha abierto mientras se actualizaba: no se toca, se actualizará otra vez");
                _radioAbiertaAlInstalar = true;
                return null;
            }
            if (traeServidor && _hayProceso("SRS-Server"))
            {
                Registro.Aviso("SRS-Server abierto: no se cierra ni se actualiza");
                return hayQueCerrar;
            }
        }
        _ui.Progreso(null, null);
        _ui.BloquearCierre(true);
        try
        {
            if (!sinCerrarNada)
            {
                _ui.Estado("Cerrando SRS si estaba abierto...");
                if (!await _cerrarSrs(ct))
                {
                    Registro.Error("Extracción cancelada: SRS-Server.exe o SR-ClientRadio.exe siguen abiertos");
                    return hayQueCerrar;
                }
            }

            _ui.Estado($"Instalando SC-Radio {version}...");
            try
            {
                await Task.Run(instalar, CancellationToken.None);
            }
            catch (Exception ex)
            {
                Registro.Error($"Error durante la extracción: {ex.Message}");
                return $"no se pudo extraer ({ex.Message}). Probablemente SRS sigue en uso: cierra todos los SRS y reinténtalo.";
            }

            _ui.Estado("Desbloqueando archivos...");
            try
            {
                await Task.Run(_instalacion.Desbloquear, CancellationToken.None);
            }
            catch (Exception ex)
            {
                // El ps1 tambien sigue adelante si esto falla.
                Registro.Error($"Error al desbloquear archivos: {ex.Message}");
            }

            _instalacion.BorrarZips();
        }
        finally
        {
            _ui.BloquearCierre(false);
        }
        return null;
    }
}
