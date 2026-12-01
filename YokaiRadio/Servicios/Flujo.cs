using System.IO;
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
/// </summary>
public sealed class Flujo
{
    public const string RepoPorDefecto = "LetalDark/DCS-SimpleRadioStandalone";

    private readonly IInterfaz _ui;
    private readonly Opciones _opciones;
    private readonly Instalacion _instalacion;
    private readonly string _repo;

    public Flujo(IInterfaz ui, Opciones opciones)
    {
        _ui = ui;
        _opciones = opciones;
        _repo = opciones.Repo ?? RepoPorDefecto;
        _instalacion = new Instalacion(opciones.Raiz);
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
        switch (await ControlClienteAbierto.Real(_ui, _instalacion.Cliente).ResolverAsync(ct))
        {
            case DecisionCliente.Terminar: return true;
            case DecisionCliente.Reintentar: return false;
        }

        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Activo);
        _ui.Estado("Comprobando SC-Radio...");

        var instalada = _instalacion.Leer();
        var ultima = await Red.ObtenerUltimaAsync(_repo, ct);
        Registro.Info($"SRS instalado: {instalada.Instalada}; versión instalada: {instalada.Version}; última: {(ultima.Exito ? ultima.Version : "(no se pudo saber)")}");

        var accion = Versiones.Decidir(_opciones.Reinstalar, instalada.Instalada, instalada.Version, ultima.Exito, ultima.Version);
        Registro.Info($"Decisión: {accion}");

        var instalar = false;
        switch (accion)
        {
            case AccionInstalacion.Instalar:
                instalar = true;
                break;
            case AccionInstalacion.SustituirOficial:
                _ui.Estado($"Cambiando del SRS oficial a SC-Radio {ultima.Version} (panel de radios y conexión automática)...");
                instalar = true;
                break;
            case AccionInstalacion.PreguntarActualizar:
                var respuesta = await _ui.ElegirAsync(
                    $"Hay una versión nueva de SC-Radio: {ultima.Version} (tienes {instalada.Version}). ¿Quieres actualizar ahora?",
                    false, "Actualizar", "Ahora no");
                instalar = respuesta == 0;
                Registro.Info(instalar ? "Actualización aceptada por el usuario" : "Actualización cancelada por el usuario");
                break;
        }

        string? falloInstalacion = null;
        if (instalar)
            falloInstalacion = await InstalarAsync(ultima, ct);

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
        // Problemas que no impiden seguir (como en el ps1): se cuentan al final, solo si hay algo que contar.
        var avisos = new List<string>();
        if (falloInstalacion is not null)
        {
            // Hay una versión anterior instalada: el ps1 sigue adelante con ella.
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "no se pudo actualizar");
            avisos.Add($"No se pudo actualizar SC-Radio: {falloInstalacion}");
            avisos.Add($"Sigue instalada la versión {final.Version}.");
        }
        else
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Hecho, final.Version);
            Registro.Info(instalar ? $"SC-Radio {final.Version} instalado."
                : accion == AccionInstalacion.PreguntarActualizar ? $"SC-Radio {final.Version} instalado (hay una versión nueva, {ultima.Version}, que no se instala)."
                : !ultima.Exito ? $"SC-Radio {final.Version} instalado (no se pudo comprobar si hay una versión nueva)."
                : $"SC-Radio {final.Version} ya está instalado y actualizado.");
        }

        // Radios y frecuencias: el ps1 sigue con esto aunque la actualización haya fallado, si queda una versión instalada.
        var archivos = await new ActualizadorArchivos(_ui, _instalacion.Cliente).EjecutarAsync(ct);
        if (archivos.Fallidos.Count > 0)
            avisos.Add($"No se pudo descargar: {string.Join(", ", archivos.Fallidos)}.");
        else if (archivos.SinDatos)
            Registro.Info("Radios y frecuencias: sin datos de GitHub esta vez, se dejan como están.");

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

    /// <summary>Descarga, cierra procesos, extrae, desbloquea y limpia. Devuelve null si fue bien o el motivo si fallo.</summary>
    private async Task<string?> InstalarAsync(UltimaVersion ultima, CancellationToken ct)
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

        var url = Versiones.UrlDescarga(_repo, version);
        Directory.CreateDirectory(_instalacion.CarpetaTemp);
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
            _ui.Estado($"Descargando SC-Radio {version}...");
            _ui.Progreso(0, "Conectando...");
            var progreso = new Progress<(long Hecho, long? Total, double Velocidad)>(p =>
                _ui.Progreso(p.Total is > 0 ? (double)p.Hecho / p.Total.Value : null, Formato.Progreso(p.Hecho, p.Total, p.Velocidad)));
            var descarga = await Red.DescargarAsync(url, zip, progreso, ct);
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

        _ui.Progreso(null, null);
        _ui.BloquearCierre(true);
        try
        {
            _ui.Estado("Cerrando SRS si estaba abierto...");
            if (!await Instalacion.CerrarProcesosAsync(ct))
            {
                Registro.Error("Extracción cancelada: SRS-Server.exe o SR-ClientRadio.exe siguen abiertos");
                return "hay que cerrar a mano SRS-Server.exe o SR-ClientRadio.exe y reintentarlo.";
            }

            _ui.Estado($"Instalando SC-Radio {version}...");
            try
            {
                await Task.Run(() => _instalacion.Extraer(zip), CancellationToken.None);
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
