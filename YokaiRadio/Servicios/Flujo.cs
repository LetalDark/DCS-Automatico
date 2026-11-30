using System.IO;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public enum Paso { Launcher, ScRadio, Archivos, Radio }

public enum EstadoPaso { Pendiente, Activo, Hecho, Omitido, Error }

/// <summary>Lo que el flujo necesita de la pantalla. Todas las llamadas se hacen desde el hilo de la interfaz.</summary>
public interface IInterfaz
{
    void MarcarPaso(Paso paso, EstadoPaso estado, string? nota = null);
    void Estado(string texto);
    /// <summary>fraccion 0..1 = barra real; null = indeterminada.</summary>
    void Progreso(double? fraccion, string? detalle);
    /// <summary>Muestra el texto y los botones y espera el elegido (indice). esError pinta el texto como error.</summary>
    Task<int> ElegirAsync(string texto, bool esError, params string[] botones);
    /// <summary>true mientras hay que impedir cerrar la ventana (extraer a medias dejaria SC-Radio roto).</summary>
    void BloquearCierre(bool bloquear);
}

/// <summary>
/// Flujo de SRS-Launcher.ps1 hasta la conexión, mismo orden y mismas decisiones. Entrega 1a (SC-Radio):
/// abierto -> sale, versión instalada, última, decidir, descargar, cerrar procesos, extraer, borrar Server, desbloquear, borrar ZIP.
/// Entrega 1b: radios y frecuencias (<see cref="ActualizadorArchivos"/>).
/// </summary>
public sealed class Flujo
{
    public const string RepoPorDefecto = "LetalDark/DCS-SimpleRadioStandalone";
    public const string TextoPendiente = "Pendiente: conexión (entrega 1c)";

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

        while (true)
        {
            var terminar = await IntentoAsync(ct);
            if (terminar) break;
        }
        Registro.Info("=== FIN ===");
    }

    /// <summary>Un recorrido completo. True = terminar; false = el usuario pidio Reintentar.</summary>
    private async Task<bool> IntentoAsync(CancellationToken ct)
    {
        _ui.MarcarPaso(Paso.Launcher, EstadoPaso.Omitido, "autoactualización en la entrega 2");
        _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Pendiente);
        _ui.MarcarPaso(Paso.Radio, EstadoPaso.Pendiente);
        _ui.Progreso(null, null);

        // Si SR-ClientRadio ya esta abierto no se hace nada (el ps1 espera 3 s y sale).
        if (Instalacion.ClienteAbierto())
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "ya está abierto");
            _ui.Estado("SR-ClientRadio ya está abierto. Ciérralo antes de ejecutar el launcher. Esta ventana se cerrará ahora.");
            await Task.Delay(3000, ct);
            return true;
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
        var lineas = new List<string>();
        var haFallado = falloInstalacion is not null;
        if (haFallado)
        {
            // Hay una versión anterior instalada: el ps1 seguiría adelante con ella.
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Error, "no se pudo actualizar");
            lineas.Add($"No se pudo actualizar SC-Radio: {falloInstalacion}");
            lineas.Add($"Sigue instalada la versión {final.Version}.");
        }
        else
        {
            _ui.MarcarPaso(Paso.ScRadio, EstadoPaso.Hecho, final.Version);
            lineas.Add(instalar ? $"SC-Radio {final.Version} instalado."
                : accion == AccionInstalacion.PreguntarActualizar ? $"SC-Radio {final.Version} instalado (hay una versión nueva, {ultima.Version}, que no se instala)."
                : !ultima.Exito ? $"SC-Radio {final.Version} instalado (no se pudo comprobar si hay una versión nueva)."
                : $"SC-Radio {final.Version} ya está instalado y actualizado.");
        }

        // Radios y frecuencias: el ps1 sigue con esto aunque la actualización haya fallado, si queda una versión instalada.
        var archivos = await new ActualizadorArchivos(_ui, _instalacion.Cliente).EjecutarAsync(ct);
        if (archivos.Fallidos.Count > 0)
            lineas.Add($"No se pudo descargar: {string.Join(", ", archivos.Fallidos)}.");
        else if (archivos.SinDatos)
            lineas.Add("Radios y frecuencias: sin datos de GitHub esta vez, se dejan como están.");
        lineas.Add(TextoPendiente);

        var mensaje = string.Join('\n', lineas);
        var botones = haFallado ? new[] { "Reintentar", "Salir" } : new[] { "Salir" };
        Registro.Info(mensaje.Replace('\n', ' '));
        var elegido = await _ui.ElegirAsync(mensaje, haFallado || archivos.Fallidos.Count > 0, botones);
        return !(botones.Length == 2 && elegido == 0);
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
