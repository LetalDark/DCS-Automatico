using System.IO;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <param name="SinDatos">No hubo fechas remotas (limitación propia sin caché): no se tocó nada.</param>
/// <param name="Actualizados">Archivos descargados o fusionados (también los que no existían).</param>
/// <param name="Rechazados">Opcionales cuya actualización rechazó el usuario.</param>
/// <param name="Fallidos">Archivos que no se pudieron descargar o fusionar.</param>
public sealed record ResultadoArchivos(bool SinDatos, int Actualizados, int Rechazados, IReadOnlyList<string> Fallidos);

/// <summary>
/// Paso "Radios y frecuencias" (entrega 1b): port de Update-CustomSRSFiles. Los 12 archivos del grupo, en el mismo orden y con las
/// mismas decisiones que el ps1: fechas por la API (con limitación y caché), se descarga lo que no existe o está más nuevo en el repo,
/// los .cfg ya existentes piden confirmación y FavouriteServers.csv se fusiona (nunca se sobrescribe ni se registra su columna 4).
/// </summary>
public sealed class ActualizadorArchivos
{
    private readonly IInterfaz _ui;
    private readonly string _cliente;

    public ActualizadorArchivos(IInterfaz ui, string carpetaCliente)
    {
        _ui = ui;
        _cliente = carpetaCliente;
    }

    public async Task<ResultadoArchivos> EjecutarAsync(CancellationToken ct)
    {
        _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Activo);
        _ui.Estado("Comprobando radios y frecuencias...");
        _ui.Progreso(null, null);
        Registro.Info("=== Comprobando archivos personalizados de SRS ===");
        Registro.Info($"Carpeta Client: {_cliente}");
        Directory.CreateDirectory(_cliente);

        var nombres = ArchivosGrupo.Lista.Select(a => a.Nombre).ToList();
        var consulta = new ConsultaFechas(_cliente, Red.ConsultarApiAsync, Registro.Info, () => DateTime.Now,
            TimeSpan.FromMilliseconds(800), nombre => _ui.Progreso(null, $"Comprobando {nombre}"));
        var remotas = await consulta.ObtenerAsync(nombres, ct);
        if (remotas.Count == 0)
        {
            Registro.Aviso("Sin datos remotos disponibles esta vez");
            _ui.Progreso(0, null);
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Omitido, "sin datos remotos esta vez");
            return new ResultadoArchivos(true, 0, 0, Array.Empty<string>());
        }

        var actualizados = 0;
        var rechazados = 0;
        var fallidos = new List<string>();
        foreach (var archivo in ArchivosGrupo.Lista)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var r = await ProcesarAsync(archivo, remotas, ct);
                if (r == Resultado.Actualizado) actualizados++;
                else if (r == Resultado.Rechazado) rechazados++;
                else if (r == Resultado.Fallo) fallidos.Add(archivo.Nombre);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Registro.Error($"Error con {archivo.Nombre}: {ex.Message}");
                fallidos.Add(archivo.Nombre);
            }
        }

        Registro.Info($"Comprobación de archivos personalizados finalizada: {actualizados} actualizados, {rechazados} rechazados, {fallidos.Count} con error");
        _ui.Progreso(0, null);
        if (fallidos.Count > 0)
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Error, $"no se pudo descargar {fallidos.Count} archivo{(fallidos.Count == 1 ? "" : "s")}");
        else
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Hecho, actualizados == 0 ? "al día" : $"{actualizados} actualizado{(actualizados == 1 ? "" : "s")}");
        return new ResultadoArchivos(false, actualizados, rechazados, fallidos);
    }

    private enum Resultado { SinCambios, Actualizado, Rechazado, Fallo }

    private async Task<Resultado> ProcesarAsync(ArchivoGrupo archivo, Dictionary<string, DateTime> remotas, CancellationToken ct)
    {
        var ruta = Path.Combine(_cliente, archivo.Nombre);
        Registro.Info($"Procesando archivo: {archivo.Nombre} ({ruta})");

        DateTime? fechaLocal = null;
        if (File.Exists(ruta))
        {
            fechaLocal = File.GetLastWriteTime(ruta);
            Registro.Info($"Fecha LOCAL: {fechaLocal.Value:yyyy-MM-dd HH:mm:ss}");
        }
        else
        {
            Registro.Info("Fecha LOCAL: no existe el archivo");
        }

        if (!remotas.TryGetValue(archivo.Nombre, out var fechaRemota))
        {
            Registro.Aviso("Fecha REMOTA: archivo no encontrado");
            return Resultado.SinCambios;
        }
        Registro.Info($"Fecha REMOTA: {fechaRemota:yyyy-MM-dd HH:mm:ss}");

        var decision = ArchivosGrupo.Decidir(fechaLocal, fechaRemota);
        if (decision == DecisionArchivo.NoActualizar)
        {
            Registro.Info("DECISIÓN: el archivo local es igual o más reciente, no se actualiza");
            return Resultado.SinCambios;
        }
        Registro.Info(decision == DecisionArchivo.DescargarNoExiste
            ? "DECISIÓN: el archivo no existe en local, se descarga siempre"
            : "DECISIÓN: la versión remota es más reciente, se actualiza");

        if (ArchivosGrupo.PideConfirmacion(archivo, fechaLocal is not null))
        {
            Registro.Info("Archivo OPCIONAL que ya existe en local: se pregunta");
            var respuesta = await _ui.ElegirAsync(
                $"{archivo.Nombre} es opcional y ya existe en tu equipo. ¿Quieres actualizarlo con la versión más reciente?",
                false, "Sí", "No");
            _ui.Estado("Comprobando radios y frecuencias...");
            if (respuesta != 0)
            {
                Registro.Info("El usuario canceló la actualización opcional");
                return Resultado.Rechazado;
            }
        }
        else
        {
            Registro.Info(archivo.Obligatorio ? "Archivo OBLIGATORIO: se actualiza automáticamente" : "Archivo OPCIONAL que no existe en local: se instala automáticamente");
        }

        var url = ArchivosGrupo.UrlRaw(archivo.Nombre);
        Registro.Info($"Descargando {url}");
        _ui.Progreso(null, $"Descargando {archivo.Nombre}");

        if (archivo.Nombre == ArchivosGrupo.Csv && File.Exists(ruta))
        {
            // El CSV local es del usuario (contraseña, defecto): se fusiona, no se sobrescribe
            var copiaRepo = ruta + ".repo";
            try
            {
                var d = await Red.DescargarArchivoAsync(url, copiaRepo, ct);
                if (!d.Exito)
                {
                    Registro.Error($"Error al descargar {archivo.Nombre}: {d.Error}");
                    return Resultado.Fallo;
                }
                var fusion = Favoritos.FusionarArchivos(copiaRepo, ruta);
                RegistrarFusion(fusion);
            }
            finally
            {
                try { File.Delete(copiaRepo); } catch { }
            }
        }
        else
        {
            var d = await Red.DescargarArchivoAsync(url, ruta, ct);
            if (!d.Exito)
            {
                Registro.Error($"Error al descargar {archivo.Nombre}: {d.Error}");
                return Resultado.Fallo;
            }
        }

        File.SetLastWriteTime(ruta, fechaRemota);
        Registro.Info("Archivo actualizado correctamente");
        return Resultado.Actualizado;
    }

    private static void RegistrarFusion(ResultadoFusion? fusion)
    {
        if (fusion is null) { Registro.Info("Favoritos: no había archivo local, se copia el del repositorio"); return; }
        if (!fusion.HayCambios) { Registro.Info("Favoritos: sin cambios (ya están todos los del repositorio)"); return; }
        // Solo nombres y recuentos: nunca la columna 4
        if (fusion.Anadidos.Count > 0) Registro.Info($"Favoritos añadidos: {string.Join(", ", fusion.Anadidos)}");
        if (fusion.Renombrados.Count > 0) Registro.Info($"Favoritos renombrados: {string.Join(", ", fusion.Renombrados)}");
    }
}
