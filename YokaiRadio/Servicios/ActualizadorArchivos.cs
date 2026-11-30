using System.IO;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <param name="SinDatos">No se pudo comprobar ningún archivo (sin conexión): no se tocó nada.</param>
/// <param name="Actualizados">Archivos instalados, sustituidos o fusionados con cambios.</param>
/// <param name="Rechazados">Opcionales cuya actualización rechazó el usuario.</param>
/// <param name="Fallidos">Archivos que fallaron y no existen en local (la radio los necesita).</param>
/// <param name="SinComprobar">Archivos que fallaron pero ya existen en local: se dejan como están (solo van al registro).</param>
public sealed record ResultadoArchivos(bool SinDatos, int Actualizados, int Rechazados, IReadOnlyList<string> Fallidos, int SinComprobar = 0);

/// <summary>
/// Paso "Radios y frecuencias": los 12 archivos del grupo, en el mismo orden que el ps1. Cada uno se baja de raw.githubusercontent.com
/// (rama main, sin la API de GitHub) y se compara por contenido (SHA-256) con el local: distinto o ausente = se sustituye; igual = nada.
/// Tratamientos especiales: FavouriteServers.csv se fusiona (nunca se sobrescribe ni se registra su columna 4) y los .cfg opcionales
/// que ya existen solo preguntan cuando el contenido del repo cambió desde la última vez que se ofreció (ver <see cref="ArchivosGrupo.Decidir"/>).
/// Si falla la red en un archivo se deja el local y se anota en el registro; el arranque de la radio nunca se bloquea.
/// </summary>
public sealed class ActualizadorArchivos
{
    /// <summary>Dos fallos seguidos sin respuesta HTTP = sin conexión: no se espera 15 s por cada archivo que queda.</summary>
    private const int FallosSeguidosParaCortar = 2;

    private readonly IInterfaz _ui;
    private readonly string _cliente;
    private readonly Func<string, CancellationToken, Task<RespuestaArchivo>> _descargar;
    private Dictionary<string, string> _vistos = new(StringComparer.OrdinalIgnoreCase);
    private bool _vistosCambiaron;

    public ActualizadorArchivos(IInterfaz ui, string carpetaCliente, Func<string, CancellationToken, Task<RespuestaArchivo>>? descargar = null)
    {
        _ui = ui;
        _cliente = carpetaCliente;
        _descargar = descargar ?? Red.DescargarBytesAsync;
    }

    public async Task<ResultadoArchivos> EjecutarAsync(CancellationToken ct)
    {
        _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Activo);
        _ui.Estado("Comprobando radios y frecuencias...");
        _ui.Progreso(null, null);
        Registro.Info("=== Comprobando archivos personalizados (por contenido, sin API de GitHub) ===");
        Registro.Info($"Carpeta Client: {_cliente}");
        Directory.CreateDirectory(_cliente);
        CargarVistos();

        var actualizados = 0;
        var rechazados = 0;
        var sinComprobar = 0;
        var respondidos = 0;
        var sinRed = 0;
        var seguidos = 0;
        var cortado = false;
        var fallidos = new List<string>();
        try
        {
            foreach (var archivo in ArchivosGrupo.Lista)
            {
                ct.ThrowIfCancellationRequested();
                var existe = File.Exists(Path.Combine(_cliente, archivo.Nombre));
                Salida s;
                if (cortado)
                {
                    Registro.Aviso($"{archivo.Nombre}: sin comprobar (sin conexión)");
                    s = new Salida(Resultado.Fallo, true, true);
                }
                else
                {
                    try
                    {
                        s = await ProcesarAsync(archivo, ct);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        Registro.Error($"{archivo.Nombre}: error: {ex.Message}");
                        s = new Salida(Resultado.Fallo, false);
                    }
                }

                switch (s.Resultado)
                {
                    case Resultado.Actualizado: actualizados++; break;
                    case Resultado.Rechazado: rechazados++; break;
                    case Resultado.Fallo:
                        if (existe) sinComprobar++; else fallidos.Add(archivo.Nombre);
                        break;
                }
                if (s.Resultado != Resultado.Fallo || !s.SinRespuesta) respondidos++;
                if (s.SinRespuesta) sinRed++;
                if (!s.Cortado)
                {
                    seguidos = s.SinRespuesta ? seguidos + 1 : 0;
                    if (seguidos >= FallosSeguidosParaCortar && !cortado)
                    {
                        cortado = true;
                        Registro.Aviso("Sin conexión con GitHub: se dejan los archivos que quedan como están");
                    }
                }
            }
        }
        finally
        {
            GuardarVistos();
        }

        Registro.Info($"Comprobación de archivos personalizados finalizada: {actualizados} actualizados, {rechazados} rechazados, {sinComprobar + fallidos.Count} con error");
        _ui.Progreso(0, null);
        var sinDatos = respondidos == 0 && sinRed > 0;
        if (fallidos.Count > 0)
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Error, $"no se pudo descargar {fallidos.Count} archivo{(fallidos.Count == 1 ? "" : "s")}");
        else if (sinDatos)
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Omitido, "sin conexión esta vez");
        else
        {
            var nota = actualizados == 0 ? "al día" : $"{actualizados} actualizado{(actualizados == 1 ? "" : "s")}";
            if (sinComprobar > 0) nota += $", {sinComprobar} sin comprobar";
            _ui.MarcarPaso(Paso.Archivos, EstadoPaso.Hecho, nota);
        }
        return new ResultadoArchivos(sinDatos, actualizados, rechazados, fallidos, sinComprobar);
    }

    private enum Resultado { SinCambios, Actualizado, Rechazado, Fallo }

    /// <param name="SinRespuesta">El fallo fue sin respuesta HTTP (red caída, DNS, tiempo agotado).</param>
    /// <param name="Cortado">No se intentó: ya se había cortado por falta de conexión.</param>
    private readonly record struct Salida(Resultado Resultado, bool SinRespuesta, bool Cortado = false);

    private async Task<Salida> ProcesarAsync(ArchivoGrupo archivo, CancellationToken ct)
    {
        var nombre = archivo.Nombre;
        var ruta = Path.Combine(_cliente, nombre);
        var url = ArchivosGrupo.UrlRaw(nombre);
        Registro.Info($"{nombre}: comprobando {url}");
        _ui.Progreso(null, $"Comprobando {nombre}");

        var r = await _descargar(url, ct);
        if (!r.Exito)
        {
            if (r.Estado == 404)
            {
                Registro.Aviso($"{nombre}: no está en el repositorio, se deja como está");
                return new Salida(Resultado.SinCambios, false);
            }
            Registro.Error($"{nombre}: error: {r.Error}");
            return new Salida(Resultado.Fallo, r.Estado is null);
        }
        var remoto = r.Bytes!;
        if (remoto.Length == 0)
        {
            // Nunca se pisa un archivo con uno vacío: una respuesta vacía es un fallo, no un contenido
            Registro.Error($"{nombre}: error: la respuesta llegó vacía");
            return new Salida(Resultado.Fallo, false);
        }

        byte[]? local = null;
        if (File.Exists(ruta))
        {
            try
            {
                local = await File.ReadAllBytesAsync(ruta, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Registro.Error($"{nombre}: error al leer el archivo local: {ex.Message}");
                return new Salida(Resultado.Fallo, false);
            }
        }

        // El CSV local es del usuario (contraseña, defecto): se fusiona, no se sobrescribe
        if (nombre == ArchivosGrupo.Csv && local is not null)
        {
            var copiaRepo = ruta + ".repo";
            try
            {
                await File.WriteAllBytesAsync(copiaRepo, remoto, ct);
                var fusion = Favoritos.FusionarArchivos(copiaRepo, ruta);
                RegistrarFusion(fusion);
                if (fusion is { HayCambios: false })
                {
                    Registro.Info($"{nombre}: sin cambios");
                    return new Salida(Resultado.SinCambios, false);
                }
            }
            finally
            {
                try { File.Delete(copiaRepo); } catch { }
            }
            Registro.Info($"{nombre}: actualizado (fusionado)");
            return new Salida(Resultado.Actualizado, false);
        }

        var hashRemoto = ArchivosGrupo.Sha256(remoto);
        var hashLocal = local is null ? null : ArchivosGrupo.Sha256(local);
        _vistos.TryGetValue(nombre, out var hashVisto);
        var decision = ArchivosGrupo.Decidir(archivo, hashLocal, hashRemoto, hashVisto);

        switch (decision)
        {
            case DecisionArchivo.SinCambios:
                Registro.Info($"{nombre}: sin cambios");
                if (!archivo.Obligatorio) Recordar(nombre, hashRemoto);
                return new Salida(Resultado.SinCambios, false);

            case DecisionArchivo.TomarComoBase:
                Registro.Info($"{nombre}: sin cambios (opcional con cambios propios; se toma el del repositorio de hoy como punto de partida, no se pregunta)");
                Recordar(nombre, hashRemoto);
                return new Salida(Resultado.SinCambios, false);

            case DecisionArchivo.Preguntar:
            {
                Registro.Info($"{nombre}: opcional que ya existe y el repositorio cambió: se pregunta");
                var respuesta = await _ui.ElegirAsync(
                    $"{nombre} es opcional y ya existe en tu equipo. ¿Quieres actualizarlo con la versión más reciente?",
                    false, "Sí", "No");
                _ui.Estado("Comprobando radios y frecuencias...");
                // Sí o No, no se vuelve a preguntar por este mismo contenido del repositorio
                Recordar(nombre, hashRemoto);
                if (respuesta != 0)
                {
                    Registro.Info($"{nombre}: rechazado por el usuario");
                    return new Salida(Resultado.Rechazado, false);
                }
                break;
            }

            case DecisionArchivo.Instalar:
                Registro.Info(archivo.Obligatorio ? $"{nombre}: no existe en local, se instala" : $"{nombre}: opcional que no existe en local, se instala");
                if (!archivo.Obligatorio) Recordar(nombre, hashRemoto);
                break;

            case DecisionArchivo.Sustituir:
                Registro.Info($"{nombre}: el contenido difiere del repositorio, se sustituye");
                break;
        }

        try
        {
            EscribirAtomico(ruta, remoto);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Registro.Error($"{nombre}: error al guardar: {ex.Message}");
            return new Salida(Resultado.Fallo, false);
        }
        Registro.Info($"{nombre}: actualizado");
        return new Salida(Resultado.Actualizado, false);
    }

    private static void EscribirAtomico(string ruta, byte[] contenido)
    {
        var parcial = ruta + ".part";
        try
        {
            File.WriteAllBytes(parcial, contenido);
            File.Move(parcial, ruta, overwrite: true);
        }
        catch
        {
            try { File.Delete(parcial); } catch { }
            throw;
        }
    }

    private static void RegistrarFusion(ResultadoFusion? fusion)
    {
        if (fusion is null) { Registro.Info("Favoritos: no había archivo local, se copia el del repositorio"); return; }
        if (!fusion.HayCambios) { Registro.Info("Favoritos: sin cambios (ya están todos los del repositorio)"); return; }
        // Solo nombres y recuentos: nunca la columna 4
        if (fusion.Anadidos.Count > 0) Registro.Info($"Favoritos añadidos: {string.Join(", ", fusion.Anadidos)}");
        if (fusion.Renombrados.Count > 0) Registro.Info($"Favoritos renombrados: {string.Join(", ", fusion.Renombrados)}");
    }

    // === Memoria de los opcionales ===

    private string RutaVistos => Path.Combine(_cliente, HashesVistos.NombreArchivo);

    private void CargarVistos()
    {
        _vistos = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        _vistosCambiaron = false;
        if (!File.Exists(RutaVistos)) return;
        try
        {
            _vistos = HashesVistos.Leer(File.ReadAllText(RutaVistos));
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo leer {HashesVistos.NombreArchivo}, se empieza de cero: {ex.Message}");
        }
    }

    private void Recordar(string nombre, string hash)
    {
        if (_vistos.TryGetValue(nombre, out var actual) && string.Equals(actual, hash, StringComparison.OrdinalIgnoreCase)) return;
        _vistos[nombre] = hash;
        _vistosCambiaron = true;
    }

    private void GuardarVistos()
    {
        if (!_vistosCambiaron) return;
        try
        {
            EscribirAtomico(RutaVistos, new System.Text.UTF8Encoding(false).GetBytes(HashesVistos.Escribir(_vistos)));
            _vistosCambiaron = false;
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo guardar {HashesVistos.NombreArchivo}: {ex.Message}");
        }
    }
}
