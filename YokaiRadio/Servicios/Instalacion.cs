using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

public sealed record InstalacionActual(bool Instalada, string? Version, string? Ruta);

/// <summary>Instalacion de SC-Radio en AppData (sin admin): rutas, version instalada, procesos, extraer, desbloquear, limpiar.</summary>
public sealed class Instalacion
{
    public const string NombreMutexRadio = "DCS-SimpleRadioStandalone";
    private static readonly string[] ProcesosSrs = { "SR-ClientRadio", "SRS-Server" };
    private static readonly string[] CarpetasServer = { "Server", "ServerCommandLine-Linux", "ServerCommandLine-Windows" };

    /// <summary>Carpeta que contiene Client\ y temp\ (%LOCALAPPDATA%\DCS-SimpleRadio-Standalone, o la de prueba).</summary>
    public string Raiz { get; }
    public string Cliente => Path.Combine(Raiz, "Client");
    public string ExeCliente => Path.Combine(Cliente, "SR-ClientRadio.exe");
    public string CarpetaTemp => Path.Combine(Raiz, "temp");

    public Instalacion(string? raizDePrueba)
    {
        Raiz = string.IsNullOrWhiteSpace(raizDePrueba)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DCS-SimpleRadio-Standalone")
            : raizDePrueba;
    }

    /// <summary>Equivale a Get-SRSInstalled: version = ProductVersion del exe.</summary>
    public InstalacionActual Leer()
    {
        var ruta = ExeCliente;
        Registro.Info($"Ruta que se está revisando: {ruta}");
        if (!File.Exists(ruta))
        {
            Registro.Info("SR-ClientRadio.exe no encontrado");
            return new InstalacionActual(false, null, null);
        }
        var version = FileVersionInfo.GetVersionInfo(ruta).ProductVersion;
        Registro.Info($"Versión detectada: {version}");
        return new InstalacionActual(true, version, ruta);
    }

    /// <summary>Equivale a Test-SRSClientRunning, pero dice también cómo está cada SR-ClientRadio (PID, inicio, ventanas). No escribe en el log (se llama varias veces seguidas).</summary>
    public static IReadOnlyList<InfoCliente> ClientesAbiertos()
    {
        var procesos = Process.GetProcessesByName("SR-ClientRadio");
        try
        {
            var lista = new List<InfoCliente>();
            foreach (var p in procesos)
            {
                DateTime? inicio = null;
                try { inicio = p.StartTime; } catch { /* proceso elevado o ya salido: sin hora */ }
                var v = Ventanas.De(p.Id);
                var info = new InfoCliente(p.Id, inicio, v.Total, v.Visibles, !v.Colgada, v.Principal);
                lista.Add(info);
            }
            return lista;
        }
        finally
        {
            foreach (var p in procesos) p.Dispose();
        }
    }

    /// <summary>
    /// Mutex de instancia única del cliente (App.xaml.cs del fork: <c>new Mutex(true, "DCS-SimpleRadioStandalone")</c>, en el constructor de App,
    /// antes de conectar y también con <c>-ocultoHastaConectar</c>). Una radio retenida antes de arrancar no lo ha creado. Solo se abre para mirar, no se toma.
    /// No dice de qué proceso es. Si existe pero no se puede abrir (radio elevada), cuenta como que existe.
    /// </summary>
    public static bool HayMutexRadio()
    {
        try
        {
            if (!Mutex.TryOpenExisting(NombreMutexRadio, out var m)) return false;
            m.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo mirar el mutex de SC-Radio: {ex.Message}");
            return false;
        }
    }

    /// <summary>Equivale a Stop-SRSProcesses: cierra SR-ClientRadio y SRS-Server; false si alguno sigue vivo.</summary>
    public static Task<bool> CerrarProcesosAsync(CancellationToken ct) => CerrarProcesosAsync(ct, ProcesosSrs);

    /// <summary>Cierra solo los procesos con esos nombres (sin .exe); false si alguno sigue vivo o no se pudo cerrar (acceso denegado...).</summary>
    public static async Task<bool> CerrarProcesosAsync(CancellationToken ct, string[] nombres)
    {
        var todosCerrados = true;
        foreach (var nombre in nombres)
        {
            var corriendo = Process.GetProcessesByName(nombre);
            if (corriendo.Length == 0)
            {
                Registro.Info($"{nombre}.exe no estaba en ejecución");
                continue;
            }
            Registro.Aviso($"Detectado {nombre}.exe en ejecución, se cierra");
            try
            {
                foreach (var p in corriendo) p.Kill();
                await Task.Delay(1500, ct).ConfigureAwait(false);
                var siguen = Process.GetProcessesByName(nombre);
                if (siguen.Length > 0)
                {
                    Registro.Aviso($"{nombre}.exe sigue vivo después de cerrarlo");
                    todosCerrados = false;
                    foreach (var p in siguen) p.Dispose();
                }
                else
                {
                    Registro.Info($"{nombre}.exe cerrado correctamente");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Registro.Error($"No se pudo cerrar {nombre}.exe: {ex.Message}");
                todosCerrados = false;
            }
            finally
            {
                foreach (var p in corriendo) p.Dispose();
            }
        }
        return todosCerrados;
    }

    /// <summary>Equivale a Expand-Archive -Force sobre la raiz y borra las carpetas Server.</summary>
    public void Extraer(string zip)
    {
        Directory.CreateDirectory(Raiz);
        Registro.Info($"Extrayendo {zip} en {Raiz}");
        ZipFile.ExtractToDirectory(zip, Raiz, overwriteFiles: true);
        foreach (var carpeta in CarpetasServer)
        {
            var completa = Path.Combine(Raiz, carpeta);
            if (Directory.Exists(completa))
            {
                Registro.Info($"Borrando carpeta no deseada: {carpeta}");
                Directory.Delete(completa, recursive: true);
            }
        }
        Registro.Info("Extracción completada");
    }

    /// <summary>Equivale a Fix-SRSInstallation (Unblock-File en todo): quita la marca "descargado de internet" (Zone.Identifier).</summary>
    public void Desbloquear()
    {
        if (!Directory.Exists(Raiz))
        {
            Registro.Info("No hay archivos que desbloquear aún");
            return;
        }
        var cuantos = 0;
        var opciones = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        foreach (var archivo in Directory.EnumerateFiles(Raiz, "*", opciones))
        {
            if (BorrarArchivoW(archivo + ":Zone.Identifier")) cuantos++;
        }
        Registro.Info($"Unblock-File completado ({cuantos} archivos tenían la marca)");
    }

    /// <summary>Borra los DCS-SimpleRadioStandalone-*.zip de temp (ya instalado, no hace falta guardarlos).</summary>
    public void BorrarZips()
    {
        if (!Directory.Exists(CarpetaTemp)) return;
        foreach (var zip in Directory.EnumerateFiles(CarpetaTemp, "DCS-SimpleRadioStandalone-*.zip"))
        {
            Registro.Info($"Borrando ZIP ya instalado/antiguo: {Path.GetFileName(zip)}");
            try { File.Delete(zip); } catch (Exception ex) { Registro.Aviso($"No se pudo borrar {zip}: {ex.Message}"); }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "DeleteFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BorrarArchivoW(string ruta);
}
