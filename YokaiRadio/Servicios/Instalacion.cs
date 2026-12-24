using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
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
    private const string PrefijoPaquete = "SC-Radio-paquete-";
    /// <summary>
    /// Donde se extrae y comprueba un paquete ligero antes de tocar la instalación (mismo disco: copiar es renombrar). Una por
    /// proceso: dos launchers a la vez no se pisan.
    /// </summary>
    public string CarpetaPaquete => Path.Combine(CarpetaTemp, PrefijoPaquete + Environment.ProcessId);

    private static string Ruta(string carpeta, ArchivoPaquete a) => Path.Combine(carpeta, a.Ruta.Replace('/', Path.DirectorySeparatorChar));

    private static bool Coincide(string ruta, ArchivoPaquete a)
    {
        var info = new FileInfo(ruta);
        if (!info.Exists || info.Length != a.Tamano) return false;
        using var f = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return string.Equals(Convert.ToHexString(SHA256.HashData(f)), a.Sha256, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Los archivos de la lista que faltan o difieren (tamaño o SHA-256) en lo instalado. Solo lee. Uno ilegible cuenta como distinto.</summary>
    public IReadOnlyList<ArchivoPaquete> Distintos(IReadOnlyList<ArchivoPaquete> lista, CancellationToken ct)
    {
        var distintos = new List<ArchivoPaquete>();
        foreach (var a in lista)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (!Coincide(Ruta(Raiz, a), a)) distintos.Add(a);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Registro.Aviso($"No se pudo leer {a.Ruta}: {ex.Message}");
                distintos.Add(a);
            }
        }
        return distintos;
    }

    /// <summary>
    /// Extrae de un paquete ligero los archivos pedidos a <see cref="CarpetaPaquete"/> y comprueba tamaño y SHA-256 de cada uno.
    /// <see cref="InvalidDataException"/> si el ZIP está mal (roto, falta alguno o no coincide); otra excepción es un fallo de este PC.
    /// Los nombres de destino salen de la lista (ya validada), nunca del ZIP.
    /// </summary>
    public void Preparar(string zip, IReadOnlyList<ArchivoPaquete> archivos, CancellationToken ct)
    {
        BorrarPaquete();
        using var abierto = ZipFile.OpenRead(zip);
        var entradas = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in abierto.Entries) entradas[e.FullName.Replace('\\', '/')] = e;

        foreach (var a in archivos)
        {
            ct.ThrowIfCancellationRequested();
            if (!entradas.TryGetValue(a.Ruta, out var entrada))
                throw new InvalidDataException($"el paquete no trae {a.Ruta}");
            if (entrada.Length != a.Tamano)
                throw new InvalidDataException($"{a.Ruta} no tiene el tamaño esperado");
            var destino = Ruta(CarpetaPaquete, a);
            Directory.CreateDirectory(Path.GetDirectoryName(destino)!);
            entrada.ExtractToFile(destino, overwrite: true);
            if (!File.Exists(destino)) // p. ej. un antivirus: no es culpa del paquete
                throw new IOException($"{a.Ruta} ha desaparecido al extraerlo");
            if (!Coincide(destino, a))
                throw new InvalidDataException($"{a.Ruta} no coincide con su SHA-256");
        }
        Registro.Info($"Paquete comprobado: {archivos.Count} archivos");
    }

    /// <summary>
    /// Pone sobre la instalación lo preparado con <see cref="Preparar"/>, con SR-ClientRadio.exe el último: si se corta a medias, la
    /// versión instalada sigue siendo la vieja y se reintenta. Solo toca los archivos de la lista.
    /// </summary>
    public void Copiar(IReadOnlyList<ArchivoPaquete> archivos)
    {
        foreach (var a in archivos.OrderBy(a => a.EsExe))
        {
            var destino = Ruta(Raiz, a);
            Directory.CreateDirectory(Path.GetDirectoryName(destino)!);
            File.Move(Ruta(CarpetaPaquete, a), destino, overwrite: true);
        }
        Registro.Info($"Copiados {archivos.Count} archivos");
    }

    public void BorrarPaquete() => BorrarCarpeta(CarpetaPaquete);

    /// <summary>Borra las carpetas de paquete que dejaron launchers que ya no están en marcha. Nunca lanza.</summary>
    public void BorrarPaquetesHuerfanos()
    {
        try
        {
            if (!Directory.Exists(CarpetaTemp)) return;
            foreach (var carpeta in Directory.GetDirectories(CarpetaTemp, PrefijoPaquete + "*"))
                if (int.TryParse(Path.GetFileName(carpeta).AsSpan(PrefijoPaquete.Length), out var pid) && !ExisteProceso(pid))
                    BorrarCarpeta(carpeta);
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudieron limpiar las carpetas de paquetes anteriores: {ex.Message}");
        }
    }

    private static bool ExisteProceso(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void BorrarCarpeta(string carpeta)
    {
        try
        {
            if (Directory.Exists(carpeta)) Directory.Delete(carpeta, recursive: true);
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo borrar {carpeta}: {ex.Message}");
        }
    }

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

    /// <summary>Si hay algún proceso con ese nombre (sin .exe). Solo mira.</summary>
    public static bool HayProceso(string nombre)
    {
        var procesos = Process.GetProcessesByName(nombre);
        foreach (var p in procesos) p.Dispose();
        return procesos.Length > 0;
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
        ExtraerConElExeAlFinal(zip);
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

    /// <summary>
    /// Como <c>ZipFile.ExtractToDirectory</c> sobrescribiendo, pero con SR-ClientRadio.exe el último: si se corta a medias, la
    /// versión instalada sigue siendo la vieja y se vuelve a ofrecer la actualización. Una ruta que salga de la raíz no se admite.
    /// </summary>
    private void ExtraerConElExeAlFinal(string zip)
    {
        var raiz = Path.GetFullPath(Raiz);
        if (!Path.EndsInDirectorySeparator(raiz)) raiz += Path.DirectorySeparatorChar;
        var exe = Path.GetFullPath(ExeCliente);

        using var abierto = ZipFile.OpenRead(zip);
        var entradas = abierto.Entries.Select(e => (Entrada: e, Destino: Path.GetFullPath(Path.Combine(raiz, e.FullName)))).ToList();
        if (entradas.Any(e => !e.Destino.StartsWith(raiz, StringComparison.OrdinalIgnoreCase)))
            throw new IOException("el ZIP trae una ruta fuera de la carpeta de instalación");

        foreach (var (entrada, destino) in entradas.OrderBy(e => string.Equals(e.Destino, exe, StringComparison.OrdinalIgnoreCase)))
        {
            if (Path.EndsInDirectorySeparator(destino)) // entrada de carpeta
            {
                Directory.CreateDirectory(destino);
                continue;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(destino)!);
            entrada.ExtractToFile(destino, overwrite: true);
        }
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

    /// <summary>Borra de temp los ZIP de SC-Radio (completo y ligeros) y los trozos a medias (ya instalado, no hace falta guardarlos).</summary>
    public void BorrarZips()
    {
        if (!Directory.Exists(CarpetaTemp)) return;
        var patrones = new[] { "DCS-SimpleRadioStandalone-*.zip", "SC-Radio-Client-*.zip", "SC-Radio-Exe-*.zip", "SC-Radio-*.zip.part" };
        foreach (var zip in patrones.SelectMany(p => Directory.GetFiles(CarpetaTemp, p)))
        {
            Registro.Info($"Borrando ZIP ya instalado/antiguo: {Path.GetFileName(zip)}");
            try { File.Delete(zip); } catch (Exception ex) { Registro.Aviso($"No se pudo borrar {zip}: {ex.Message}"); }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "DeleteFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BorrarArchivoW(string ruta);
}
