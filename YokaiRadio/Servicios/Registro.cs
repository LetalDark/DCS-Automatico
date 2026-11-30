using System.IO;
using System.Text;

namespace YokaiRadio.Servicios;

/// <summary>
/// launcher-log.txt junto al .exe: lo que el ps1 sacaba como [DEBUG]. Se rota al arrancar si pasa de 512 KB
/// (el anterior queda como launcher-log.old.txt). Nunca se escribe una contrasena: este registro solo recibe
/// textos que el propio launcher compone y la contrasena EAM (entrega 1c) no pasa por aqui.
/// </summary>
public static class Registro
{
    private const long MaxBytes = 512 * 1024;
    private static readonly object Cerrojo = new();
    private static string? _ruta;

    public static string? Ruta => _ruta;

    public static void Iniciar(string carpeta)
    {
        try
        {
            Directory.CreateDirectory(carpeta);
            var ruta = Path.Combine(carpeta, "launcher-log.txt");
            if (File.Exists(ruta) && new FileInfo(ruta).Length > MaxBytes)
            {
                var vieja = Path.Combine(carpeta, "launcher-log.old.txt");
                File.Move(ruta, vieja, overwrite: true);
            }
            _ruta = ruta;
        }
        catch
        {
            _ruta = null; // sin registro antes que reventar el arranque
        }
    }

    public static void Info(string texto) => Escribir("INFO", texto);
    public static void Aviso(string texto) => Escribir("AVISO", texto);
    public static void Error(string texto) => Escribir("ERROR", texto);

    private static void Escribir(string nivel, string texto)
    {
        if (_ruta is null) return;
        try
        {
            lock (Cerrojo)
                File.AppendAllText(_ruta, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{nivel}] {texto}{Environment.NewLine}", Encoding.UTF8);
        }
        catch
        {
            // el registro nunca debe tumbar el launcher
        }
    }
}
