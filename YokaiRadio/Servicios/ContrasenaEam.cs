using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace YokaiRadio.Servicios;

/// <summary>
/// eam-password.dat: la contraseña EAM cifrada con DPAPI de usuario (solo ese usuario de Windows en ese PC puede leerla).
/// Mismo formato que ConvertFrom-SecureString sin clave de Windows PowerShell 5.1: el blob de DPAPI (sin entropía) del texto
/// en UTF-16LE, en hexadecimal minúscula y con salto de línea al final. Así el ps1 y el exe leen el mismo archivo.
/// La contraseña nunca se registra ni se devuelve en mensajes de error.
/// </summary>
public static class ContrasenaEam
{
    public const string NombreArchivo = "eam-password.dat";

    /// <summary>
    /// Get-SavedEAMPassword: null si no hay archivo; null (y se borra el archivo) si no se puede leer o descifrar
    /// (otro usuario u otro PC). `problema` lleva el motivo sin datos sensibles.
    /// </summary>
    public static string? Leer(string archivo, out string? problema)
    {
        problema = null;
        if (!File.Exists(archivo)) return null;
        try
        {
            var hex = File.ReadAllText(archivo).Trim();
            var texto = Desproteger(DeHex(hex));
            return texto;
        }
        catch (Exception ex)
        {
            problema = $"No se pudo leer {Path.GetFileName(archivo)} ({ex.GetType().Name}; ¿otro usuario o PC?)";
            Borrar(archivo);
            return null;
        }
    }

    /// <summary>Equivale a `$sec | ConvertFrom-SecureString | Set-Content $File -Force`.</summary>
    public static void Guardar(string archivo, string contrasena) =>
        File.WriteAllText(archivo, AHex(Proteger(contrasena)) + "\r\n", Encoding.ASCII);

    public static void Borrar(string archivo)
    {
        try { File.Delete(archivo); } catch { /* como Remove-Item -ErrorAction SilentlyContinue */ }
    }

    public static byte[] Proteger(string texto)
    {
        var bytes = Encoding.Unicode.GetBytes(texto);
        try { return ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static string Desproteger(byte[] blob)
    {
        var bytes = ProtectedData.Unprotect(blob, null, DataProtectionScope.CurrentUser);
        try { return Encoding.Unicode.GetString(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static string AHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    public static byte[] DeHex(string hex) => Convert.FromHexString(hex);
}
