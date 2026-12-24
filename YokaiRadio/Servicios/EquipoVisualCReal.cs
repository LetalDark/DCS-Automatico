using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using YokaiRadio.Logica;

namespace YokaiRadio.Servicios;

/// <summary>El PC de verdad para <see cref="ComponenteVisualC"/>: DLL de System32, firma Authenticode y ejecutar como administrador.</summary>
public static class EquipoVisualCReal
{
    public static EquipoVisualC Crear() => new(VersionDll, EsDeMicrosoft, EjecutarAsync);

    internal static Version? VersionDll(string dll) => VersionDeArchivo(Path.Combine(Environment.SystemDirectory, dll));

    /// <summary>Null si no está o no tiene versión: una DLL vacía o dañada (0.0) cuenta como que falta.</summary>
    internal static Version? VersionDeArchivo(string ruta)
    {
        if (!File.Exists(ruta)) return null;
        var v = FileVersionInfo.GetVersionInfo(ruta);
        return v is { FileMajorPart: 0, FileMinorPart: 0 } ? null : new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart);
    }

    /// <summary>Firma incrustada que Windows da por buena (contenido intacto y cadena de confianza) y firmada por Microsoft.</summary>
    internal static bool EsDeMicrosoft(string ruta)
    {
        using var firmante = Firmante(ruta);
        return firmante is not null && VisualC.EsSujetoDeMicrosoft(firmante.SubjectName);
    }

    private static async Task<int?> EjecutarAsync(string ruta, string argumentos, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(ruta, argumentos) { UseShellExecute = true, Verb = "runas" };
        Process? proceso;
        try
        {
            // Start no vuelve hasta que se contesta al permiso de Windows: fuera del hilo de la ventana.
            proceso = await Task.Run(() => Process.Start(psi), CancellationToken.None);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) // ERROR_CANCELLED
        {
            return null;
        }
        if (proceso is null) throw new InvalidOperationException("no se pudo abrir el instalador");
        using (proceso)
        {
            await proceso.WaitForExitAsync(ct);
            return proceso.ExitCode;
        }
    }

    // === WinVerifyTrust ===

    [StructLayout(LayoutKind.Sequential)]
    private struct InfoArchivo
    {
        public int Tamano;
        [MarshalAs(UnmanagedType.LPWStr)] public string Ruta;
        public IntPtr Manejador;
        public IntPtr Sujeto;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DatosConfianza
    {
        public int Tamano;
        public IntPtr Politica;
        public IntPtr Sip;
        public uint Interfaz;
        public uint Revocacion;
        public uint Union;
        public IntPtr Archivo;
        public uint Accion;
        public IntPtr Estado;
        public IntPtr Url;
        public uint Opciones;
        public uint Contexto;
        public IntPtr Firma;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr ventana, [MarshalAs(UnmanagedType.LPStruct)] Guid accion, ref DatosConfianza datos);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr estado);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr datos, uint firmante, int contrafirma, uint indice);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr firmante, uint certificado);

    /// <summary>El certificado con el que Windows ha dado por buena la firma del archivo, o null si no la da por buena.</summary>
    private static X509Certificate2? Firmante(string ruta)
    {
        var accion = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var archivo = new InfoArchivo { Tamano = Marshal.SizeOf<InfoArchivo>(), Ruta = ruta };
        var puntero = Marshal.AllocHGlobal(archivo.Tamano);
        try
        {
            Marshal.StructureToPtr(archivo, puntero, false);
            var datos = new DatosConfianza
            {
                Tamano = Marshal.SizeOf<DatosConfianza>(),
                Interfaz = 2,       // WTD_UI_NONE
                Union = 1,          // WTD_CHOICE_FILE
                Archivo = puntero,
                Accion = 1,         // WTD_STATEACTION_VERIFY: deja el estado para leer el firmante
                Opciones = 0x10,    // WTD_REVOCATION_CHECK_NONE (sin depender de la red)
            };
            try
            {
                if (WinVerifyTrust(new IntPtr(-1), accion, ref datos) != 0) return null;
                var proveedor = WTHelperProvDataFromStateData(datos.Estado);
                if (proveedor == IntPtr.Zero) return null;
                var firmante = WTHelperGetProvSignerFromChain(proveedor, 0, 0, 0);
                if (firmante == IntPtr.Zero) return null;
                var certificado = WTHelperGetProvCertFromChain(firmante, 0);
                if (certificado == IntPtr.Zero) return null;
                // CRYPT_PROVIDER_CERT: DWORD cbStruct (alineado) y PCCERT_CONTEXT pCert. El constructor lo duplica.
                var contexto = Marshal.ReadIntPtr(certificado, IntPtr.Size);
                return contexto == IntPtr.Zero ? null : new X509Certificate2(contexto);
            }
            finally
            {
                datos.Accion = 2; // WTD_STATEACTION_CLOSE
                _ = WinVerifyTrust(new IntPtr(-1), accion, ref datos);
            }
        }
        finally
        {
            Marshal.DestroyStructure<InfoArchivo>(puntero);
            Marshal.FreeHGlobal(puntero);
        }
    }
}
