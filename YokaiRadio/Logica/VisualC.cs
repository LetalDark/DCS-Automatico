using System.Security.Cryptography.X509Certificates;

namespace YokaiRadio.Logica;

/// <summary>
/// Runtime de Visual C++ x64 que cargan las DLL nativas de SC-Radio (opus.dll y WebRtcVad.dll; el resto lo lleva dentro o usa solo
/// el de Windows). Se mira la versión de las DLL en System32, que es lo que de verdad carga la radio (el registro puede decir que
/// está instalado y faltar un archivo).
/// </summary>
public static class VisualC
{
    /// <summary>El mismo instalador que usa el fork en publish.ps1.</summary>
    public const string Url = "https://aka.ms/vs/18/release/vc_redist.x64.exe";
    public const string Instalador = "VC_redist.x64.exe";
    public const string Argumentos = "/install /quiet /norestart";
    /// <summary>Con Visual C++ ya registrado, instalar no repone una DLL borrada o dañada: hay que reparar.</summary>
    public const string Reparar = "/repair /quiet /norestart";

    /// <summary>
    /// El runtime no puede ser más viejo que el compilador de las DLL: hoy opus.dll, 14.41. Si el fork trae DLL compiladas con uno
    /// más nuevo, subirlo aquí.
    /// </summary>
    public static readonly Version Minima = new(14, 41);
    /// <summary>En Client\: el último mínimo ya ofrecido a un PC con todas las DLL pero anteriores.</summary>
    public const string Recuerdo = "visual-cpp-ofrecido.txt";

    public static readonly IReadOnlyList<string> Dlls = new[] { "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll" };

    /// <summary>Las DLL que faltan o son más viejas que <see cref="Minima"/>. <paramref name="version"/>: null = no está.</summary>
    public static IReadOnlyList<string> Faltan(Func<string, Version?> version) =>
        Dlls.Where(dll => version(dll) is not { } v || v < Minima).ToList();

    /// <summary>Códigos de salida del instalador que dicen que hay que reiniciar el PC (3010 = pendiente, 1641 = iniciado).</summary>
    public static bool PideReinicio(int codigo) => codigo is 3010 or 1641;

    /// <summary>0, o 1638 = ya hay uno más nuevo.</summary>
    public static bool Termino(int codigo) => codigo is 0 or 1638;

    /// <summary>El usuario dijo que no dentro del instalador (también como HRESULT).</summary>
    public static bool Cancelado(int codigo) => codigo is 1602 or unchecked((int)0x80070642);

    /// <summary>
    /// El firmante es Microsoft: la organización del certificado, exacta (no vale que solo aparezca la palabra). El nombre no se mira:
    /// Microsoft firma con varios (el instalador, "Microsoft Corporation"; dotnet.exe, ".NET").
    /// </summary>
    public static bool EsSujetoDeMicrosoft(X500DistinguishedName sujeto) =>
        sujeto.EnumerateRelativeDistinguishedNames().Any(parte => !parte.HasMultipleElements
            && parte.GetSingleElementType().Value == "2.5.4.10" && parte.GetSingleElementValue() == "Microsoft Corporation");
}
