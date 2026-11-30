using System.Diagnostics;

namespace YokaiRadio.Servicios;

/// <summary>
/// El SC-Radio que lanzó este launcher (y solo ese: el flujo nuevo necesita saber si ha salido, con qué código, y cerrarlo si
/// se queda colgado sin mostrarse). Se guarda el proceso que devuelve Process.Start, nunca se busca por nombre.
/// </summary>
public interface IProceso : IDisposable
{
    bool HaSalido { get; }
    /// <summary>Código de salida, o null si sigue abierto.</summary>
    int? CodigoSalida { get; }
    /// <summary>Cierra a la fuerza este proceso (y sus hijos). No falla si ya ha salido.</summary>
    void Matar();
}

public sealed class ProcesoLanzado : IProceso
{
    private readonly Process _p;

    public ProcesoLanzado(Process p) => _p = p;

    public bool HaSalido
    {
        get
        {
            try { return _p.HasExited; }
            catch (InvalidOperationException) { return true; }
        }
    }

    public int? CodigoSalida
    {
        get
        {
            try { return _p.HasExited ? _p.ExitCode : null; }
            catch (InvalidOperationException) { return null; }
        }
    }

    public void Matar()
    {
        try { if (!_p.HasExited) _p.Kill(entireProcessTree: true); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
    }

    public void Dispose() => _p.Dispose();
}
