using System.Runtime.InteropServices;

namespace YokaiRadio.Servicios;

/// <summary>Ventanas de nivel superior de un proceso (solo lectura salvo <see cref="TraerAlFrente"/>). Sin simular ratón ni teclado.</summary>
public static class Ventanas
{
    public sealed record DeProceso(int Total, int Visibles, bool Colgada, long Principal);

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool IsHungAppWindow(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern IntPtr GetWindow(IntPtr hwnd, uint cmd);
    [DllImport("user32.dll")] private static extern bool ShowWindow(IntPtr hwnd, int cmd);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hwnd);

    private const uint GW_OWNER = 4;
    private const int SW_RESTORE = 9;

    /// <summary>
    /// Cuenta las ventanas del proceso (todas y visibles; IsWindowVisible: una minimizada sigue siendo visible) y si alguna
    /// visible no atiende mensajes (IsHungAppWindow, sin esperar). Principal = la visible de más arriba que no es hija de otra.
    /// </summary>
    public static DeProceso De(int pid)
    {
        int total = 0, visibles = 0;
        var colgada = false;
        IntPtr sinDueno = IntPtr.Zero, primera = IntPtr.Zero;
        EnumWindows((h, _) =>
        {
            GetWindowThreadProcessId(h, out var p);
            if (p != (uint)pid) return true;
            total++;
            if (!IsWindowVisible(h)) return true;
            visibles++;
            if (IsHungAppWindow(h)) colgada = true;
            if (primera == IntPtr.Zero) primera = h;
            if (sinDueno == IntPtr.Zero && GetWindow(h, GW_OWNER) == IntPtr.Zero) sinDueno = h;
            return true;
        }, IntPtr.Zero);
        var principal = sinDueno != IntPtr.Zero ? sinDueno : primera;
        return new DeProceso(total, visibles, colgada, principal.ToInt64());
    }

    /// <summary>Restaura (si está minimizada) y pone delante la ventana. False si Windows no lo permite.</summary>
    public static bool TraerAlFrente(long ventana)
    {
        var h = new IntPtr(ventana);
        if (h == IntPtr.Zero) return false;
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        return SetForegroundWindow(h);
    }
}
