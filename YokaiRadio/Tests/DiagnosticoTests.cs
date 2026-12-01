using System.Diagnostics;
using System.Runtime.InteropServices;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Formato del diagnóstico de una radio que no se ve: funciones puras.</summary>
public class FormatoDiagnosticoTests
{
    private static readonly DateTime Inicio = new(2026, 12, 1, 10, 0, 0);

    [Fact]
    public void Limpiar_deja_una_sola_linea_sin_controles()
    {
        Assert.Equal("a b c", FormatoDiagnostico.Limpiar("a\r\n b\t\tc\0 "));
        Assert.Equal("", FormatoDiagnostico.Limpiar(null));
        Assert.Equal("", FormatoDiagnostico.Limpiar("  \r\n "));
    }

    [Fact]
    public void Limpiar_recorta_con_puntos_suspensivos()
    {
        var t = FormatoDiagnostico.Limpiar(new string('x', 50), 10);
        Assert.Equal(new string('x', 10) + "…", t);
    }

    [Theory]
    [InlineData("SRS_EAM_PASSWORD=SECRETO", "SECRETO")]
    [InlineData("password: \"mi clave larga\"", "clave larga")]
    [InlineData("contraseña=SECRETO", "SECRETO")]
    [InlineData("PASS=SECRETO", "SECRETO")]
    public void Limpiar_tapa_lo_que_parece_una_contrasena(string entrada, string secreto)
    {
        var t = FormatoDiagnostico.Limpiar(entrada);
        Assert.DoesNotContain(secreto, t);
        Assert.Contains("***", t);
    }

    [Fact]
    public void Linea_une_los_campos_y_omite_los_vacios()
    {
        var t = FormatoDiagnostico.Linea(9672, new[] { ("hilos", "1 hilo"), ("vacío", " "), ("cpu", "0.00 s") });
        Assert.Equal("Diagnóstico de la SR-ClientRadio PID 9672: hilos 1 hilo; cpu 0.00 s", t);
    }

    [Fact]
    public void Linea_nunca_lleva_saltos_ni_la_contrasena()
    {
        var t = FormatoDiagnostico.Linea(1, new[] { ("orden", "SR-ClientRadio.exe -eam\r\nSRS_EAM_PASSWORD=SECRETO") });
        Assert.DoesNotContain("SECRETO", t);
        Assert.DoesNotContain('\n', t);
        Assert.DoesNotContain('\r', t);
    }

    [Fact]
    public void Hilos_agrupa_por_estado_y_motivo()
    {
        var t = FormatoDiagnostico.Hilos(new (string, string?)[] { ("Wait", "Suspended"), ("Wait", "Suspended"), ("Running", null), ("Wait", "UserRequest") });
        Assert.Equal("4 hilos (2 Wait:Suspended, 1 Running, 1 Wait:UserRequest)", t);
    }

    [Fact]
    public void Hilos_uno_solo_y_ninguno()
    {
        Assert.Equal("1 hilo (1 Wait:Suspended)", FormatoDiagnostico.Hilos(new (string, string?)[] { ("Wait", "Suspended") }));
        Assert.Equal("0 hilos", FormatoDiagnostico.Hilos(Array.Empty<(string, string?)>()));
    }

    [Fact]
    public void Cpu_con_punto_decimal_aunque_la_cultura_use_coma()
    {
        var antes = Thread.CurrentThread.CurrentCulture;
        try
        {
            Thread.CurrentThread.CurrentCulture = new System.Globalization.CultureInfo("es-ES");
            Assert.Equal("1.50 s", FormatoDiagnostico.Cpu(TimeSpan.FromSeconds(1.5)));
        }
        finally { Thread.CurrentThread.CurrentCulture = antes; }
    }

    [Fact]
    public void Padre_normal_no_avisa()
    {
        var t = FormatoDiagnostico.Padre(100, "explorer.exe", Inicio.AddHours(-3), Inicio);
        Assert.Contains("PID 100 explorer.exe", t);
        Assert.DoesNotContain("NUEVO", t);
    }

    [Fact]
    public void Padre_mas_nuevo_que_el_hijo_avisa_de_pid_reutilizado()
    {
        var t = FormatoDiagnostico.Padre(100, "chrome.exe", Inicio.AddHours(2), Inicio);
        Assert.Contains("MÁS NUEVO QUE EL HIJO", t);
        Assert.Contains("PID reutilizado", t);
    }

    [Fact]
    public void Padre_que_ya_no_existe_lo_dice()
    {
        Assert.Equal("PID 100 (ya no existe)", FormatoDiagnostico.Padre(100, null, null, Inicio));
    }

    [Fact]
    public void Padre_sin_horas_no_compara_ni_inventa()
    {
        Assert.False(FormatoDiagnostico.PadreMasNuevo(null, Inicio));
        Assert.False(FormatoDiagnostico.PadreMasNuevo(Inicio, null));
        Assert.Contains("inicio desconocido", FormatoDiagnostico.Padre(5, "x.exe", null, Inicio));
    }

    private static string L(string hora, string mensaje) => $"{hora} | Ciribob.Algo.Clase | {mensaje} ";

    [Fact]
    public void ClientLog_cuenta_las_lineas_desde_el_inicio_y_dice_la_ultima()
    {
        var lineas = new[]
        {
            L("2026-12-01 09:00:00.1234", "viejo"),
            L("2026-12-01 10:00:05.5000", "nuevo uno"),
            L("2026-12-01 10:00:06.5000", "nuevo dos"),
        };
        var t = FormatoDiagnostico.ClientLog(lineas, Inicio);
        Assert.Contains("última línea 2026-12-01 10:00:06", t);
        Assert.Contains("2 líneas desde el inicio del proceso", t);
    }

    [Fact]
    public void ClientLog_proceso_que_no_ha_escrito_nada_sale_con_cero()
    {
        var t = FormatoDiagnostico.ClientLog(new[] { L("2026-11-30 21:00:00.0000", "algo de ayer") }, Inicio);
        Assert.Contains("0 líneas desde el inicio del proceso", t);
    }

    [Fact]
    public void ClientLog_solo_deja_el_texto_de_las_lineas_de_SC_Radio()
    {
        var lineas = new[]
        {
            L("2026-12-01 10:00:01.0000", "Found Device ID:6f1d2b60 Razer BlackWidow"),
            L("2026-12-01 10:00:02.0000", "SC-Radio EAM: conectado como Fulano"),
            L("2026-12-01 10:00:03.0000", "SC-Radio: arranque oculto, conectado: se muestra SC-Radio"),
        };
        var t = FormatoDiagnostico.ClientLog(lineas, Inicio);
        Assert.Contains("SC-Radio EAM: conectado como Fulano", t);
        Assert.Contains("SC-Radio: arranque oculto", t);
        Assert.DoesNotContain("Razer", t);
        Assert.DoesNotContain("Device", t);
        Assert.Contains("3 líneas desde el inicio", t);
    }

    [Fact]
    public void ClientLog_solo_las_ultimas_tres_de_SC_Radio_y_las_anteriores_marcadas()
    {
        var lineas = new[]
        {
            L("2026-12-01 08:00:00.0000", "SC-Radio: A"),
            L("2026-12-01 08:00:01.0000", "SC-Radio: B"),
            L("2026-12-01 10:00:01.0000", "SC-Radio: C"),
            L("2026-12-01 10:00:02.0000", "SC-Radio: D"),
        };
        var t = FormatoDiagnostico.ClientLog(lineas, Inicio);
        Assert.DoesNotContain("SC-Radio: A", t);
        Assert.Contains("SC-Radio: B", t);
        Assert.Contains("(anterior al proceso)] SC-Radio: B", t);
        Assert.DoesNotContain("(anterior al proceso)] SC-Radio: C", t);
        Assert.Contains("SC-Radio: D", t);
    }

    [Fact]
    public void ClientLog_sin_lineas_legibles()
    {
        Assert.Equal("sin líneas con hora en la cola", FormatoDiagnostico.ClientLog(new[] { "basura", "", "x | y" }, Inicio));
        Assert.Equal("sin líneas con hora en la cola", FormatoDiagnostico.ClientLog(Array.Empty<string>(), Inicio));
    }

    [Fact]
    public void ClientLog_sin_hora_de_inicio_no_cuenta()
    {
        var t = FormatoDiagnostico.ClientLog(new[] { L("2026-12-01 10:00:01.0000", "SC-Radio: A") }, null);
        Assert.DoesNotContain("desde el inicio", t);
        Assert.DoesNotContain("anterior", t);
    }

    [Fact]
    public void Antivirus_uno_varios_o_ninguno()
    {
        Assert.Equal("Kaspersky", FormatoDiagnostico.Antivirus(new[] { "Kaspersky" }));
        Assert.Equal("Windows Defender + Otro", FormatoDiagnostico.Antivirus(new[] { "Windows Defender", "Otro" }));
        Assert.Contains("ninguno", FormatoDiagnostico.Antivirus(Array.Empty<string>()));
    }

    [Fact]
    public void Fallo_de_win32_y_de_acceso_sale_en_llano()
    {
        Assert.Contains("acceso denegado", FormatoDiagnostico.Fallo(new System.ComponentModel.Win32Exception(5)));
        Assert.Contains("acceso denegado", FormatoDiagnostico.Fallo(new UnauthorizedAccessException("x")));
        Assert.Contains("error 299", FormatoDiagnostico.Fallo(new System.ComponentModel.Win32Exception(299)));
        Assert.StartsWith("no disponible (", FormatoDiagnostico.Fallo(new IOException("boom")));
    }

    [Theory]
    [InlineData(0, "no")]
    [InlineData(1, "sí")]
    [InlineData(2, "sí")] // cualquier valor distinto de 0 es "elevado" (TOKEN_ELEVATION.TokenIsElevated)
    public void Elevacion_del_token_en_llano(int tokenIsElevated, string esperado) =>
        Assert.Equal(esperado, FormatoDiagnostico.Elevada(tokenIsElevated));

    [Fact]
    public void Describir_sin_ventanas_visibles_no_dice_responde()
    {
        var t = new InfoCliente(9672, Inicio, 0, 0, true, 0).Describir();
        Assert.Contains("sin ventanas visibles -> no se ve", t);
        Assert.DoesNotContain("responde", t);
        Assert.Contains("0 ventanas (0 visibles)", t);
    }

    [Fact]
    public void Describir_con_ventana_visible_sigue_diciendo_responde_o_no_responde()
    {
        Assert.Contains("responde -> se ve", new InfoCliente(1, Inicio, 2, 1, true, 5).Describir());
        var colgada = new InfoCliente(1, Inicio, 2, 1, false, 5).Describir();
        Assert.Contains("no responde -> no se ve", colgada);
    }

    [Fact]
    public void Describir_con_ventanas_ocultas_pero_ninguna_visible_tampoco_dice_responde()
    {
        var t = new InfoCliente(1, Inicio, 3, 0, true, 0).Describir();
        Assert.Contains("sin ventanas visibles", t);
        Assert.DoesNotContain("responde", t);
    }
}

/// <summary>El ejecutor: cada campo por su cuenta, con tope de tiempo, sin que un fallo estropee a los demás (campos simulados).</summary>
public class DiagnosticoProcesoCamposTests
{
    private static DiagnosticoProceso.Campo Ok(string nombre, string valor) => new(nombre, _ => valor);
    private static DiagnosticoProceso.Campo Falla(string nombre, Exception ex) => new(nombre, _ => throw ex);

    private static DiagnosticoProceso Con(IReadOnlyList<DiagnosticoProceso.Campo> campos, Func<int, string?>? ruta = null, TimeSpan? tope = null) =>
        new(campos, ruta ?? (_ => @"C:\x\SR-ClientRadio.exe"), @"C:\x", tope ?? TimeSpan.FromSeconds(5));

    [Fact]
    public async Task Una_linea_con_todos_los_campos_en_orden()
    {
        var linea = await Con(new[] { Ok("a", "1"), Ok("b", "2"), Ok("c", "3") }).DiagnosticarAsync(77, null, default);
        Assert.Equal("Diagnóstico de la SR-ClientRadio PID 77: a 1; b 2; c 3", linea);
    }

    [Theory]
    [MemberData(nameof(Fallos))]
    public async Task Un_campo_que_falla_no_afecta_a_los_demas(Exception ex, string esperado)
    {
        var linea = await Con(new[] { Ok("antes", "bien"), Falla("roto", ex), Ok("despues", "bien") }).DiagnosticarAsync(1, null, default);
        Assert.Contains("antes bien", linea);
        Assert.Contains("despues bien", linea);
        Assert.Contains("roto no disponible", linea);
        Assert.Contains(esperado, linea);
    }

    public static IEnumerable<object[]> Fallos() => new[]
    {
        new object[] { new System.ComponentModel.Win32Exception(5), "acceso denegado" },
        new object[] { new System.ComponentModel.Win32Exception(299), "error 299" },
        new object[] { new UnauthorizedAccessException("no"), "acceso denegado" },
        new object[] { new InvalidOperationException("proceso salido"), "proceso salido" },
        new object[] { new ArgumentException("pid"), "pid" },
        new object[] { new IOException("disco"), "IOException" },
        new object[] { new NullReferenceException(), "NullReferenceException" },
    };

    [Fact]
    public async Task Todos_los_campos_fallando_sigue_dando_una_linea()
    {
        var campos = Enumerable.Range(0, 8).Select(i => Falla($"c{i}", new InvalidOperationException("x"))).ToList();
        var linea = await Con(campos).DiagnosticarAsync(9, null, default);
        Assert.StartsWith("Diagnóstico de la SR-ClientRadio PID 9: c0 no disponible", linea);
        Assert.Equal(8, linea.Split("no disponible").Length - 1);
    }

    [Fact]
    public async Task Un_campo_que_no_contesta_sale_sin_respuesta_y_no_retrasa_mas_del_tope()
    {
        using var soltar = new ManualResetEventSlim();
        try
        {
            var campos = new[] { Ok("rapido", "1"), new DiagnosticoProceso.Campo("lento", _ => { soltar.Wait(); return "tarde"; }), Ok("otro", "2") };
            var reloj = Stopwatch.StartNew();
            var linea = await Con(campos, tope: TimeSpan.FromMilliseconds(300)).DiagnosticarAsync(1, null, default);
            reloj.Stop();
            Assert.Contains("rapido 1", linea);
            Assert.Contains("otro 2", linea);
            Assert.Contains("lento sin respuesta en 0.3 s", linea);
            Assert.DoesNotContain("tarde", linea);
            Assert.InRange(reloj.ElapsedMilliseconds, 250, 1500);
        }
        finally { soltar.Set(); }
    }

    [Fact]
    public async Task Varios_campos_lentos_el_tope_es_total_no_por_campo()
    {
        using var soltar = new ManualResetEventSlim();
        try
        {
            var campos = Enumerable.Range(0, 6).Select(i => new DiagnosticoProceso.Campo($"l{i}", _ => { soltar.Wait(); return "x"; })).ToList();
            var reloj = Stopwatch.StartNew();
            var linea = await Con(campos, tope: TimeSpan.FromMilliseconds(300)).DiagnosticarAsync(1, null, default);
            reloj.Stop();
            Assert.Equal(6, linea.Split("sin respuesta").Length - 1);
            Assert.InRange(reloj.ElapsedMilliseconds, 250, 1500);
        }
        finally { soltar.Set(); }
    }

    [Fact]
    public async Task Cancelar_devuelve_lo_que_haya_sin_lanzar()
    {
        using var soltar = new ManualResetEventSlim();
        using var cts = new CancellationTokenSource();
        try
        {
            var campos = new[] { Ok("a", "1"), new DiagnosticoProceso.Campo("lento", _ => { soltar.Wait(); return "x"; }) };
            var tarea = Con(campos).DiagnosticarAsync(1, null, cts.Token);
            cts.CancelAfter(150);
            var linea = await tarea;
            Assert.Contains("a 1", linea);
            Assert.Contains("lento sin respuesta", linea);
        }
        finally { soltar.Set(); }
    }

    [Fact]
    public async Task La_ruta_del_exe_se_pide_una_vez_y_si_falla_falla_para_todos_los_que_la_usan()
    {
        var llamadas = 0;
        var campos = new[]
        {
            new DiagnosticoProceso.Campo("exe", c => c.RutaExe ?? "-"),
            new DiagnosticoProceso.Campo("clientlog", c => c.RutaExe ?? "-"),
            Ok("hilos", "3"),
        };
        var linea = await Con(campos, ruta: _ => { Interlocked.Increment(ref llamadas); throw new System.ComponentModel.Win32Exception(5); }).DiagnosticarAsync(1, null, default);
        Assert.Equal(1, llamadas);
        Assert.Contains("exe no disponible (error 5, acceso denegado)", linea);
        Assert.Contains("clientlog no disponible (error 5, acceso denegado)", linea);
        Assert.Contains("hilos 3", linea);
    }

    [Fact]
    public async Task El_contexto_lleva_pid_inicio_y_carpeta_de_respaldo()
    {
        DiagnosticoProceso.Contexto? visto = null;
        var inicio = new DateTime(2026, 12, 1, 10, 0, 0);
        await Con(new[] { new DiagnosticoProceso.Campo("x", c => { visto = c; return "ok"; }) }).DiagnosticarAsync(42, inicio, default);
        Assert.Equal(42, visto!.Pid);
        Assert.Equal(inicio, visto.Inicio);
        Assert.Equal(@"C:\x", visto.CarpetaCliente);
    }

    [Fact]
    public async Task Un_campo_que_devuelve_la_contrasena_no_la_deja_en_la_linea()
    {
        var linea = await Con(new[] { Ok("orden", "SR-ClientRadio.exe SRS_EAM_PASSWORD=SECRETO") }).DiagnosticarAsync(1, null, default);
        Assert.DoesNotContain("SECRETO", linea);
    }
}

/// <summary>Lectura real de Windows (sin admin) sobre procesos que lanza la propia prueba y se cierran por PID.</summary>
public class DiagnosticoProcesoRealTests
{
    private const string Secreto = "SECRETO-DE-PRUEBA-NO-DEBE-SALIR";

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb; public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string? app, string cmd, IntPtr pa, IntPtr ta, bool heredar, uint banderas, IntPtr env, string? dir, ref StartupInfo si, out ProcessInformation pi);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] private static extern int NtSuspendProcess(IntPtr h);

    private const uint CREATE_SUSPENDED = 0x4;
    private const uint CREATE_NO_WINDOW = 0x08000000;

    /// <summary>
    /// Lo que debe decir el campo "elevación" de un hijo: lo mismo que este proceso (CreateProcess hereda el token). No se fija "no":
    /// el runner de GitHub va elevado ("sí") y un PC normal, no ("no"). La traducción de TokenIsElevated se prueba aparte, en llano.
    /// </summary>
    private static string ElevacionEsperada() => DiagnosticoProceso.Nativo.Elevacion(Environment.ProcessId);

    private static string Hostname => Path.Combine(Environment.SystemDirectory, "hostname.exe");

    /// <summary>Un proceso creado y retenido antes de su primera instrucción, como el de webo. Se cierra solo por su PID.</summary>
    private static int CrearSuspendido(string exe, string argumentos)
    {
        var si = new StartupInfo { cb = Marshal.SizeOf<StartupInfo>() };
        if (!CreateProcessW(exe, $"\"{exe}\" {argumentos}", IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_NO_WINDOW, IntPtr.Zero, null, ref si, out var pi))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return pi.dwProcessId;
    }

    private static void CerrarPid(int pid)
    {
        try { using var p = Process.GetProcessById(pid); p.Kill(); p.WaitForExit(3000); } catch { }
    }

    /// <summary>Espera (hasta 20 s) a que el proceso haya arrancado de verdad: ya tiene hilos y ha gastado algo de CPU. Un runner lento tarda más de lo que uno supondría.</summary>
    private static async Task EsperarArrancado(Process p)
    {
        for (var i = 0; i < 200; i++)
        {
            p.Refresh();
            if (p.Threads.Count > 3 && p.TotalProcessorTime > TimeSpan.FromMilliseconds(100)) return;
            await Task.Delay(100);
        }
    }

    private static Process LanzarDormilon(bool conSecreto)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            Arguments = "-NoProfile -NonInteractive -Command Start-Sleep -Seconds 60",
        };
        if (conSecreto) psi.Environment["SRS_EAM_PASSWORD"] = Secreto;
        return Process.Start(psi)!;
    }

    [Fact]
    public void Cada_campo_real_funciona_sobre_el_propio_proceso_de_pruebas()
    {
        var pid = Environment.ProcessId;
        Assert.Contains("hilos", DiagnosticoProceso.Nativo.Hilos(pid));
        Assert.EndsWith(" s", DiagnosticoProceso.Nativo.Cpu(pid));
        Assert.Contains("legibles", DiagnosticoProceso.Nativo.Modulos(pid));
        Assert.DoesNotContain("no legibles", DiagnosticoProceso.Nativo.Modulos(pid));
        Assert.True(File.Exists(DiagnosticoProceso.Nativo.RutaImagen(pid)));
        Assert.Contains("versión", DiagnosticoProceso.Nativo.Exe(DiagnosticoProceso.Nativo.RutaImagen(pid)));
        Assert.False(string.IsNullOrWhiteSpace(DiagnosticoProceso.Nativo.LineaDeComandos(pid)));
        Assert.Contains(DiagnosticoProceso.Nativo.Elevacion(pid), new[] { "sí", "no" });
        Assert.Contains("PID", DiagnosticoProceso.Nativo.Padre(pid, null));
    }

    [Fact]
    public async Task Proceso_que_no_existe_da_una_linea_con_cada_campo_fallado_sin_lanzar()
    {
        var linea = await DiagnosticoProceso.Real(null).DiagnosticarAsync(int.MaxValue - 5, null, default);
        Assert.StartsWith("Diagnóstico de la SR-ClientRadio PID 2147483642:", linea);
        foreach (var campo in new[] { "hilos", "cpu", "exe", "orden", "elevación" })
            Assert.Contains($"{campo} no disponible", linea);
    }

    [Fact]
    public async Task Proceso_creado_suspendido_se_distingue_de_uno_que_corre()
    {
        var suspendido = CrearSuspendido(Hostname, "");
        using var vivo = LanzarDormilon(false);
        try
        {
            await EsperarArrancado(vivo); // que el vivo haya arrancado del todo
            var d = DiagnosticoProceso.Real(null);
            var lSusp = await d.DiagnosticarAsync(suspendido, null, default);
            var lVivo = await d.DiagnosticarAsync(vivo.Id, null, default);

            Assert.Contains("1 hilo (1 Wait:Suspended)", lSusp);
            Assert.Contains("cpu 0.00 s", lSusp);
            Assert.Contains("módulos no legibles", lSusp);
            Assert.Contains("hostname.exe", lSusp);               // ruta del exe sacada sin admin
            Assert.DoesNotContain("Wait:Suspended", lVivo);
            Assert.Contains("módulos ", lVivo);
            Assert.DoesNotContain("módulos no legibles", lVivo);
            Assert.DoesNotContain("cpu 0.00 s", lVivo);
            // Los dos hijos heredan la elevación de este proceso: en local sin admin es "no", en el runner de GitHub (elevado) es "sí".
            Assert.Contains($"elevación {ElevacionEsperada()}", lSusp);
            Assert.Contains($"elevación {ElevacionEsperada()}", lVivo);
        }
        finally { CerrarPid(suspendido); CerrarPid(vivo.Id); }
    }

    [Fact]
    public async Task Proceso_que_corria_y_se_suspende_tiene_los_hilos_suspendidos_y_los_modulos_legibles()
    {
        using var p = LanzarDormilon(false);
        try
        {
            await EsperarArrancado(p);
            var h = p.SafeHandle.DangerousGetHandle();
            Assert.Equal(0, NtSuspendProcess(h));
            var linea = await DiagnosticoProceso.Real(null).DiagnosticarAsync(p.Id, null, default);
            Assert.Contains("Wait:Suspended", linea);
            Assert.DoesNotContain("módulos no legibles", linea);
            Assert.DoesNotContain("1 hilo (", linea); // varios hilos: no es el suspendido-al-crear
        }
        finally { CerrarPid(p.Id); }
    }

    [Fact]
    public async Task La_linea_de_comandos_sale_pero_el_entorno_nunca()
    {
        using var p = LanzarDormilon(conSecreto: true);
        try
        {
            await EsperarArrancado(p);
            var linea = await DiagnosticoProceso.Real(null).DiagnosticarAsync(p.Id, null, default);
            Assert.Contains("orden", linea);
            Assert.Contains("Start-Sleep", linea);
            Assert.DoesNotContain(Secreto, linea);
            Assert.DoesNotContain("SRS_EAM_PASSWORD", linea);
        }
        finally { CerrarPid(p.Id); }
    }

    [Fact]
    public async Task Padre_del_proceso_lanzado_es_este_proceso_de_pruebas()
    {
        using var p = LanzarDormilon(false);
        try
        {
            var t = DiagnosticoProceso.Nativo.Padre(p.Id, p.StartTime);
            Assert.Contains($"PID {Environment.ProcessId} ", t);
            Assert.DoesNotContain("NUEVO", t);
            await Task.CompletedTask;
        }
        finally { CerrarPid(p.Id); }
    }

    [Fact]
    public void Clientlog_se_lee_con_el_archivo_abierto_para_escribir_y_solo_la_cola()
    {
        var dir = Path.Combine(Path.GetTempPath(), "yokai-diag-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var ruta = Path.Combine(dir, "clientlog.txt");
            using var escritor = new FileStream(ruta, FileMode.Create, FileAccess.Write, FileShare.Read); // como la radio: abierto escribiendo
            using var w = new StreamWriter(escritor) { AutoFlush = true };
            for (var i = 0; i < 3000; i++) w.WriteLine($"2026-12-01 10:00:00.0000 | Clase.Larga.Del.Fork | relleno {i} para que el archivo pase de 64 KB de sobra");
            w.WriteLine("2026-12-01 10:05:00.1234 | Ciribob.X.MainWindow | SC-Radio: arranque oculto");
            var t = DiagnosticoProceso.Nativo.ClientLog(new DiagnosticoProceso.Contexto(1, new DateTime(2026, 12, 1, 10, 0, 0), _ => Path.Combine(dir, "SR-ClientRadio.exe"), null));
            Assert.Contains("última línea 2026-12-01 10:05:00", t);
            Assert.Contains("SC-Radio: arranque oculto", t);
            Assert.DoesNotContain("relleno", t);
            Assert.True(new FileInfo(ruta).Length > 64 * 1024);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Clientlog_sin_ruta_usa_la_carpeta_de_la_instalacion_y_lo_dice()
    {
        var dir = Path.Combine(Path.GetTempPath(), "yokai-diag-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "clientlog.txt"), "2026-12-01 10:05:00.1234 | X | SC-Radio: A\r\n");
            var t = DiagnosticoProceso.Nativo.ClientLog(new DiagnosticoProceso.Contexto(1, null, _ => throw new System.ComponentModel.Win32Exception(5), dir));
            Assert.StartsWith("(carpeta de la instalación)", t);
            Assert.Contains("SC-Radio: A", t);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Clientlog_que_no_existe_o_sin_carpeta()
    {
        var dir = Path.Combine(Path.GetTempPath(), "yokai-diag-" + Guid.NewGuid().ToString("N"));
        Assert.Contains("no existe", DiagnosticoProceso.Nativo.ClientLog(new DiagnosticoProceso.Contexto(1, null, _ => null, dir)));
        Assert.Contains("sin carpeta", DiagnosticoProceso.Nativo.ClientLog(new DiagnosticoProceso.Contexto(1, null, _ => null, null)));
    }

    [Fact]
    public async Task Antivirus_real_da_la_lista_sin_repetidos_o_dice_que_no_hay_Centro_de_seguridad()
    {
        // Windows de escritorio: lista (posiblemente vacía) con todos los productos, no solo el primero (el binder dinámico fallaba con el 2.º).
        // Windows Server (el runner de GitHub) no tiene root\SecurityCenter2: 0x8004100E (namespace) o 0x80041010 (clase) es lo único que se tolera.
        var tarea = Task.Run(() =>
        {
            try { return DiagnosticoProceso.Nativo.NombresAntivirus(); }
            catch (COMException ex) when ((uint)ex.HResult is 0x8004100E or 0x80041010) { return new List<string>(); }
        });
        Assert.Same(tarea, await Task.WhenAny(tarea, Task.Delay(TimeSpan.FromSeconds(15))));
        var nombres = await tarea;
        Assert.All(nombres, n => Assert.False(string.IsNullOrWhiteSpace(n)));
        Assert.Equal(nombres.Count, nombres.Distinct().Count());
    }
}
