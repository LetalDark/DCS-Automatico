using System.Text;
using System.Text.Json;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Entrega 3: canal.txt, argumentos nuevos, devolucion de accesos directos y vuelta al .cmd (con archivos y .lnk reales).</summary>
public class CanalTests
{
    [Theory]
    [InlineData("ps1", Canal.Ps1)]
    [InlineData("exe", Canal.Exe)]
    [InlineData("exe-accesos", Canal.ExeAccesos)]
    [InlineData("  EXE-Accesos \r\n", Canal.ExeAccesos)]
    [InlineData("\uFEFFps1\r\n", Canal.Ps1)]
    [InlineData("# el interruptor\r\n\r\nexe\r\n", Canal.Exe)]
    [InlineData("ps1\nexe\n", Canal.Ps1)] // manda la primera linea
    public void Parsear_entiende_los_tres_valores(string texto, Canal esperado) => Assert.Equal(esperado, Canales.Parsear(texto));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \r\n")]
    [InlineData("# solo un comentario")]
    [InlineData("ps2")]
    [InlineData("exe accesos")]
    [InlineData("<!DOCTYPE html><html>404: Not Found</html>")]
    [InlineData("404: Not Found")]
    public void Parsear_ilegible_es_null(string? texto) => Assert.Null(Canales.Parsear(texto));

    [Fact]
    public void Opciones_comprobar_y_canal()
    {
        var o = Opciones.Parsear(new[] { "--comprobar" });
        Assert.True(o.Comprobar);
        Assert.Null(o.FuenteCanal);
        Assert.Empty(o.Desconocidos);

        o = Opciones.Parsear(new[] { "-Reinstalar", "--canal", @"C:\x y\canal.txt", "/COMPROBAR" });
        Assert.True(o.Comprobar);
        Assert.True(o.Reinstalar);
        Assert.Equal(@"C:\x y\canal.txt", o.FuenteCanal);

        o = Opciones.Parsear(new[] { "--canal=https://ejemplo/canal.txt" });
        Assert.Equal("https://ejemplo/canal.txt", o.FuenteCanal);
        Assert.False(o.Comprobar);
    }
}

public class AccesosTests : IDisposable
{
    private const string Cmd = @"C:\Fake\Client\SRS-Launcher.cmd";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "yokai-accesos-" + Guid.NewGuid().ToString("N"));
    private readonly string _exe;

    public AccesosTests()
    {
        Directory.CreateDirectory(_dir);
        _exe = Path.Combine(_dir, "Yokai Radio", "YokaiRadio.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(_exe)!);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private string CarpetaExe => Path.GetDirectoryName(_exe)!;

    private string CrearEnlace(string nombre, string objetivo, string icono = @"C:\Fake\Yokai-SRS.ico,0", string args = "", int ventana = 1)
    {
        var ruta = Path.Combine(_dir, nombre);
        Accesos.EscribirEnlace(ruta, new EntradaAcceso { Objetivo = objetivo, Argumentos = args, DirTrabajo = Path.GetDirectoryName(objetivo)!, Icono = icono, Ventana = ventana });
        return ruta;
    }

    private void Manifiesto(params EntradaAcceso[] entradas) =>
        File.WriteAllText(Accesos.RutaManifiesto(CarpetaExe), JsonSerializer.Serialize(new ManifiestoAccesos { Accesos = entradas.ToList() }));

    private static EntradaAcceso Original(string ruta, string objetivo, bool creado = false, string icono = @"C:\Fake\Yokai-SRS.ico,0", int ventana = 1) =>
        new() { Ruta = ruta, Objetivo = objetivo, Argumentos = "", DirTrabajo = Path.GetDirectoryName(objetivo)!, Icono = icono, Ventana = ventana, Creado = creado };

    [Fact]
    public void Enlace_escribir_y_leer_ida_y_vuelta()
    {
        var ruta = CrearEnlace("a.lnk", Cmd, args: "/x", ventana: 7);
        var e = Accesos.LeerEnlace(ruta)!;
        Assert.Equal(Cmd, e.Objetivo);
        Assert.Equal("/x", e.Argumentos);
        Assert.Equal(@"C:\Fake\Client", e.DirTrabajo);
        Assert.Equal(@"C:\Fake\Yokai-SRS.ico,0", e.Icono);
        Assert.Equal(7, e.Ventana);
    }

    [Fact]
    public void Restaurar_devuelve_el_acceso_a_como_era()
    {
        var ruta = CrearEnlace("SRS Yokai Radio.lnk", _exe, icono: @"C:\Fake\Yokai-SRS.ico,0", ventana: 1);
        Manifiesto(Original(ruta, Cmd, ventana: 7));

        var r = Accesos.Restaurar(CarpetaExe);

        Assert.Equal(new ResultadoRestauracion(1, 0, 0, 0), r);
        var e = Accesos.LeerEnlace(ruta)!;
        Assert.Equal(Cmd, e.Objetivo);
        Assert.Equal(@"C:\Fake\Client", e.DirTrabajo);
        Assert.Equal(7, e.Ventana);
        Assert.Equal(@"C:\Fake\Yokai-SRS.ico,0", e.Icono);
        Assert.False(File.Exists(Accesos.RutaManifiesto(CarpetaExe)));
    }

    [Fact]
    public void Restaurar_borra_el_creado_por_el_migrador_y_no_toca_el_del_usuario()
    {
        var creado = CrearEnlace("Yokai Radio.lnk", _exe);
        var delUsuario = CrearEnlace("Otro.lnk", @"C:\Programas\Otra cosa.exe"); // lo cambio el usuario: ya no apunta al exe
        var desaparecido = Path.Combine(_dir, "borrado.lnk");
        Manifiesto(Original(creado, _exe, creado: true), Original(delUsuario, Cmd), Original(desaparecido, Cmd));

        var r = Accesos.Restaurar(CarpetaExe);

        Assert.Equal(new ResultadoRestauracion(0, 1, 2, 0), r);
        Assert.False(File.Exists(creado));
        Assert.Equal(@"C:\Programas\Otra cosa.exe", Accesos.LeerEnlace(delUsuario)!.Objetivo);
        Assert.False(File.Exists(desaparecido));
    }

    [Fact]
    public void Restaurar_un_Radio_bat_vuelve_a_Radio_bat()
    {
        var bat = @"D:\Juegos\Radio.bat";
        var ruta = CrearEnlace("Radio.lnk", _exe);
        Manifiesto(Original(ruta, bat, icono: @"C:\Windows\System32\shell32.dll,15"));
        Accesos.Restaurar(CarpetaExe);
        var e = Accesos.LeerEnlace(ruta)!;
        Assert.Equal(bat, e.Objetivo);
        Assert.Equal(@"C:\Windows\System32\shell32.dll,15", e.Icono);
    }

    [Fact]
    public void Restaurar_sin_manifiesto_o_ilegible_no_hace_nada_ni_falla()
    {
        var ruta = CrearEnlace("a.lnk", _exe);
        Assert.Equal(new ResultadoRestauracion(0, 0, 0, 0), Accesos.Restaurar(CarpetaExe));
        File.WriteAllText(Accesos.RutaManifiesto(CarpetaExe), "{ esto no es json");
        Assert.Equal(new ResultadoRestauracion(0, 0, 0, 0), Accesos.Restaurar(CarpetaExe));
        Assert.Equal(_exe, Accesos.LeerEnlace(ruta)!.Objetivo);
    }

    [Fact]
    public void Restaurar_lee_el_formato_que_escribe_ConvertTo_Json_de_PS51()
    {
        // Forma exacta que produce el ps1 migrador (@{ Accesos = @(...) } | ConvertTo-Json), con barras escapadas.
        var ruta = CrearEnlace("ps.lnk", _exe);
        var json = "{\r\n    \"Accesos\":  [\r\n        {\r\n            \"Ruta\":  " + JsonSerializer.Serialize(ruta) +
                   ",\r\n            \"Objetivo\":  \"C:\\\\Fake\\\\Client\\\\SRS-Launcher.cmd\",\r\n            \"Argumentos\":  \"\",\r\n" +
                   "            \"DirTrabajo\":  \"C:\\\\Fake\\\\Client\",\r\n            \"Icono\":  \"C:\\\\Fake\\\\Yokai-SRS.ico,0\",\r\n" +
                   "            \"Ventana\":  1,\r\n            \"Creado\":  false\r\n        }\r\n    ]\r\n}";
        File.WriteAllText(Accesos.RutaManifiesto(CarpetaExe), json, new UTF8Encoding(false));
        var r = Accesos.Restaurar(CarpetaExe);
        Assert.Equal(1, r.Restaurados);
        Assert.Equal(Cmd, Accesos.LeerEnlace(ruta)!.Objetivo);
    }

    [Fact]
    public void Restaurar_con_un_fallo_conserva_el_manifiesto_para_reintentar()
    {
        var ruta = CrearEnlace("solo-lectura.lnk", _exe);
        File.SetAttributes(ruta, FileAttributes.ReadOnly);
        try
        {
            Manifiesto(Original(ruta, Cmd));
            var r = Accesos.Restaurar(CarpetaExe);
            Assert.Equal(1, r.Fallos);
            Assert.True(File.Exists(Accesos.RutaManifiesto(CarpetaExe)));
        }
        finally
        {
            File.SetAttributes(ruta, FileAttributes.Normal);
        }
    }
}

public class VueltaPs1Tests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "yokai-vuelta-" + Guid.NewGuid().ToString("N"));
    private readonly string _carpetaExe;
    private readonly string _cliente;
    private readonly string _exe;

    public VueltaPs1Tests()
    {
        _carpetaExe = Path.Combine(_dir, "Yokai Radio");
        _cliente = Path.Combine(_dir, "Client");
        _exe = Path.Combine(_carpetaExe, "YokaiRadio.exe");
        Directory.CreateDirectory(_carpetaExe);
        Directory.CreateDirectory(_cliente);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private string Canal(string texto)
    {
        var ruta = Path.Combine(_dir, "canal.txt");
        File.WriteAllText(ruta, texto);
        return ruta;
    }

    private string CmdFalso()
    {
        var cmd = Path.Combine(_cliente, "SRS-Launcher.cmd");
        File.WriteAllText(cmd, "@echo off\r\n");
        return cmd;
    }

    /// <summary>Un acceso que apunta al exe y su manifiesto (era el .cmd).</summary>
    private string AccesoMigrado()
    {
        var ruta = Path.Combine(_dir, "SRS Yokai Radio.lnk");
        var cmd = Path.Combine(_cliente, "SRS-Launcher.cmd");
        Accesos.EscribirEnlace(ruta, new EntradaAcceso { Objetivo = _exe, DirTrabajo = _carpetaExe, Icono = @"C:\Fake\Yokai-SRS.ico,0" });
        var m = new ManifiestoAccesos { Accesos = { new EntradaAcceso { Ruta = ruta, Objetivo = cmd, DirTrabajo = _cliente, Icono = @"C:\Fake\Yokai-SRS.ico,0" } } };
        File.WriteAllText(Accesos.RutaManifiesto(_carpetaExe), JsonSerializer.Serialize(m));
        return ruta;
    }

    [Fact]
    public async Task Canal_ps1_devuelve_accesos_y_lanza_el_cmd()
    {
        var cmd = CmdFalso();
        var acceso = AccesoMigrado();
        var lanzados = new List<(string Cmd, string Dir)>();

        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Canal("ps1\r\n"), _carpetaExe, _cliente, default, lanzar: (c, d) => { lanzados.Add((c, d)); return true; });

        Assert.Equal(EstadoVuelta.Vuelto, r.Estado);
        Assert.Equal((cmd, _cliente), Assert.Single(lanzados));
        Assert.Equal(cmd, Accesos.LeerEnlace(acceso)!.Objetivo);
        Assert.False(File.Exists(Accesos.RutaManifiesto(_carpetaExe)));
    }

    [Theory]
    [InlineData("exe")]
    [InlineData("exe-accesos")]
    [InlineData("loquesea")]
    [InlineData("")]
    public async Task Otro_canal_o_ilegible_el_exe_sigue_y_no_toca_nada(string texto)
    {
        CmdFalso();
        var acceso = AccesoMigrado();
        var lanzado = false;
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Canal(texto), _carpetaExe, _cliente, default, lanzar: (_, _) => { lanzado = true; return true; });
        Assert.Equal(EstadoVuelta.NoAplica, r.Estado);
        Assert.False(lanzado);
        Assert.Equal(_exe, Accesos.LeerEnlace(acceso)!.Objetivo);
        Assert.True(File.Exists(Accesos.RutaManifiesto(_carpetaExe)));
    }

    [Fact]
    public async Task Sin_canal_legible_el_exe_sigue()
    {
        CmdFalso();
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Path.Combine(_dir, "no-existe.txt"), _carpetaExe, _cliente, default, lanzar: (_, _) => true);
        Assert.Equal(EstadoVuelta.NoAplica, r.Estado);
    }

    [Fact]
    public async Task Sin_cmd_y_sin_poder_bajarlo_no_se_tocan_los_accesos()
    {
        var acceso = AccesoMigrado();
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Canal("ps1"), _carpetaExe, _cliente, default,
            lanzar: (_, _) => true, descargarCmd: (_, _, _) => Task.FromResult(false));
        Assert.Equal(EstadoVuelta.Fallo, r.Estado);
        Assert.Equal(_exe, Accesos.LeerEnlace(acceso)!.Objetivo); // sin .cmd al que volver, el acceso se queda en el exe
    }

    [Fact]
    public async Task Sin_cmd_pero_bajandolo_vuelve()
    {
        var acceso = AccesoMigrado();
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Canal("ps1"), _carpetaExe, _cliente, default, lanzar: (_, _) => true,
            descargarCmd: (_, destino, _) => { File.WriteAllText(destino, "@echo off"); return Task.FromResult(true); });
        Assert.Equal(EstadoVuelta.Vuelto, r.Estado);
        Assert.Equal(Path.Combine(_cliente, "SRS-Launcher.cmd"), Accesos.LeerEnlace(acceso)!.Objetivo);
    }

    [Fact]
    public async Task Si_no_se_puede_lanzar_el_cmd_es_fallo()
    {
        CmdFalso();
        var r = await VueltaPs1.VolverSiHaceFaltaAsync(Canal("ps1"), _carpetaExe, _cliente, default, lanzar: (_, _) => false);
        Assert.Equal(EstadoVuelta.Fallo, r.Estado);
    }
}
