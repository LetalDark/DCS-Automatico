using System.Diagnostics;
using System.Text;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

// Los casos de plan salen de ejecutar las funciones del ps1 (SRS-Launcher.ps1, por AST, en Windows PowerShell 5.1) con las mismas entradas.
public class PlanConexionTests
{
    [Theory]
    [InlineData("2.4.1.0-sc.3", true)]
    [InlineData("2.4.1.0-sc.4", true)]
    [InlineData("2.4.1.0-sc.2", false)]
    [InlineData("2.4.1.0", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("2.4.2.0-sc.1", true)]
    [InlineData("2.4.0.0-sc.9", false)]
    [InlineData("2.5.0.0-sc.1", true)]
    [InlineData("2.4.1.0-SC.3", false)]   // [regex]::Match distingue mayusculas
    [InlineData("2.4.1-sc.3", false)]     // 2.4.1 < 2.4.1.0 como System.Version
    [InlineData("2.4.1.0-sc.10", true)]
    [InlineData("3.0-sc.1", true)]
    [InlineData("2.4.1.0-sc.3+abc", true)]
    [InlineData("basura", false)]
    [InlineData("2.4.1.0-sc.3-dirty", true)]
    [InlineData("2.4.1.0-sc.3.1", true)]
    [InlineData("10.0.0.0-sc.1", true)]
    public void EsForkEamFavorito(string? version, bool esperado) => Assert.Equal(esperado, Conexion.EsForkEamFavorito(version));

    private static readonly string[] Csv =
    {
        "Servidor A,10.0.0.1:5002,False,",
        "Servidor B,10.0.0.2:5002,True,clave",
        "Servidor C,host.ejemplo.com,False,otra",
        "linea mala",
        "X,y,noesbool,z",
        "D,10.0.0.4,true",
        "E,10.0.0.5,False,   ",
        " F , 10.0.0.6 , True ,p",
    };

    [Fact]
    public void LeerFavoritos_como_Read_Favoritos()
    {
        var f = Conexion.LeerFavoritos(Csv);
        Assert.Equal(
            new[]
            {
                "Servidor A|10.0.0.1:5002|False|False", "Servidor B|10.0.0.2:5002|True|True", "Servidor C|host.ejemplo.com|False|True",
                "D|10.0.0.4|True|False", "E|10.0.0.5|False|False", " F | 10.0.0.6 |True|True",
            },
            f.Select(x => $"{x.Nombre}|{x.Direccion}|{x.Defecto}|{x.TienePass}"));
    }

    [Fact]
    public void FavoritoPorDefecto_el_primero_con_defecto_o_el_primero()
    {
        var favs = Conexion.LeerFavoritos(Csv);
        Assert.Equal("Servidor B", Conexion.FavoritoPorDefecto(favs)!.Nombre);
        Assert.Equal("Servidor A", Conexion.FavoritoPorDefecto(favs.Where(x => !x.Defecto))!.Nombre);
        Assert.Null(Conexion.FavoritoPorDefecto(new List<Favorito>()));
    }

    [Theory]
    // version, indice de lista de favoritos (0 = todos, 1 = ninguno, 2 = sin defecto, 3 = solo el primero), lastServer -> modo|server|fav|args|pass
    [InlineData("2.4.1.0-sc.3", 0, null, "Favorito|10.0.0.2:5002|Servidor B|-eam|False")]
    [InlineData("2.4.1.0-sc.3", 1, null, "Favorito||(ninguno)|-eam|False")]
    [InlineData("2.4.1.0-sc.3", 2, "x", "Favorito|10.0.0.1:5002|Servidor A|-eam|True")]
    [InlineData("2.4.1.0-sc.3", 3, null, "Favorito|10.0.0.1:5002|Servidor A|-eam|True")]
    [InlineData("2.4.1.0-sc.2", 0, null, "SinServidor||(ninguno)||False")]
    [InlineData("2.4.1.0", 0, "", "SinServidor||(ninguno)||False")]
    [InlineData("2.4.1.0-sc.2", 0, "10.0.0.1:5002", "LastServer|10.0.0.1:5002|Servidor A|-host=10.0.0.1:5002 -eam|True")]
    [InlineData("2.4.1.0-sc.2", 0, "10.0.0.1", "LastServer|10.0.0.1|Servidor A|-host=10.0.0.1 -eam|True")]
    [InlineData("2.4.1.0-sc.2", 0, "10.0.0.2:5002", "LastServer|10.0.0.2:5002|Servidor B|-host=10.0.0.2:5002 -eam|False")]
    [InlineData("2.4.1.0-sc.2", 0, "10.0.0.2", "LastServer|10.0.0.2|Servidor B|-host=10.0.0.2 -eam|False")]
    [InlineData("2.4.1.0-sc.2", 0, "HOST.ejemplo.com:5002", "LastServer|HOST.ejemplo.com:5002|Servidor C|-host=HOST.ejemplo.com:5002 -eam|False")]
    [InlineData("2.4.1.0-sc.2", 0, "otro.com:1", "LastServer|otro.com:1|(ninguno)|-host=otro.com:1 -eam|True")]
    [InlineData("", 1, "otro.com:1", "LastServer|otro.com:1|(ninguno)|-host=otro.com:1 -eam|True")]
    [InlineData("", 0, "10.0.0.5:5002", "LastServer|10.0.0.5:5002|E|-host=10.0.0.5:5002 -eam|True")]
    public void Plan_como_Get_PlanAutoConexion(string version, int lista, string? lastServer, string esperado)
    {
        var todos = Conexion.LeerFavoritos(Csv);
        var favs = lista switch
        {
            1 => new List<Favorito>(),
            2 => todos.Where(x => !x.Defecto).ToList(),
            3 => todos.Take(1).ToList(),
            _ => todos,
        };
        var p = Conexion.Planear(version, favs, lastServer);
        Assert.Equal(esperado, $"{p.Modo}|{p.Server}|{p.Fav?.Nombre ?? "(ninguno)"}|{string.Join(' ', p.Args)}|{p.NecesitaPass}");
    }

    [Fact]
    public void LeerLastServer_sin_distinguir_mayusculas_y_recortado()
    {
        Assert.Equal("1.2.3.4:5002", Conexion.LeerLastServer(new[] { "[x]", "lastserver=1.2.3.4:5002  ", "LastServer=otro" }));
        Assert.Null(Conexion.LeerLastServer(new[] { "LastServer=", "Otro=1" }));
    }

    [Fact]
    public void AvisoConexionManual_segun_el_fork()
    {
        Assert.Contains("Ajustes > Servidores", Conexion.AvisoConexionManual(true));
        Assert.Contains("engranaje", Conexion.AvisoConexionManual(false));
    }
}

public class LineaEamTests
{
    private static readonly DateTime Inicio = new(2026, 11, 30, 12, 0, 10, 700);

    private static string Linea(DateTime t, string texto, string nivel = "MainWindowViewModel") =>
        $"{t:yyyy-MM-dd HH:mm:ss.ffff} | {nivel} | {texto}";

    [Fact]
    public void Encuentra_la_linea_y_devuelve_el_texto_recortado()
    {
        var l = Linea(Inicio.AddSeconds(3), "SC-Radio EAM: conectado como Albert   ");
        Assert.Equal("conectado como Albert", Conexion.BuscarResultadoEam(new[] { "otra cosa", l }, Inicio));
    }

    [Fact]
    public void Ignora_lineas_anteriores_al_lanzamiento_con_un_segundo_de_margen()
    {
        // La hora del log va al segundo: 12:00:09 (inicio 12:00:10,7 - 1 s = 12:00:09,7) es anterior; 12:00:10 ya cuenta.
        Assert.Null(Conexion.BuscarResultadoEam(new[] { Linea(new DateTime(2026, 11, 30, 12, 0, 9), "SC-Radio EAM: no conectado (x)") }, Inicio));
        Assert.Equal("no conectado (x)", Conexion.BuscarResultadoEam(new[] { Linea(new DateTime(2026, 11, 30, 12, 0, 10), "SC-Radio EAM: no conectado (x)") }, Inicio));
    }

    [Fact]
    public void Gana_la_ultima_linea_valida()
    {
        var a = Linea(Inicio.AddSeconds(1), "SC-Radio EAM: no conectado (contrasena incorrecta?)");
        var b = Linea(Inicio.AddSeconds(5), "SC-Radio EAM: conectado como X");
        var vieja = Linea(Inicio.AddMinutes(-5), "SC-Radio EAM: sin favorito (z)");
        Assert.Equal("conectado como X", Conexion.BuscarResultadoEam(new[] { a, b, vieja }, Inicio));
    }

    [Theory]
    [InlineData("SC-Radio EAM: sin favorito (no hay ningun servidor favorito al que conectar)", "sin favorito (no hay ningun servidor favorito al que conectar)")]
    [InlineData("SC-Radio EAM: sin contrasena (ni en el favorito ni en SRS_EAM_PASSWORD)", "sin contrasena (ni en el favorito ni en SRS_EAM_PASSWORD)")]
    [InlineData("SC-Radio EAM: no disponible (sin conexion al servidor o EAM desactivado en el servidor)", "no disponible (sin conexion al servidor o EAM desactivado en el servidor)")]
    [InlineData("sc-radio eam: conectado como Ñandú", "conectado como Ñandú")]
    public void Las_lineas_del_fork(string mensaje, string esperado) =>
        Assert.Equal(esperado, Conexion.BuscarResultadoEam(new[] { Linea(Inicio.AddSeconds(2), mensaje) }, Inicio));

    [Fact]
    public void El_patron_solo_pide_un_hueco_tras_la_hora_como_el_ps1() =>
        Assert.Equal("x", Conexion.BuscarResultadoEam(new[] { "2026-11-30 12:00:15.1234 SC-Radio EAM: x" }, Inicio));

    [Theory]
    [InlineData("hola SC-Radio EAM: conectado como X")]                  // sin hora al principio
    [InlineData("2026-11-30 12:00:15.1234 | a | SC-Radio EAM:")]         // sin texto
    [InlineData("2026-13-45 12:00:15.1234 | a | SC-Radio EAM: x")]       // fecha imposible
    [InlineData("2026-11-30 12:00:15.1234 | a | otra cosa")]
    public void Lineas_que_no_cuentan(string linea) =>
        Assert.Null(Conexion.BuscarResultadoEam(new[] { linea }, Inicio));
}

public class ContrasenaEamTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "yk-test-" + Guid.NewGuid().ToString("N"));
    private string Dat => Path.Combine(_dir, ContrasenaEam.NombreArchivo);

    public ContrasenaEamTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    // Valor inventado: no es ninguna contraseña real.
    private const string Inventada = "prueba-inventada-123 ñ€";

    [Fact]
    public void Guardar_y_leer_da_el_mismo_valor_y_el_archivo_tiene_el_formato_de_PowerShell()
    {
        ContrasenaEam.Guardar(Dat, Inventada);
        var bytes = File.ReadAllBytes(Dat);
        var texto = Encoding.ASCII.GetString(bytes);
        Assert.EndsWith("\r\n", texto);
        Assert.Matches("^[0-9a-f]+$", texto.TrimEnd());
        Assert.StartsWith("01000000d08c9ddf0115d1118c7a00c04fc297eb", texto); // cabecera de un blob de DPAPI
        Assert.DoesNotContain("prueba", texto);
        Assert.Equal(Inventada, ContrasenaEam.Leer(Dat, out var problema));
        Assert.Null(problema);
    }

    [Fact]
    public void Sin_archivo_no_hay_problema()
    {
        Assert.Null(ContrasenaEam.Leer(Dat, out var problema));
        Assert.Null(problema);
    }

    [Theory]
    [InlineData("esto no es hex")]
    [InlineData("0123")]          // hex valido pero no es un blob de DPAPI
    [InlineData("abc")]           // longitud impar
    [InlineData("")]
    public void Un_archivo_ilegible_se_borra_y_se_avisa_sin_datos(string contenido)
    {
        File.WriteAllText(Dat, contenido);
        Assert.Null(ContrasenaEam.Leer(Dat, out var problema));
        Assert.NotNull(problema);
        Assert.False(File.Exists(Dat));
    }

    [Fact]
    public void Blob_de_otro_usuario_no_se_puede_leer()
    {
        // Un blob de DPAPI valido pero cifrado para otra maquina/usuario (cabecera real, resto alterado): falla y se borra.
        ContrasenaEam.Guardar(Dat, Inventada);
        var hex = File.ReadAllText(Dat).Trim();
        var alterado = hex[..^8] + "00000000";
        File.WriteAllText(Dat, alterado);
        Assert.Null(ContrasenaEam.Leer(Dat, out var problema));
        Assert.NotNull(problema);
        Assert.False(File.Exists(Dat));
    }

    private static string? PowerShell51()
    {
        var ruta = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        return File.Exists(ruta) ? ruta : null;
    }

    /// <summary>Modulos propios de Windows PowerShell 5.1. Si el proceso que lanza las pruebas trae un PSModulePath de PowerShell 7 (pasa en los runners de GitHub), 5.1 no consigue cargar Microsoft.PowerShell.Security.</summary>
    private static string ModulosPs51() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "Modules");

    /// <summary>Motivo por el que las pruebas con PowerShell 5.1 no pueden ejecutarse aqui, o null si pueden.</summary>
    internal static string? MotivoSinPs51()
    {
        var ps = PowerShell51();
        if (ps is null) return "no hay Windows PowerShell 5.1 en este equipo";
        try
        {
            var psi = new ProcessStartInfo(ps) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "Import-Module Microsoft.PowerShell.Security -ErrorAction Stop; if (Get-Command ConvertTo-SecureString, ConvertFrom-SecureString -ErrorAction Stop) { 'OK' }" }) psi.ArgumentList.Add(a);
            psi.Environment["PSModulePath"] = ModulosPs51();
            using var p = Process.Start(psi)!;
            var salida = p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            if (!p.WaitForExit(60000)) { try { p.Kill(); } catch { } return "Windows PowerShell 5.1 no responde"; }
            return p.ExitCode == 0 && salida.Contains("OK") ? null : "Windows PowerShell 5.1 no puede cargar el modulo Microsoft.PowerShell.Security (ConvertTo-SecureString) en este equipo";
        }
        catch (Exception e) { return "no se pudo lanzar Windows PowerShell 5.1: " + e.Message; }
    }

    /// <summary>[Fact] que se salta con motivo explicito si Windows PowerShell 5.1 no sirve para la comparacion.</summary>
    public sealed class FactPs51Attribute : FactAttribute
    {
        public FactPs51Attribute() { var m = MotivoSinPs51(); if (m is not null) Skip = "Se salta: " + m; }
    }

    /// <summary>Ejecuta un script en Windows PowerShell 5.1 pasando los datos por variables de entorno (nunca por la línea de comandos).</summary>
    private static string EjecutarPs(string ps, string script, params (string Nombre, string Valor)[] entorno)
    {
        var psi = new ProcessStartInfo(ps) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in new[] { "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script }) psi.ArgumentList.Add(a);
        psi.Environment["PSModulePath"] = ModulosPs51();
        foreach (var (n, v) in entorno) psi.Environment[n] = v;
        using var p = Process.Start(psi)!;
        var salida = p.StandardOutput.ReadToEnd();
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, $"powershell salio con {p.ExitCode}: {error}");
        return salida.Trim();
    }

    [FactPs51]
    public void PowerShell_51_escribe_el_dat_y_el_exe_lo_lee()
    {
        var ps = PowerShell51()!;
        var datPs = Path.Combine(_dir, "desde-ps.dat");
        // Request-EAMPassword del ps1: $sec | ConvertFrom-SecureString | Set-Content $File -Force
        EjecutarPs(ps, "$sec = ConvertTo-SecureString $env:YK_PRUEBA -AsPlainText -Force; $sec | ConvertFrom-SecureString | Set-Content $env:YK_DAT -Force",
            ("YK_PRUEBA", Inventada), ("YK_DAT", datPs));
        Assert.Equal(Inventada, ContrasenaEam.Leer(datPs, out var problema));
        Assert.Null(problema);
    }

    [FactPs51]
    public void El_exe_escribe_el_dat_y_PowerShell_51_lo_lee()
    {
        var ps = PowerShell51()!;
        ContrasenaEam.Guardar(Dat, Inventada);
        // Get-SavedEAMPassword del ps1; se compara dentro de PowerShell para no imprimir el valor.
        var salida = EjecutarPs(ps,
            "$sec = (Get-Content $env:YK_DAT -Raw).Trim() | ConvertTo-SecureString -ErrorAction Stop; " +
            "$b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); " +
            "try { $v = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }; " +
            "if ($v -ceq $env:YK_PRUEBA) { 'IGUAL' } else { 'DISTINTO' }",
            ("YK_PRUEBA", Inventada), ("YK_DAT", Dat));
        Assert.Equal("IGUAL", salida);
    }
}
