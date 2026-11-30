using System.Text;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

public class ArchivosGrupoTests
{
    [Fact]
    public void Los_doce_archivos_en_el_orden_del_ps1()
    {
        var nombres = ArchivosGrupo.Lista.Select(a => a.Nombre).ToArray();
        Assert.Equal(new[]
        {
            "awacs-radios-custom.json", "FavouriteServers.csv", "global.cfg", "default.cfg", "Global.txt", "Comandancia.txt",
            "Flotas.txt", "Naves.txt", "Tripulacion.txt", "Terrestre.txt", "Equipo-Terrestre.txt", "Otros.txt",
        }, nombres);
    }

    [Fact]
    public void Solo_los_dos_cfg_son_opcionales() =>
        Assert.Equal(new[] { "global.cfg", "default.cfg" }, ArchivosGrupo.Lista.Where(a => !a.Obligatorio).Select(a => a.Nombre).ToArray());

    [Fact]
    public void Urls_como_las_del_ps1()
    {
        Assert.Equal("https://api.github.com/repos/LetalDark/DCS-Automatico/commits?path=Global.txt&ref=main&per_page=1", ArchivosGrupo.UrlApi("Global.txt"));
        Assert.Equal("https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/Global.txt", ArchivosGrupo.UrlRaw("Global.txt"));
    }

    private static readonly DateTime Local = new(2026, 11, 28, 10, 0, 0);

    [Fact]
    public void Sin_copia_local_se_descarga_siempre_aunque_la_fecha_remota_sea_la_de_error() =>
        Assert.Equal(DecisionArchivo.DescargarNoExiste, ArchivosGrupo.Decidir(null, ConsultaFechas.SinFecha));

    [Fact]
    public void Remota_mas_nueva_actualiza() =>
        Assert.Equal(DecisionArchivo.ActualizarRemotoMasNuevo, ArchivosGrupo.Decidir(Local, Local.AddSeconds(1)));

    [Fact]
    public void Misma_fecha_no_actualiza() =>
        Assert.Equal(DecisionArchivo.NoActualizar, ArchivosGrupo.Decidir(Local, Local));

    [Fact]
    public void Remota_mas_vieja_no_actualiza() =>
        Assert.Equal(DecisionArchivo.NoActualizar, ArchivosGrupo.Decidir(Local, Local.AddDays(-3)));

    [Fact]
    public void Fecha_de_error_con_copia_local_no_actualiza() =>
        Assert.Equal(DecisionArchivo.NoActualizar, ArchivosGrupo.Decidir(Local, ConsultaFechas.SinFecha));

    [Theory]
    [InlineData(false, true, true)]   // opcional que ya existe: pregunta
    [InlineData(false, false, false)] // opcional que no existe: se instala sin preguntar
    [InlineData(true, true, false)]   // obligatorio: nunca pregunta
    [InlineData(true, false, false)]
    public void Solo_el_opcional_existente_pregunta(bool obligatorio, bool existe, bool pregunta) =>
        Assert.Equal(pregunta, ArchivosGrupo.PideConfirmacion(new ArchivoGrupo("x", obligatorio), existe));

    [Fact]
    public void Fecha_del_commit_en_hora_local()
    {
        var json = """[{"sha":"abc","commit":{"author":{"date":"2026-11-28T08:00:00Z"},"committer":{"date":"2026-11-28T09:30:15Z"}}}]""";
        var fecha = ArchivosGrupo.ParsearFechaCommit(json);
        Assert.Equal(new DateTime(2026, 11, 28, 9, 30, 15, DateTimeKind.Utc).ToLocalTime(), fecha);
    }

    [Fact]
    public void Sin_commits_da_null() => Assert.Null(ArchivosGrupo.ParsearFechaCommit("[]"));

    [Fact]
    public void Un_objeto_en_vez_de_una_lista_cuenta_como_sin_commits_igual_que_en_el_ps1() =>
        Assert.Null(ArchivosGrupo.ParsearFechaCommit("{\"message\":\"API rate limit exceeded\"}"));

    [Theory]
    [InlineData("[{\"commit\":{}}]")]
    [InlineData("esto no es json")]
    public void Respuesta_rara_lanza(string json) => Assert.ThrowsAny<Exception>(() => ArchivosGrupo.ParsearFechaCommit(json));
}

public class LimiteApiTests
{
    private static readonly DateTime Ahora = new(2026, 11, 30, 12, 0, 0);

    [Fact]
    public void Recientes_solo_la_ultima_hora_y_descarta_lo_ilegible()
    {
        var marcas = new[]
        {
            LimiteApi.Marca(Ahora.AddMinutes(-61)), // vieja
            LimiteApi.Marca(Ahora.AddMinutes(-59)),
            "no es una fecha",
            LimiteApi.Marca(Ahora.AddSeconds(-5)),
        };
        var r = LimiteApi.Recientes(marcas, Ahora);
        Assert.Equal(new[] { Ahora.AddMinutes(-59), Ahora.AddSeconds(-5) }, r);
    }

    [Fact]
    public void Sin_llamadas_previas_se_puede() =>
        Assert.True(LimiteApi.Evaluar(new List<DateTime>(), 12, Ahora).Puede);

    [Theory]
    [InlineData(33, true)]  // 33 + 12 = 45: cabe
    [InlineData(34, false)] // 34 + 12 = 46: no cabe
    public void Tope_de_45_por_hora(int previas, bool puede)
    {
        var recientes = Enumerable.Range(0, previas).Select(i => Ahora.AddMinutes(-30)).ToList();
        Assert.Equal(puede, LimiteApi.Evaluar(recientes, 12, Ahora).Puede);
    }

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(300, true)]
    public void Una_tanda_por_minuto(int segundosDesdeLaUltima, bool puede) =>
        Assert.Equal(puede, LimiteApi.Evaluar(new List<DateTime> { Ahora.AddSeconds(-segundosDesdeLaUltima) }, 12, Ahora).Puede);

    [Fact]
    public void La_ultima_es_la_ultima_del_archivo_no_la_mas_reciente()
    {
        // como el ps1: recentCalls[-1]
        var recientes = new List<DateTime> { Ahora.AddSeconds(-10), Ahora.AddMinutes(-20) };
        Assert.True(LimiteApi.Evaluar(recientes, 12, Ahora).Puede);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(9.9, true)]
    [InlineData(10, false)]
    [InlineData(45, false)]
    public void Cache_valida_menos_de_diez_minutos(double minutos, bool valida) =>
        Assert.Equal(valida, LimiteApi.CacheValida(Ahora.AddMinutes(-minutos), Ahora));

    [Fact]
    public void Log_ida_y_vuelta()
    {
        var marcas = new[] { LimiteApi.Marca(Ahora), LimiteApi.Marca(Ahora.AddSeconds(1)) };
        var json = LimiteApi.EscribirLog(marcas);
        Assert.Contains("\"Calls\"", json);
        Assert.Equal(marcas, LimiteApi.LeerLog(json));
    }

    [Fact]
    public void Log_vacio_es_una_lista_vacia() =>
        Assert.Empty(LimiteApi.LeerLog(LimiteApi.EscribirLog(Array.Empty<string>())));

    [Fact]
    public void Lee_el_log_que_escribe_el_ps1()
    {
        // ConvertTo-Json de PowerShell 5.1: lista indentada con 4 espacios y offset local
        var ps1 = "{\r\n    \"Calls\":  [\r\n                  \"2026-11-30T11:58:00.1234567+01:00\",\r\n                  \"2026-11-30T11:58:01.0000000+01:00\"\r\n              ]\r\n}";
        Assert.Equal(2, LimiteApi.LeerLog(ps1).Count);
    }

    [Fact]
    public void Una_sola_llamada_puede_venir_como_texto_suelto() =>
        Assert.Equal(new[] { "2026-11-30T11:58:00" }, LimiteApi.LeerLog("{\"Calls\":\"2026-11-30T11:58:00\"}"));

    [Fact]
    public void Log_sin_Calls_esta_vacio() => Assert.Empty(LimiteApi.LeerLog("{\"Otra\":1}"));

    [Fact]
    public void Log_invalido_lanza() => Assert.ThrowsAny<Exception>(() => LimiteApi.LeerLog("{ roto"));

    [Fact]
    public void Cache_ida_y_vuelta()
    {
        var fechas = new Dictionary<string, DateTime>
        {
            ["Global.txt"] = new DateTime(2026, 11, 28, 9, 30, 15, DateTimeKind.Local),
            ["global.cfg"] = ConsultaFechas.SinFecha,
        };
        var json = LimiteApi.EscribirCache(Ahora, fechas);
        Assert.DoesNotContain("\\u002B", json);
        var (marca, leidas) = LimiteApi.LeerCache(json);
        Assert.Equal(Ahora, marca);
        Assert.Equal(fechas["Global.txt"], leidas["Global.txt"]);
        Assert.Equal(ConsultaFechas.SinFecha, leidas["global.cfg"]);
    }

    [Fact]
    public void Lee_la_cache_que_escribe_el_ps1()
    {
        var ps1 = "{\r\n    \"Timestamp\":  \"2026-11-30T11:55:00.0000000+01:00\",\r\n    \"Dates\":  {\r\n                   \"Global.txt\":  \"2026-11-28T09:30:15.0000000+01:00\",\r\n                   \"default.cfg\":  \"2000-01-01T00:00:00.0000000\"\r\n               }\r\n}";
        var (marca, fechas) = LimiteApi.LeerCache(ps1);
        Assert.Equal(2, fechas.Count);
        Assert.Equal(new DateTime(2000, 1, 1), fechas["default.cfg"]);
        Assert.Equal(new DateTimeOffset(2026, 11, 30, 11, 55, 0, TimeSpan.FromHours(1)).LocalDateTime, marca);
    }

    [Fact]
    public void Cache_sin_Timestamp_lanza() => Assert.ThrowsAny<Exception>(() => LimiteApi.LeerCache("{\"Dates\":{}}"));
}

/// <summary>ConsultaFechas con una API falsa y una carpeta Client temporal: sin red.</summary>
public sealed class ConsultaFechasTests : IDisposable
{
    private static readonly DateTime Ahora = new(2026, 11, 30, 12, 0, 0, DateTimeKind.Local);
    private readonly string _carpeta = Path.Combine(Path.GetTempPath(), "yokai-tests-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _urls = new();
    private readonly List<string> _log = new();
    private readonly List<string> _consultados = new();
    private Func<string, RespuestaApi> _responder;

    public ConsultaFechasTests()
    {
        Directory.CreateDirectory(_carpeta);
        _responder = _ => Ok("2026-11-28T09:30:15Z");
    }

    public void Dispose() => Directory.Delete(_carpeta, recursive: true);

    private static RespuestaApi Ok(string fecha) =>
        new(200, $"[{{\"commit\":{{\"committer\":{{\"date\":\"{fecha}\"}}}}}}]", null);

    private static readonly IReadOnlyList<string> Nombres = ArchivosGrupo.Lista.Select(a => a.Nombre).ToList();

    private ConsultaFechas Crear(DateTime? ahora = null) =>
        new(_carpeta, (url, _) => { _urls.Add(url); return Task.FromResult(_responder(url)); }, _log.Add,
            () => ahora ?? Ahora, TimeSpan.Zero, _consultados.Add);

    private string Log => Path.Combine(_carpeta, ConsultaFechas.NombreLog);
    private string Cache => Path.Combine(_carpeta, ConsultaFechas.NombreCache);

    [Fact]
    public async Task Primera_vez_llama_doce_veces_y_guarda_log_y_cache()
    {
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
        Assert.Equal(Nombres, _consultados);
        Assert.Equal(12, fechas.Count);
        Assert.Equal(new DateTime(2026, 11, 28, 9, 30, 15, DateTimeKind.Utc).ToLocalTime(), fechas["Global.txt"]);
        Assert.Equal(12, LimiteApi.LeerLog(File.ReadAllText(Log)).Count);
        var (marca, enCache) = LimiteApi.LeerCache(File.ReadAllText(Cache));
        Assert.Equal(Ahora, marca);
        Assert.Equal(12, enCache.Count);
    }

    [Fact]
    public async Task Con_la_cache_reciente_no_se_llama_a_la_api()
    {
        await Crear().ObtenerAsync(Nombres, default);
        _urls.Clear();
        var fechas = await Crear(Ahora.AddMinutes(9)).ObtenerAsync(Nombres, default);
        Assert.Empty(_urls);
        Assert.Equal(12, fechas.Count);
    }

    [Fact]
    public async Task Con_la_cache_reciente_no_se_llama_aunque_el_limite_lo_impida()
    {
        await Crear().ObtenerAsync(Nombres, default);
        _urls.Clear();
        // un minuto después la tanda seguiría bloqueada por "una por minuto" si no hubiera cache; con cache simplemente se usa
        var fechas = await Crear(Ahora.AddSeconds(30)).ObtenerAsync(Nombres, default);
        Assert.Empty(_urls);
        Assert.Equal(12, fechas.Count);
    }

    [Fact]
    public async Task Con_la_cache_caducada_se_vuelve_a_llamar()
    {
        await Crear().ObtenerAsync(Nombres, default);
        _urls.Clear();
        await Crear(Ahora.AddMinutes(10).AddSeconds(1)).ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
        // el log acumula las llamadas de la última hora: 12 de antes + 12 nuevas
        Assert.Equal(24, LimiteApi.LeerLog(File.ReadAllText(Log)).Count);
    }

    [Fact]
    public async Task Sin_hueco_en_la_hora_no_se_llama_y_sin_cache_no_hay_datos()
    {
        var previas = Enumerable.Range(0, 34).Select(i => LimiteApi.Marca(Ahora.AddMinutes(-30)));
        File.WriteAllText(Log, LimiteApi.EscribirLog(previas));
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Empty(_urls);
        Assert.Empty(fechas);
        Assert.False(File.Exists(Cache));
    }

    [Fact]
    public async Task Una_tanda_hace_menos_de_un_minuto_no_se_llama()
    {
        File.WriteAllText(Log, LimiteApi.EscribirLog(new[] { LimiteApi.Marca(Ahora.AddSeconds(-30)) }));
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Empty(_urls);
        Assert.Empty(fechas);
    }

    [Fact]
    public async Task Las_llamadas_viejas_se_descartan_del_log()
    {
        File.WriteAllText(Log, LimiteApi.EscribirLog(new[] { LimiteApi.Marca(Ahora.AddMinutes(-90)), LimiteApi.Marca(Ahora.AddMinutes(-30)) }));
        await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(13, LimiteApi.LeerLog(File.ReadAllText(Log)).Count); // 1 reciente + 12 nuevas
    }

    [Fact]
    public async Task Un_403_corta_las_llamadas_y_el_resto_queda_con_fecha_de_error()
    {
        _responder = url => url.Contains("path=Flotas.txt") ? new RespuestaApi(403, "{\"message\":\"rate limit\"}", "HTTP 403 rate limit exceeded") : Ok("2026-11-28T09:30:15Z");
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(7, _urls.Count); // 6 buenas + la que dio 403
        Assert.Equal(12, fechas.Count);
        Assert.Equal(ConsultaFechas.SinFecha, fechas["Flotas.txt"]);
        Assert.Equal(ConsultaFechas.SinFecha, fechas["Otros.txt"]);
        Assert.NotEqual(ConsultaFechas.SinFecha, fechas["Global.txt"]);
        Assert.Equal(7, LimiteApi.LeerLog(File.ReadAllText(Log)).Count);
        Assert.True(File.Exists(Cache)); // hubo datos reales
    }

    [Fact]
    public async Task Un_429_tambien_corta()
    {
        _responder = _ => new RespuestaApi(429, "", "HTTP 429");
        await Crear().ObtenerAsync(Nombres, default);
        Assert.Single(_urls);
    }

    [Fact]
    public async Task Otro_error_no_corta_y_si_todo_falla_no_se_guarda_cache()
    {
        _responder = _ => new RespuestaApi(500, "", "HTTP 500");
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
        Assert.All(fechas.Values, f => Assert.Equal(ConsultaFechas.SinFecha, f));
        Assert.False(File.Exists(Cache));
        Assert.Equal(12, LimiteApi.LeerLog(File.ReadAllText(Log)).Count); // las llamadas cuentan aunque fallen
    }

    [Fact]
    public async Task Sin_conexion_cada_archivo_queda_con_fecha_de_error()
    {
        _responder = _ => new RespuestaApi(null, null, "No such host is known");
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
        Assert.All(fechas.Values, f => Assert.Equal(ConsultaFechas.SinFecha, f));
    }

    [Fact]
    public async Task Archivo_sin_commits_queda_con_fecha_de_error()
    {
        _responder = url => url.Contains("path=Otros.txt") ? new RespuestaApi(200, "[]", null) : Ok("2026-11-28T09:30:15Z");
        var fechas = await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(ConsultaFechas.SinFecha, fechas["Otros.txt"]);
        Assert.Equal(12, _urls.Count);
    }

    [Fact]
    public async Task Cache_ilegible_se_ignora_y_se_llama()
    {
        File.WriteAllText(Cache, "{ roto");
        await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
    }

    [Fact]
    public async Task Log_ilegible_se_ignora_y_se_rehace()
    {
        File.WriteAllText(Log, "no es json");
        await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(12, _urls.Count);
        Assert.Equal(12, LimiteApi.LeerLog(File.ReadAllText(Log)).Count);
    }

    [Fact]
    public async Task Si_se_cancela_las_llamadas_hechas_quedan_en_el_log()
    {
        using var cts = new CancellationTokenSource();
        _responder = url =>
        {
            if (url.Contains("path=global.cfg")) cts.Cancel();
            return Ok("2026-11-28T09:30:15Z");
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Crear().ObtenerAsync(Nombres, cts.Token));
        Assert.Equal(3, LimiteApi.LeerLog(File.ReadAllText(Log)).Count);
    }

    [Fact]
    public async Task La_marca_de_la_cache_es_la_hora_de_inicio_de_la_ejecucion()
    {
        await Crear().ObtenerAsync(Nombres, default);
        Assert.Equal(Ahora, LimiteApi.LeerCache(File.ReadAllText(Cache)).Marca);
    }
}

public class FavoritosTests
{
    private static string[] L(params string[] lineas) => lineas;

    [Fact]
    public void Fila_nueva_del_repo_se_anade_al_final_con_su_columna_4_vacia()
    {
        var r = Favoritos.Fusionar(L("Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA"), L("Yokai,1.1.1.1,True,", "Zotzuko,zotzuko.test,False,"));
        Assert.Equal(new[] { "Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA", "Zotzuko,zotzuko.test,False," }, r.Lineas);
        Assert.Equal(new[] { "Zotzuko" }, r.Anadidos);
        Assert.Empty(r.Renombrados);
        Assert.True(r.HayCambios);
    }

    [Fact]
    public void Renombre_cambia_solo_el_nombre_y_conserva_columnas_3_y_4()
    {
        var r = Favoritos.Fusionar(L("Viejo,1.1.1.1,True,SECRETO-DE-PRUEBA"), L("Nuevo,1.1.1.1,False,"));
        Assert.Equal(new[] { "Nuevo,1.1.1.1,True,SECRETO-DE-PRUEBA" }, r.Lineas);
        Assert.Equal(new[] { "Nuevo" }, r.Renombrados);
        Assert.Empty(r.Anadidos);
    }

    [Fact]
    public void Direccion_sin_distinguir_mayusculas_y_con_espacios()
    {
        var r = Favoritos.Fusionar(L("Yokai, Servidor.Test ,True,PRUEBA"), L("Yokai,servidor.test,False,"));
        Assert.False(r.HayCambios);
        Assert.Equal(new[] { "Yokai, Servidor.Test ,True,PRUEBA" }, r.Lineas);
    }

    [Fact]
    public void Mismo_nombre_con_otra_capitalizacion_si_cuenta_como_renombre()
    {
        var r = Favoritos.Fusionar(L("yokai,1.1.1.1,True,P"), L("Yokai,1.1.1.1,True,"));
        Assert.Equal(new[] { "Yokai,1.1.1.1,True,P" }, r.Lineas);
        Assert.Equal(new[] { "Yokai" }, r.Renombrados);
    }

    [Fact]
    public void Sin_cambios_no_hay_cambios()
    {
        var r = Favoritos.Fusionar(L("A,a.test,True,P1", "B,b.test,False,P2"), L("A,a.test,True,", "B,b.test,False,"));
        Assert.False(r.HayCambios);
    }

    [Fact]
    public void La_marca_de_defecto_local_se_conserva_y_la_fila_nueva_no_la_trae()
    {
        var r = Favoritos.Fusionar(L("A,a.test,True,P"), L("N,n.test,True,"));
        Assert.Equal(new[] { "A,a.test,True,P", "N,n.test,False," }, r.Lineas);
    }

    [Fact]
    public void Sin_defecto_local_la_fila_nueva_trae_la_suya()
    {
        var r = Favoritos.Fusionar(L("A,a.test,False,P"), L("N,n.test,True,"));
        Assert.Equal(new[] { "A,a.test,False,P", "N,n.test,True," }, r.Lineas);
    }

    [Fact]
    public void Solo_una_fila_nueva_puede_llevar_el_defecto()
    {
        var r = Favoritos.Fusionar(L("A,a.test,False,"), L("N1,n1.test,True,", "N2,n2.test,True,"));
        Assert.Equal(new[] { "A,a.test,False,", "N1,n1.test,True,", "N2,n2.test,False," }, r.Lineas);
    }

    [Fact]
    public void Las_filas_locales_que_no_estan_en_el_repo_se_conservan_y_en_su_orden()
    {
        var r = Favoritos.Fusionar(L("Mio,mio.test,False,PRIVADA", "A,a.test,True,P"), L("A,a.test,True,"));
        Assert.Equal(new[] { "Mio,mio.test,False,PRIVADA", "A,a.test,True,P" }, r.Lineas);
        Assert.False(r.HayCambios);
    }

    [Fact]
    public void Lineas_vacias_y_filas_ilegibles_del_repo_se_ignoran()
    {
        var r = Favoritos.Fusionar(L("A,a.test,True,P", "", "  "), L("", "solo-una-columna", "X,,True,", "N,n.test,False,"));
        Assert.Equal(new[] { "A,a.test,True,P", "N,n.test,False," }, r.Lineas);
    }

    [Fact]
    public void Fila_del_repo_con_tres_columnas_se_completa_a_cuatro()
    {
        var r = Favoritos.Fusionar(L("A,a.test,True,P"), L("N,n.test,False"));
        Assert.Equal(new[] { "A,a.test,True,P", "N,n.test,False," }, r.Lineas);
    }

    [Fact]
    public void Una_fila_borrada_del_repo_no_se_borra_en_local()
    {
        var r = Favoritos.Fusionar(L("A,a.test,True,P", "B,b.test,False,Q"), L("A,a.test,True,"));
        Assert.Equal(2, r.Lineas.Count);
    }

    // === Con archivos ===

    private static string Temporal()
    {
        var c = Path.Combine(Path.GetTempPath(), "yokai-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(c);
        return c;
    }

    [Fact]
    public void Sin_archivo_local_se_copia_el_del_repo()
    {
        var c = Temporal();
        try
        {
            var repo = Path.Combine(c, "repo.csv");
            var local = Path.Combine(c, "local.csv");
            File.WriteAllText(repo, "Yokai,1.1.1.1,True,\r\n");
            Assert.Null(Favoritos.FusionarArchivos(repo, local));
            Assert.Equal("Yokai,1.1.1.1,True,\r\n", File.ReadAllText(local));
        }
        finally { Directory.Delete(c, true); }
    }

    [Fact]
    public void Escribe_utf8_sin_bom_con_crlf_y_conserva_la_columna_4()
    {
        var c = Temporal();
        try
        {
            var repo = Path.Combine(c, "repo.csv");
            var local = Path.Combine(c, "local.csv");
            File.WriteAllText(repo, "Yokai,1.1.1.1,True,\r\nZotzuko,z.test,False,\r\nÑandú,n.test,False,\r\n", new UTF8Encoding(false));
            File.WriteAllText(local, "Yokai,1.1.1.1,False,SECRETO-DE-PRUEBA\nOtro,o.test,True,OTRO-SECRETO\n", new UTF8Encoding(false));
            var r = Favoritos.FusionarArchivos(repo, local);
            Assert.NotNull(r);
            Assert.Equal(new[] { "Zotzuko", "Ñandú" }, r!.Anadidos);

            var bytes = File.ReadAllBytes(local);
            Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF);
            Assert.Equal(
                "Yokai,1.1.1.1,False,SECRETO-DE-PRUEBA\r\nOtro,o.test,True,OTRO-SECRETO\r\nZotzuko,z.test,False,\r\nÑandú,n.test,False,\r\n",
                new UTF8Encoding(false).GetString(bytes));
            Assert.False(File.Exists(local + ".nuevo"));
        }
        finally { Directory.Delete(c, true); }
    }

    [Fact]
    public void Sin_cambios_no_se_toca_el_archivo_local()
    {
        var c = Temporal();
        try
        {
            var repo = Path.Combine(c, "repo.csv");
            var local = Path.Combine(c, "local.csv");
            File.WriteAllText(repo, "Yokai,1.1.1.1,True,\r\n");
            File.WriteAllText(local, "Yokai,1.1.1.1,True,PRUEBA"); // sin salto de línea final: si se reescribiera, cambiaría
            var antes = File.ReadAllBytes(local);
            var fecha = new DateTime(2026, 1, 2, 3, 4, 5);
            File.SetLastWriteTime(local, fecha);
            var r = Favoritos.FusionarArchivos(repo, local);
            Assert.False(r!.HayCambios);
            Assert.Equal(antes, File.ReadAllBytes(local));
            Assert.Equal(fecha, File.GetLastWriteTime(local));
        }
        finally { Directory.Delete(c, true); }
    }
}
