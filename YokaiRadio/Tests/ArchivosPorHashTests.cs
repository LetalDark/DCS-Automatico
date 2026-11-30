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
    public void La_url_es_el_raw_de_main_sin_api() =>
        Assert.Equal("https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/Global.txt", ArchivosGrupo.UrlRaw("Global.txt"));

    [Fact]
    public void Sha256_conocido()
    {
        // SHA-256 de "abc" (vector de la norma FIPS 180)
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ArchivosGrupo.Sha256(Encoding.ASCII.GetBytes("abc")));
    }

    private static readonly ArchivoGrupo Obligatorio = new("Tripulacion.txt", true);
    private static readonly ArchivoGrupo Opcional = new("global.cfg", false);

    // --- Obligatorios: solo cuenta el contenido ---

    [Fact]
    public void Obligatorio_sin_copia_local_se_instala() =>
        Assert.Equal(DecisionArchivo.Instalar, ArchivosGrupo.Decidir(Obligatorio, null, "aa", null));

    [Fact]
    public void Obligatorio_igual_no_se_toca() =>
        Assert.Equal(DecisionArchivo.SinCambios, ArchivosGrupo.Decidir(Obligatorio, "aa", "aa", null));

    [Fact]
    public void Obligatorio_distinto_se_sustituye() =>
        Assert.Equal(DecisionArchivo.Sustituir, ArchivosGrupo.Decidir(Obligatorio, "aa", "bb", null));

    [Fact]
    public void La_comparacion_no_distingue_mayusculas_del_hex() =>
        Assert.Equal(DecisionArchivo.SinCambios, ArchivosGrupo.Decidir(Obligatorio, "AB", "ab", null));

    [Fact]
    public void Obligatorio_distinto_se_sustituye_aunque_haya_memoria() =>
        Assert.Equal(DecisionArchivo.Sustituir, ArchivosGrupo.Decidir(Obligatorio, "aa", "bb", "bb"));

    // --- Opcionales: se preguntan solo si el repo cambio desde la ultima vez ---

    [Fact]
    public void Opcional_sin_copia_local_se_instala_sin_preguntar() =>
        Assert.Equal(DecisionArchivo.Instalar, ArchivosGrupo.Decidir(Opcional, null, "aa", null));

    [Fact]
    public void Opcional_igual_no_se_toca() =>
        Assert.Equal(DecisionArchivo.SinCambios, ArchivosGrupo.Decidir(Opcional, "aa", "aa", "zz"));

    [Fact]
    public void Opcional_distinto_sin_memoria_se_toma_como_base_sin_preguntar() =>
        Assert.Equal(DecisionArchivo.TomarComoBase, ArchivosGrupo.Decidir(Opcional, "mio", "repo", null));

    [Fact]
    public void Opcional_distinto_con_el_mismo_repo_ya_ofrecido_no_pregunta() =>
        Assert.Equal(DecisionArchivo.SinCambios, ArchivosGrupo.Decidir(Opcional, "mio", "repo", "repo"));

    [Fact]
    public void Opcional_distinto_con_el_repo_cambiado_pregunta() =>
        Assert.Equal(DecisionArchivo.Preguntar, ArchivosGrupo.Decidir(Opcional, "mio", "repo2", "repo1"));

    [Theory]
    [InlineData(false, true, true)]   // opcional que ya existe: pregunta
    [InlineData(false, false, false)] // opcional que no existe: se instala sin preguntar
    [InlineData(true, true, false)]   // obligatorio: nunca pregunta
    [InlineData(true, false, false)]
    public void Solo_el_opcional_existente_pregunta(bool obligatorio, bool existe, bool pregunta) =>
        Assert.Equal(pregunta, ArchivosGrupo.PideConfirmacion(new ArchivoGrupo("x", obligatorio), existe));
}

public class HashesVistosTests
{
    [Fact]
    public void Ida_y_vuelta()
    {
        var d = new Dictionary<string, string> { ["global.cfg"] = "aa", ["default.cfg"] = "bb" };
        var leido = HashesVistos.Leer(HashesVistos.Escribir(d));
        Assert.Equal("aa", leido["GLOBAL.cfg"]); // sin distinguir mayúsculas
        Assert.Equal(2, leido.Count);
    }

    [Fact]
    public void Sin_Hashes_esta_vacio() => Assert.Empty(HashesVistos.Leer("{\"Otra\":1}"));

    [Fact]
    public void Json_invalido_lanza() => Assert.ThrowsAny<Exception>(() => HashesVistos.Leer("{ roto"));
}

/// <summary>ActualizadorArchivos con un "GitHub" falso (contenido por nombre) y una carpeta Client temporal: sin red.</summary>
public sealed class ActualizadorArchivosTests : IDisposable
{
    private readonly string _cliente = Path.Combine(Path.GetTempPath(), "yk-test-" + Guid.NewGuid().ToString("N"), "Client");
    private readonly InterfazFalsa _ui = new();
    private readonly Dictionary<string, string> _repo = new(); // nombre -> contenido en main
    private readonly List<string> _pedidos = new();
    private Func<string, RespuestaArchivo>? _respuesta;       // para forzar fallos
    private static readonly Encoding Utf8 = new UTF8Encoding(false);

    public ActualizadorArchivosTests()
    {
        Directory.CreateDirectory(_cliente);
        foreach (var a in ArchivosGrupo.Lista) _repo[a.Nombre] = $"repo:{a.Nombre}\r\n";
        _repo["FavouriteServers.csv"] = "Yokai,1.1.1.1,True,\r\n";
    }

    public void Dispose() { try { Directory.Delete(Path.GetDirectoryName(_cliente)!, true); } catch { } }

    private string Ruta(string nombre) => Path.Combine(_cliente, nombre);
    private void Local(string nombre, string contenido) => File.WriteAllBytes(Ruta(nombre), Utf8.GetBytes(contenido));
    private string Leer(string nombre) => Utf8.GetString(File.ReadAllBytes(Ruta(nombre)));
    private RespuestaArchivo Bien(string nombre) => new(Utf8.GetBytes(_repo[nombre]), 200, null);

    private Task<ResultadoArchivos> Ejecutar()
    {
        var a = new ActualizadorArchivos(_ui, _cliente, (url, _) =>
        {
            _pedidos.Add(url);
            var nombre = url[(url.LastIndexOf('/') + 1)..];
            if (_respuesta is not null) return Task.FromResult(_respuesta(nombre));
            return Task.FromResult(_repo.ContainsKey(nombre) ? Bien(nombre) : new RespuestaArchivo(null, 404, "HTTP 404 Not Found"));
        });
        return a.EjecutarAsync(default);
    }

    /// <summary>Los doce archivos (CSV y .cfg incluidos) ya iguales al repo.</summary>
    private void TodoAlDia()
    {
        foreach (var a in ArchivosGrupo.Lista) Local(a.Nombre, _repo[a.Nombre]);
    }

    [Fact]
    public async Task Todo_igual_no_escribe_nada_y_pide_los_doce_al_raw()
    {
        TodoAlDia();
        var antes = ArchivosGrupo.Lista.ToDictionary(a => a.Nombre, a => File.GetLastWriteTimeUtc(Ruta(a.Nombre)));
        await Task.Delay(30);
        var r = await Ejecutar();
        Assert.Equal(0, r.Actualizados);
        Assert.Empty(r.Fallidos);
        Assert.False(r.SinDatos);
        Assert.Equal(12, _pedidos.Count);
        Assert.All(_pedidos, u => Assert.StartsWith("https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/", u));
        Assert.DoesNotContain(_pedidos, u => u.Contains("api.github.com"));
        foreach (var a in ArchivosGrupo.Lista) Assert.Equal(antes[a.Nombre], File.GetLastWriteTimeUtc(Ruta(a.Nombre)));
        Assert.Contains((Paso.Archivos, EstadoPaso.Hecho), _ui.Pasos);
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task Obligatorio_distinto_se_sustituye()
    {
        TodoAlDia();
        Local("Tripulacion.txt", "version vieja");
        var r = await Ejecutar();
        Assert.Equal(1, r.Actualizados);
        Assert.Equal(_repo["Tripulacion.txt"], Leer("Tripulacion.txt"));
        Assert.False(File.Exists(Ruta("Tripulacion.txt.part")));
    }

    [Fact]
    public async Task Obligatorio_que_falta_se_instala()
    {
        TodoAlDia();
        File.Delete(Ruta("Otros.txt"));
        var r = await Ejecutar();
        Assert.Equal(1, r.Actualizados);
        Assert.Equal(_repo["Otros.txt"], Leer("Otros.txt"));
    }

    [Fact]
    public async Task Sin_ningun_archivo_local_se_instalan_los_doce()
    {
        var r = await Ejecutar();
        Assert.Equal(12, r.Actualizados);
        foreach (var a in ArchivosGrupo.Lista) Assert.Equal(_repo[a.Nombre], Leer(a.Nombre));
        Assert.Empty(_ui.Avisos); // los opcionales que no existen no preguntan
    }

    [Fact]
    public async Task Fallo_de_red_en_un_archivo_deja_el_local_y_no_es_un_aviso()
    {
        TodoAlDia();
        Local("Flotas.txt", "version vieja");
        _respuesta = n => n == "Flotas.txt" ? new RespuestaArchivo(null, null, "sin red") : Bien(n);
        var r = await Ejecutar();
        Assert.Equal("version vieja", Leer("Flotas.txt"));
        Assert.Equal(1, r.SinComprobar);
        Assert.Empty(r.Fallidos); // existe en local: la radio funciona
        Assert.False(r.SinDatos);
        Assert.Equal(12, _pedidos.Count);
    }

    [Fact]
    public async Task Fallo_en_un_archivo_que_no_existe_en_local_se_cuenta_como_fallido()
    {
        TodoAlDia();
        File.Delete(Ruta("Naves.txt"));
        _respuesta = n => n == "Naves.txt" ? new RespuestaArchivo(null, 500, "HTTP 500") : Bien(n);
        var r = await Ejecutar();
        Assert.Equal(new[] { "Naves.txt" }, r.Fallidos);
        Assert.False(File.Exists(Ruta("Naves.txt")));
        Assert.Contains((Paso.Archivos, EstadoPaso.Error), _ui.Pasos);
    }

    [Fact]
    public async Task Sin_red_se_corta_tras_dos_fallos_y_no_se_toca_nada()
    {
        TodoAlDia();
        Local("Tripulacion.txt", "version vieja");
        _respuesta = _ => new RespuestaArchivo(null, null, "sin red");
        var r = await Ejecutar();
        Assert.Equal(2, _pedidos.Count); // no espera por los 10 restantes
        Assert.True(r.SinDatos);
        Assert.Empty(r.Fallidos);
        Assert.Equal(0, r.Actualizados);
        Assert.Equal("version vieja", Leer("Tripulacion.txt"));
        Assert.Contains((Paso.Archivos, EstadoPaso.Omitido), _ui.Pasos);
    }

    [Fact]
    public async Task Sin_red_y_sin_archivos_locales_los_que_faltan_son_fallidos()
    {
        _respuesta = _ => new RespuestaArchivo(null, null, "sin red");
        var r = await Ejecutar();
        Assert.Equal(12, r.Fallidos.Count);
        Assert.Equal(2, _pedidos.Count);
    }

    [Fact]
    public async Task Un_fallo_suelto_no_corta_el_resto()
    {
        TodoAlDia();
        _respuesta = n => n == "Global.txt" ? new RespuestaArchivo(null, null, "sin red") : Bien(n);
        await Ejecutar();
        Assert.Equal(12, _pedidos.Count);
    }

    [Fact]
    public async Task Respuesta_vacia_no_pisa_el_archivo()
    {
        TodoAlDia();
        Local("Terrestre.txt", "contenido bueno");
        _respuesta = n => n == "Terrestre.txt" ? new RespuestaArchivo(Array.Empty<byte>(), 200, null) : Bien(n);
        var r = await Ejecutar();
        Assert.Equal("contenido bueno", Leer("Terrestre.txt"));
        Assert.Equal(1, r.SinComprobar);
    }

    [Fact]
    public async Task Un_404_deja_el_archivo_como_esta_sin_error()
    {
        TodoAlDia();
        Local("Otros.txt", "mio");
        _repo.Remove("Otros.txt");
        var r = await Ejecutar();
        Assert.Equal("mio", Leer("Otros.txt"));
        Assert.Empty(r.Fallidos);
        Assert.Equal(0, r.SinComprobar);
    }

    // --- CSV ---

    [Fact]
    public async Task Csv_distinto_se_fusiona_y_conserva_la_contrasena_local()
    {
        TodoAlDia();
        _repo["FavouriteServers.csv"] = "Yokai,1.1.1.1,True,\r\nNuevo,n.test,False,\r\n";
        Local("FavouriteServers.csv", "Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA\r\n");
        var r = await Ejecutar();
        Assert.Equal(1, r.Actualizados);
        Assert.Equal("Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA\r\nNuevo,n.test,False,\r\n", Leer("FavouriteServers.csv"));
        Assert.False(File.Exists(Ruta("FavouriteServers.csv.repo")));
    }

    [Fact]
    public async Task Csv_con_contrasena_local_pero_sin_filas_nuevas_no_se_toca()
    {
        TodoAlDia();
        Local("FavouriteServers.csv", "Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA"); // difiere por la columna 4 y el salto final
        var antes = File.GetLastWriteTimeUtc(Ruta("FavouriteServers.csv"));
        await Task.Delay(30);
        var r = await Ejecutar();
        Assert.Equal(0, r.Actualizados);
        Assert.Equal("Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA", Leer("FavouriteServers.csv"));
        Assert.Equal(antes, File.GetLastWriteTimeUtc(Ruta("FavouriteServers.csv")));
    }

    [Fact]
    public async Task Csv_con_fallo_de_red_se_deja_igual()
    {
        TodoAlDia();
        Local("FavouriteServers.csv", "Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA");
        _respuesta = n => n == "FavouriteServers.csv" ? new RespuestaArchivo(null, null, "sin red") : Bien(n);
        var r = await Ejecutar();
        Assert.Equal("Yokai,1.1.1.1,True,SECRETO-DE-PRUEBA", Leer("FavouriteServers.csv"));
        Assert.Equal(1, r.SinComprobar);
    }

    [Fact]
    public async Task Csv_que_falta_se_copia_tal_cual()
    {
        TodoAlDia();
        File.Delete(Ruta("FavouriteServers.csv"));
        var r = await Ejecutar();
        Assert.Equal(1, r.Actualizados);
        Assert.Equal(_repo["FavouriteServers.csv"], Leer("FavouriteServers.csv"));
    }

    // --- .cfg opcionales ---

    private string Memoria => Ruta(HashesVistos.NombreArchivo);

    [Fact]
    public async Task Cfg_propio_sin_memoria_no_pregunta_ni_se_toca_y_se_apunta_la_base()
    {
        TodoAlDia();
        Local("global.cfg", "ajustes del usuario");
        Local("default.cfg", _repo["default.cfg"]);
        var r = await Ejecutar();
        Assert.Equal("ajustes del usuario", Leer("global.cfg"));
        Assert.Equal(0, r.Actualizados);
        Assert.Empty(_ui.Avisos);
        var vistos = HashesVistos.Leer(File.ReadAllText(Memoria));
        Assert.Equal(ArchivosGrupo.Sha256(Utf8.GetBytes(_repo["global.cfg"])), vistos["global.cfg"]);
    }

    [Fact]
    public async Task Cfg_propio_con_el_mismo_repo_ya_visto_no_vuelve_a_preguntar()
    {
        TodoAlDia();
        Local("global.cfg", "ajustes del usuario");
        await Ejecutar();
        await Ejecutar();
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task Cfg_con_el_repo_cambiado_pregunta_y_si_se_acepta_se_sustituye()
    {
        TodoAlDia();
        Local("global.cfg", "ajustes del usuario");
        await Ejecutar(); // punto de partida
        _repo["global.cfg"] = "repo nuevo";
        _ui.Elecciones.Enqueue(0); // [Sí]
        var r = await Ejecutar();
        Assert.Single(_ui.Avisos);
        Assert.Contains("global.cfg es opcional", _ui.Avisos[0].Texto);
        Assert.Equal(new[] { "Sí", "No" }, _ui.Avisos[0].Botones);
        Assert.Equal(1, r.Actualizados);
        Assert.Equal("repo nuevo", Leer("global.cfg"));
    }

    [Fact]
    public async Task Cfg_con_el_repo_cambiado_y_rechazado_no_se_toca_ni_se_vuelve_a_preguntar()
    {
        TodoAlDia();
        Local("global.cfg", "ajustes del usuario");
        await Ejecutar();
        _repo["global.cfg"] = "repo nuevo";
        _ui.Elecciones.Enqueue(1); // [No]
        var r = await Ejecutar();
        Assert.Equal(1, r.Rechazados);
        Assert.Equal("ajustes del usuario", Leer("global.cfg"));
        await Ejecutar();
        Assert.Single(_ui.Avisos); // la segunda vez no
    }

    [Fact]
    public async Task Cfg_que_falta_se_instala_sin_preguntar()
    {
        TodoAlDia();
        File.Delete(Ruta("global.cfg"));
        File.Delete(Ruta("default.cfg"));
        var r = await Ejecutar();
        Assert.Equal(2, r.Actualizados);
        Assert.Equal(_repo["default.cfg"], Leer("default.cfg"));
        Assert.Empty(_ui.Avisos);
    }

    [Fact]
    public async Task Memoria_ilegible_se_ignora_y_se_rehace()
    {
        TodoAlDia();
        Local("global.cfg", "ajustes del usuario");
        File.WriteAllText(Memoria, "{ roto");
        await Ejecutar();
        Assert.Empty(_ui.Avisos);
        Assert.NotEmpty(HashesVistos.Leer(File.ReadAllText(Memoria)));
    }

    [Fact]
    public async Task Sin_red_no_se_escribe_la_memoria()
    {
        TodoAlDia();
        _respuesta = _ => new RespuestaArchivo(null, null, "sin red");
        await Ejecutar();
        Assert.False(File.Exists(Memoria));
    }
}
