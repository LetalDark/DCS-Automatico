using YokaiRadio.Logica;

namespace YokaiRadio.Tests;

/// <summary>Entrega 1d, parte pura: gating por versión, nombre de global.cfg, argumentos y lectura de las líneas nuevas del fork.</summary>
public class Conexion1dTests
{
    [Theory]
    [InlineData("2.4.1.0-sc.4", true)]
    [InlineData("2.4.1.0-sc.4-nombre", true)]   // el ProductVersion de un build con sufijo detrás cuenta como sc.4
    [InlineData("2.4.1.0-sc.4-oculto", true)]
    [InlineData("2.4.1.0-sc.10", true)]
    [InlineData("2.4.1.0-sc.5", true)]
    [InlineData("2.4.2.0-sc.1", true)]
    [InlineData("2.5.0.0-sc.1", true)]
    [InlineData("2.4.1.0-sc.3", false)]
    [InlineData("2.4.1.0-sc.3-oculto", false)]
    [InlineData("2.4.1.0-sc.0", false)]
    [InlineData("2.4.0.0-sc.9", false)]
    [InlineData("2.4.1.0", false)]
    [InlineData("2.4.1.0-SC.4", false)]          // como el ps1: -SC. no cuenta
    [InlineData("", false)]
    [InlineData(null, false)]
    public void EsForkOculto_desde_sc4_con_o_sin_sufijo(string? version, bool esperado) =>
        Assert.Equal(esperado, Conexion.EsForkOculto(version));

    [Fact]
    public void El_camino_de_sc3_sigue_igual_que_en_1c()
    {
        Assert.True(Conexion.EsForkEamFavorito("2.4.1.0-sc.3"));
        Assert.True(Conexion.EsForkEamFavorito("2.4.1.0-sc.4-nombre"));
        Assert.False(Conexion.EsForkOculto("2.4.1.0-sc.3"));
        Assert.Equal("2.4.1.0-sc.3", Conexion.MinimaForkEam);
        Assert.Equal("2.4.1.0-sc.4", Conexion.MinimaForkOculto);
    }

    [Theory]
    [InlineData("LastSeenName=LetalOne", "LetalOne")]
    [InlineData("LastSeenName = LetalOne ", "LetalOne")]
    [InlineData("lastseenname=Piloto", "Piloto")]
    [InlineData("LastSeenName=\"Mi Nombre\"", "Mi Nombre")]   // SharpConfig entrecomilla los nombres con espacios
    [InlineData("LastSeenName=", null)]
    [InlineData("LastSeenName=   ", null)]
    [InlineData("LastSeenName=\"\"", null)]
    [InlineData("LastSeenName=\" \"", null)]
    public void LeerNombre_quita_comillas_y_espacios_y_vacio_es_null(string linea, string? esperado) =>
        Assert.Equal(esperado, Conexion.LeerNombre(new[] { "[Client Settings]", linea, "LastServer=1.2.3.4" }));

    [Fact]
    public void LeerNombre_sin_linea_o_sin_lineas_es_null_y_no_confunde_otras_claves()
    {
        Assert.Null(Conexion.LeerNombre(Array.Empty<string>()));
        Assert.Null(Conexion.LeerNombre(new[] { "[Client Settings]", "LastServer=1.2.3.4", "MyLastSeenName=otro", "LastSeenNameX=otro" }));
        Assert.Equal("Primero", Conexion.LeerNombre(new[] { "LastSeenName=Primero", "LastSeenName=Segundo" }));
    }

    [Theory]
    [InlineData("Piloto", null)]
    [InlineData("Piloto Uno", null)]
    [InlineData("O'Brien", null)]
    [InlineData("Ñandú-2", null)]
    [InlineData("", "Escribe un nombre.")]
    [InlineData("   ", "Escribe un nombre.")]
    [InlineData(null, "Escribe un nombre.")]
    [InlineData("Con\"comillas", "El nombre no puede llevar comillas ni los signos ; # =")]
    [InlineData("a;b", "El nombre no puede llevar comillas ni los signos ; # =")]
    [InlineData("a#b", "El nombre no puede llevar comillas ni los signos ; # =")]
    [InlineData("a=b", "El nombre no puede llevar comillas ni los signos ; # =")]
    public void NombreNoValido(string? nombre, string? error) => Assert.Equal(error, Conexion.NombreNoValido(nombre));

    [Theory]
    [InlineData("Apodo")]
    [InlineData("apodo")]
    [InlineData("APODO")]
    [InlineData(" apodo ")]
    public void NombreNoValido_rechaza_el_nombre_por_defecto_Apodo(string nombre) =>
        Assert.Equal("Pon otro nombre, no \"Apodo\".", Conexion.NombreNoValido(nombre));

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("   ", true)]
    [InlineData("Apodo", true)]
    [InlineData("apodo ", true)]
    [InlineData("APODO", true)]
    [InlineData("Piloto", false)]
    [InlineData("Apodo2", false)]      // solo el marcador exacto
    [InlineData("Mi Apodo", false)]
    public void FaltaNombre_vacio_en_blanco_o_Apodo(string? nombre, bool falta) => Assert.Equal(falta, Conexion.FaltaNombre(nombre));

    [Fact]
    public void NombreNoValido_largo_y_con_control()
    {
        Assert.Null(Conexion.NombreNoValido(new string('a', 40)));
        Assert.NotNull(Conexion.NombreNoValido(new string('a', 41)));
        Assert.NotNull(Conexion.NombreNoValido("a\nb"));
        Assert.DoesNotContain("EAM", Conexion.NombreNoValido("a;b")!);
    }

    [Fact]
    public void ArgumentosOculto_siempre_eam_y_oculto_y_eamNombre_solo_si_se_pidio()
    {
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar" }, Conexion.ArgumentosOculto(null));
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar" }, Conexion.ArgumentosOculto(""));
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar" }, Conexion.ArgumentosOculto("  "));
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar", "-eamNombre=Mi Nombre" }, Conexion.ArgumentosOculto(" Mi Nombre "));
    }

    [Theory]
    [InlineData("conectado como Piloto", Conexion.ResultadoEam.Conectado)]
    [InlineData("no conectado (contrasena incorrecta)", Conexion.ResultadoEam.ContrasenaIncorrecta)]
    [InlineData("no conectado (contrasena incorrecta?)", Conexion.ResultadoEam.ContrasenaIncorrecta)]
    [InlineData("no disponible (servidor inaccesible: sin conexion, sin red o version incompatible)", Conexion.ResultadoEam.ServidorInaccesible)]
    [InlineData("no disponible (servidor inaccesible: direccion no valida)", Conexion.ResultadoEam.DireccionNoValida)]
    [InlineData("no disponible (EAM desactivado en el servidor)", Conexion.ResultadoEam.EamDesactivado)]
    [InlineData("no disponible (el servidor no ha respondido a la contrasena)", Conexion.ResultadoEam.SinRespuesta)]
    [InlineData("no disponible (tiempo agotado: sin resultado tras 55 s)", Conexion.ResultadoEam.TiempoAgotado)]
    [InlineData("no disponible (error inesperado al conectar)", Conexion.ResultadoEam.ErrorInesperado)]
    [InlineData("no disponible (ya hay otra instancia de SC-Radio abierta)", Conexion.ResultadoEam.OtraInstancia)]
    [InlineData("no disponible (algo que no conozco)", Conexion.ResultadoEam.NoDisponible)]
    [InlineData("no disponible (baneado del servidor)", Conexion.ResultadoEam.Baneado)]
    [InlineData("no disponible (expulsado del servidor)", Conexion.ResultadoEam.Expulsado)]
    [InlineData("NO DISPONIBLE (BANEADO DEL SERVIDOR)", Conexion.ResultadoEam.Baneado)]
    [InlineData("no disponible (baneado)", Conexion.ResultadoEam.NoDisponible)]           // sin la frase exacta: sigue siendo el "no disponible" de siempre
    [InlineData("no disponible", Conexion.ResultadoEam.NoDisponible)]                      // línea vieja sin paréntesis
    [InlineData("baneado del servidor", Conexion.ResultadoEam.Desconocido)]                // sin "no disponible" delante no es de este fork
    [InlineData("sin contrasena (ni en el favorito ni en SRS_EAM_PASSWORD)", Conexion.ResultadoEam.SinContrasena)]
    [InlineData("sin favorito (no hay ningun servidor favorito al que conectar)", Conexion.ResultadoEam.SinFavorito)]
    [InlineData("otra cosa", Conexion.ResultadoEam.Desconocido)]
    [InlineData("NO CONECTADO (CONTRASENA INCORRECTA)", Conexion.ResultadoEam.ContrasenaIncorrecta)]
    public void Clasificar_las_lineas_del_fork(string texto, Conexion.ResultadoEam esperado) =>
        Assert.Equal(esperado, Conexion.Clasificar(texto));

    [Fact]
    public void Las_lineas_nuevas_se_leen_del_log_con_el_mismo_buscador_de_siempre()
    {
        var inicio = new DateTime(2026, 11, 30, 13, 0, 0);
        var log = new[]
        {
            "2026-11-30 12:59:00.1000 | MainWindowViewModel | SC-Radio EAM: conectado como Viejo",
            "2026-11-30 13:00:03.2000 | MainWindowViewModel | SC-Radio: nombre EAM fijado por -eamNombre: Piloto Uno",
            "2026-11-30 13:00:04.5000 | MainWindowViewModel | SC-Radio EAM: no conectado (contrasena incorrecta)",
        };
        var texto = Conexion.BuscarResultadoEam(log, inicio);
        Assert.Equal("no conectado (contrasena incorrecta)", texto);
        Assert.Equal(Conexion.ResultadoEam.ContrasenaIncorrecta, Conexion.Clasificar(texto!));
        // la linea del nombre no es un resultado
        Assert.Null(Conexion.BuscarResultadoEam(new[] { log[1] }, inicio));
    }
}
