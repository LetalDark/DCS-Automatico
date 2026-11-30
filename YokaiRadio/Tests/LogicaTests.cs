using YokaiRadio.Logica;

namespace YokaiRadio.Tests;

public class VersionesTests
{
    [Theory]
    [InlineData("2.4.1.0-sc.3", true)]
    [InlineData("2.4.1.0-SC.3", true)]
    [InlineData("2.4.1.0", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void EsScRadio(string? v, bool esperado) => Assert.Equal(esperado, Versiones.EsScRadio(v));

    [Fact]
    public void Reinstalar_siempre_instala()
    {
        Assert.Equal(AccionInstalacion.Instalar, Versiones.Decidir(true, true, "2.4.1.0-sc.3", true, "2.4.1.0-sc.3"));
        Assert.Equal(AccionInstalacion.Instalar, Versiones.Decidir(true, false, null, false, null));
    }

    [Fact]
    public void No_instalado_instala_aunque_no_se_conozca_la_ultima() =>
        Assert.Equal(AccionInstalacion.Instalar, Versiones.Decidir(false, false, null, false, null));

    [Fact]
    public void Oficial_se_sustituye_sin_preguntar() =>
        Assert.Equal(AccionInstalacion.SustituirOficial, Versiones.Decidir(false, true, "2.4.1.0", true, "2.4.1.0-sc.3"));

    [Fact]
    public void Version_ilegible_cuenta_como_oficial() =>
        Assert.Equal(AccionInstalacion.SustituirOficial, Versiones.Decidir(false, true, null, true, "2.4.1.0-sc.3"));

    [Fact]
    public void Sin_ultima_conocida_no_se_toca_lo_instalado()
    {
        Assert.Equal(AccionInstalacion.Nada, Versiones.Decidir(false, true, "2.4.1.0", false, null));
        Assert.Equal(AccionInstalacion.Nada, Versiones.Decidir(false, true, "2.4.1.0-sc.2", false, null));
    }

    [Fact]
    public void Version_distinta_pregunta() =>
        Assert.Equal(AccionInstalacion.PreguntarActualizar, Versiones.Decidir(false, true, "2.4.1.0-sc.2", true, "2.4.1.0-sc.3"));

    [Fact]
    public void Misma_version_no_hace_nada()
    {
        Assert.Equal(AccionInstalacion.Nada, Versiones.Decidir(false, true, "2.4.1.0-sc.3", true, "2.4.1.0-sc.3"));
        Assert.Equal(AccionInstalacion.Nada, Versiones.Decidir(false, true, "2.4.1.0-SC.3", true, "2.4.1.0-sc.3"));
    }

    [Theory]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/tag/2.4.1.0-sc.3", "2.4.1.0-sc.3")]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/tag/2.4.1.0-sc.3/", "2.4.1.0-sc.3")]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/tag/v2.4.1.0-sc.3", "2.4.1.0-sc.3")]
    public void Parsea_la_redireccion(string url, string esperado) =>
        Assert.Equal(esperado, Versiones.ParsearVersionDeUri(new Uri(url)));

    [Theory]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/latest")]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases")]
    [InlineData("https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/tag/")]
    [InlineData("https://github.com/")]
    public void Redireccion_que_no_es_un_tag_da_null(string url) =>
        Assert.Null(Versiones.ParsearVersionDeUri(new Uri(url)));

    [Fact]
    public void Uri_nula_da_null() => Assert.Null(Versiones.ParsearVersionDeUri(null));

    [Fact]
    public void Url_de_descarga_como_el_ps1() =>
        Assert.Equal(
            "https://github.com/LetalDark/DCS-SimpleRadioStandalone/releases/download/2.4.1.0-sc.3/DCS-SimpleRadioStandalone-2.4.1.0-sc.3.zip",
            Versiones.UrlDescarga("LetalDark/DCS-SimpleRadioStandalone", "2.4.1.0-sc.3"));
}

public class FormatoTests
{
    [Fact]
    public void Con_total() =>
        Assert.Equal("123 / 283 MB · 12 MB/s", Formato.Progreso(123L * 1024 * 1024, 283L * 1024 * 1024, 12.2 * 1024 * 1024));

    [Fact]
    public void Velocidad_baja_con_un_decimal() =>
        Assert.Equal("5 / 283 MB · 1,5 MB/s", Formato.Progreso(5L * 1024 * 1024, 283L * 1024 * 1024, 1.5 * 1024 * 1024));

    [Fact]
    public void Sin_total() =>
        Assert.Equal("40 MB · 0,0 MB/s", Formato.Progreso(40L * 1024 * 1024, null, 0));
}

public class OpcionesTests
{
    [Fact]
    public void Sin_argumentos_todo_apagado()
    {
        var o = Opciones.Parsear(Array.Empty<string>());
        Assert.False(o.Reinstalar);
        Assert.False(o.SinAutoConexion);
        Assert.False(o.CambiarContrasenaEAM);
        Assert.Null(o.Raiz);
        Assert.Null(o.Repo);
        Assert.Empty(o.Desconocidos);
    }

    [Theory]
    [InlineData("-Reinstalar")]
    [InlineData("--reinstalar")]
    [InlineData("/REINSTALAR")]
    public void Acepta_los_estilos_de_guion(string a) => Assert.True(Opciones.Parsear(new[] { a }).Reinstalar);

    [Fact]
    public void Las_tres_opciones_del_ps1()
    {
        var o = Opciones.Parsear(new[] { "-Reinstalar", "-SinAutoConexion", "-CambiarContrasenaEAM" });
        Assert.True(o.Reinstalar);
        Assert.True(o.SinAutoConexion);
        Assert.True(o.CambiarContrasenaEAM);
    }

    [Fact]
    public void Raiz_y_repo_con_valor_separado_o_con_igual()
    {
        var o = Opciones.Parsear(new[] { "--raiz", @"C:\a b", "--repo=dueno/nombre" });
        Assert.Equal(@"C:\a b", o.Raiz);
        Assert.Equal("dueno/nombre", o.Repo);
    }

    [Fact]
    public void Lo_desconocido_se_apunta_y_no_rompe()
    {
        var o = Opciones.Parsear(new[] { "-Otra", "-Reinstalar" });
        Assert.True(o.Reinstalar);
        Assert.Equal(new[] { "-Otra" }, o.Desconocidos);
    }
}
