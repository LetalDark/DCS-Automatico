using System.Text;
using YokaiRadio.Logica;

namespace YokaiRadio.Tests;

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

    // === Vaciar la contraseña de un favorito (1.0.6) ===

    [Fact]
    public void Vaciar_solo_las_filas_de_esa_direccion_y_no_toca_las_demas()
    {
        var (lineas, n) = Favoritos.VaciarContrasena(L("A,a.test,True,P1", "B,b.test,False,P2", "raro", "C,a.test:6000,False,P3"), "a.test");
        Assert.Equal(1, n);
        Assert.Equal(new[] { "A,a.test,True,", "B,b.test,False,P2", "raro", "C,a.test:6000,False,P3" }, lineas);
    }

    [Fact]
    public void Vaciar_compara_como_SC_Radio_sin_mayusculas_y_con_puerto_5002_por_defecto()
    {
        var (lineas, n) = Favoritos.VaciarContrasena(L("A,A.Test,True,P1", "B, a.test:5002 ,False,P2"), "a.test");
        Assert.Equal(2, n);
        Assert.Equal(new[] { "A,A.Test,True,", "B, a.test:5002 ,False," }, lineas);
    }

    [Fact]
    public void Vaciar_quita_tambien_lo_que_hubiera_despues_de_la_columna_4()
    {
        var (lineas, n) = Favoritos.VaciarContrasena(L("A,a.test,True,P,sobra"), "a.test");
        Assert.Equal(1, n);
        Assert.Equal(new[] { "A,a.test,True," }, lineas);
    }

    [Fact]
    public void Vaciar_una_fila_sin_contrasena_o_sin_defecto_valido_no_cuenta()
    {
        var (lineas, n) = Favoritos.VaciarContrasena(L("A,a.test,True,", "B,a.test,True", "C,a.test,quiza,P"), "a.test");
        Assert.Equal(0, n);
        Assert.Equal(new[] { "A,a.test,True,", "B,a.test,True", "C,a.test,quiza,P" }, lineas);
    }

    [Fact]
    public void Vaciar_en_archivo_reescribe_como_SC_Radio_y_sin_cambios_no_toca_el_archivo()
    {
        var c = Temporal();
        try
        {
            var f = Path.Combine(c, "FavouriteServers.csv");
            File.WriteAllText(f, "A,a.test,True,P1\r\nB,b.test,False,\r\n", new UTF8Encoding(false));
            Assert.Equal(1, Favoritos.VaciarContrasenaEnArchivo(f, "a.test"));
            var bytes = File.ReadAllBytes(f);
            Assert.Equal("A,a.test,True,\r\nB,b.test,False,\r\n", new UTF8Encoding(false).GetString(bytes));
            Assert.False(bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB);   // sin BOM
            Assert.False(File.Exists(f + ".nuevo"));

            var antes = File.GetLastWriteTimeUtc(f);
            Assert.Equal(0, Favoritos.VaciarContrasenaEnArchivo(f, "a.test"));
            Assert.Equal(antes, File.GetLastWriteTimeUtc(f));
            Assert.Equal(0, Favoritos.VaciarContrasenaEnArchivo(Path.Combine(c, "no-existe.csv"), "a.test"));
        }
        finally { Directory.Delete(c, true); }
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
