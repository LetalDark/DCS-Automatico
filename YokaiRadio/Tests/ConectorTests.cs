using System.Diagnostics;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Pantalla falsa: apunta lo que se le pide y contesta lo configurado. Nunca guarda la contraseña que devuelve.</summary>
internal sealed class InterfazFalsa : IInterfaz
{
    public string? Respuesta; // lo que escribe el usuario en la caja (null = [Sin EAM])
    public int Preguntas;
    public string? UltimaPregunta;
    public int Ocultada, Mostrada;
    public readonly List<string> Estados = new();
    public readonly List<(Paso Paso, EstadoPaso Estado)> Pasos = new();

    public void MarcarPaso(Paso paso, EstadoPaso estado, string? nota = null) => Pasos.Add((paso, estado));
    public void Estado(string texto) => Estados.Add(texto);
    public void Progreso(double? fraccion, string? detalle) { }
    public Task<int> ElegirAsync(string texto, bool esError, params string[] botones) => throw new InvalidOperationException("no se esperaba una pregunta");
    public Task<string?> PedirContrasenaAsync(string texto) { Preguntas++; UltimaPregunta = texto; return Task.FromResult(Respuesta); }
    public void BloquearCierre(bool bloquear) { }
    public void Ocultar() => Ocultada++;
    public void Mostrar() => Mostrada++;
}

public class ConectorTests : IDisposable
{
    // Valores inventados: no son contraseñas reales.
    private const string Guardada = "clave-guardada-inventada";
    private const string Escrita = "clave-escrita-inventada";

    private readonly string _cliente = Path.Combine(Path.GetTempPath(), "yk-test-" + Guid.NewGuid().ToString("N"), "Client");
    private readonly InterfazFalsa _ui = new();
    private DateTime _t = DateTime.Now;
    private ProcessStartInfo? _lanzado;
    private string? _lineaDelFork;      // lo que "SC-Radio" escribe en clientlog.txt tras lanzarse (null = nada)
    private int _pausasDeLectura;

    private string Exe => Path.Combine(_cliente, "SR-ClientRadio.exe");
    private string Dat => Path.Combine(_cliente, ContrasenaEam.NombreArchivo);

    public ConectorTests() => Directory.CreateDirectory(_cliente);
    public void Dispose() { try { Directory.Delete(Path.GetDirectoryName(_cliente)!, true); } catch { } }

    private void Csv(params string[] filas) => File.WriteAllLines(Path.Combine(_cliente, "FavouriteServers.csv"), filas);
    private void Cfg(string lastServer) => File.WriteAllLines(Path.Combine(_cliente, "global.cfg"), new[] { "[Algo]", $"LastServer={lastServer}" });

    private Conector Crear(Opciones? opciones = null) => new(_ui, opciones ?? new Opciones(),
        iniciar: psi => _lanzado = psi,
        ahora: () => _t,
        esperar: (d, _) =>
        {
            _t += d;
            if (_lanzado is not null)
            {
                _pausasDeLectura++;
                // El fork escribe su linea poco despues de lanzarse (hora del log = hora simulada)
                if (_lineaDelFork is not null && _pausasDeLectura == 3)
                    File.AppendAllText(Path.Combine(_cliente, "clientlog.txt"), $"{_t:yyyy-MM-dd HH:mm:ss.ffff} | MainWindowViewModel | SC-Radio EAM: {_lineaDelFork}\r\n");
            }
            return Task.CompletedTask;
        });

    private static string? Entorno(ProcessStartInfo psi) =>
        psi.Environment.TryGetValue(Conector.VariableContrasena, out var v) ? v : null;

    private Task<ResultadoConexion> Ejecutar(string version, Opciones? o = null) => Crear(o).EjecutarAsync(Exe, version, CancellationToken.None);

    [Fact]
    public async Task Fork_nuevo_favorito_con_contrasena_conecta_sin_preguntar_ni_pasar_entorno()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.True(r.Correcto); Assert.Null(r.Mensaje);
        Assert.Equal(new[] { "-eam" }, _lanzado!.ArgumentList);
        Assert.Equal(_cliente, _lanzado.WorkingDirectory);
        Assert.Equal(Exe, _lanzado.FileName);
        Assert.False(_lanzado.UseShellExecute);
        Assert.True(_lanzado.CreateNoWindow); // nunca una consola
        Assert.Null(Entorno(_lanzado));
        Assert.Equal(0, _ui.Preguntas);
        Assert.Equal(1, _ui.Ocultada); Assert.Equal(0, _ui.Mostrada);
        Assert.Contains("Abriendo SC-Radio…", _ui.Estados);
        Assert.Equal(EstadoPaso.Hecho, _ui.Pasos[^1].Estado);
    }

    [Fact]
    public async Task La_contrasena_guardada_va_solo_en_el_entorno_del_proceso_hijo()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.True(r.Correcto);
        Assert.Equal(0, _ui.Preguntas);
        Assert.Equal(Guardada, Entorno(_lanzado!));
        Assert.DoesNotContain(_lanzado!.ArgumentList, a => a.Contains(Guardada));
        Assert.Null(Environment.GetEnvironmentVariable(Conector.VariableContrasena)); // el proceso del launcher no la lleva
        Assert.True(File.Exists(Dat));
    }

    [Fact]
    public async Task Sin_contrasena_guardada_la_pregunta_la_guarda_cifrada_y_la_pasa()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _ui.Respuesta = Escrita;
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.True(r.Correcto);
        Assert.Equal(1, _ui.Preguntas);
        Assert.Equal("Introduce la contraseña del servidor de radio Yokai:", _ui.UltimaPregunta); // exactamente, sin nada mas
        Assert.Equal(Escrita, Entorno(_lanzado!));
        Assert.DoesNotContain(Escrita, File.ReadAllText(Dat));
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
    }

    [Fact]
    public async Task Archivo_ilegible_se_borra_y_se_pregunta()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        File.WriteAllText(Dat, "no es un blob");
        _ui.Respuesta = Escrita;
        _lineaDelFork = "conectado como Piloto";
        await Ejecutar("2.4.1.0-sc.3");
        Assert.Equal(1, _ui.Preguntas);
        Assert.Equal(Escrita, Entorno(_lanzado!));
    }

    [Fact]
    public async Task Sin_EAM_abre_sin_contrasena_y_explica_el_fallo_del_fork()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _ui.Respuesta = null;
        _lineaDelFork = "sin contrasena (ni en el favorito ni en SRS_EAM_PASSWORD)";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.False(r.Correcto);
        Assert.Null(Entorno(_lanzado!));
        Assert.False(File.Exists(Dat));
        Assert.Contains("No se pudo conectar al servidor de radio Yokai: falta la contraseña", r.Mensaje);
        Assert.Contains("Ajustes > Servidores", r.Mensaje);
        Assert.Equal(1, _ui.Mostrada);
        Assert.Equal(EstadoPaso.Error, _ui.Pasos[^1].Estado);
    }

    [Fact]
    public async Task No_conectado_con_la_guardada_la_borra()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = "no conectado (contrasena incorrecta?)";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.False(r.Correcto);
        Assert.False(File.Exists(Dat));
        Assert.Contains("la contraseña guardada parece incorrecta", r.Mensaje);
        Assert.Contains("se pedirá de nuevo la próxima vez", r.Mensaje);
    }

    [Fact]
    public async Task No_conectado_con_la_del_favorito_no_toca_el_dat()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        ContrasenaEam.Guardar(Dat, Guardada); // existe pero no se usa: el favorito trae la suya
        _lineaDelFork = "no conectado (contrasena incorrecta?)";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.False(r.Correcto);
        Assert.True(File.Exists(Dat));
        Assert.Contains("No se pudo conectar al servidor de radio Yokai: contraseña incorrecta", r.Mensaje);
    }

    [Fact]
    public async Task Sin_favorito_explica_como_poner_uno_y_no_pide_contrasena()
    {
        Csv(); // ninguno
        _lineaDelFork = "sin favorito (no hay ningun servidor favorito al que conectar)";
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.Equal(0, _ui.Preguntas);
        Assert.Equal(new[] { "-eam" }, _lanzado!.ArgumentList);
        Assert.False(r.Correcto);
        Assert.Contains("No hay ningún servidor favorito", r.Mensaje);
        Assert.Contains("con la estrella", r.Mensaje);
    }

    [Theory]
    [InlineData("no disponible (sin conexion al servidor o EAM desactivado en el servidor)", "no hay conexión con el servidor")]
    [InlineData("algo nuevo que el launcher no conoce", "el motivo está en Detalles")]
    public async Task Otros_textos_del_fork_salen_en_llano_sin_el_texto_original(string linea, string esperado)
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        _lineaDelFork = linea;
        var r = await Ejecutar("2.4.1.0-sc.3");
        Assert.False(r.Correcto);
        Assert.Contains(esperado, r.Mensaje);
        Assert.DoesNotContain(linea, r.Mensaje);
    }

    [Theory]
    [InlineData("conectado como Piloto")]
    [InlineData("no conectado (contrasena incorrecta?)")]
    [InlineData("sin favorito (no hay ningun servidor favorito al que conectar)")]
    [InlineData("sin contrasena (ni en el favorito ni en SRS_EAM_PASSWORD)")]
    [InlineData("no disponible (sin conexion al servidor o EAM desactivado en el servidor)")]
    [InlineData("texto desconocido con EAM dentro")]
    public async Task Ningun_texto_visible_menciona_EAM(string linea)
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = linea;
        var r = await Ejecutar("2.4.1.0-sc.3");
        Assert.DoesNotContain("EAM", r.Mensaje ?? "");
        Assert.DoesNotContain("EAM", _ui.UltimaPregunta ?? "");
        Assert.DoesNotContain(_ui.Estados, e => e.Contains("EAM"));
    }

    [Fact]
    public async Task La_pregunta_no_menciona_EAM_ni_dice_nada_mas()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _ui.Respuesta = null;
        _lineaDelFork = "sin contrasena (x)";
        await Ejecutar("2.4.1.0-sc.3");
        Assert.Equal(Conector.TextoPregunta, _ui.UltimaPregunta);
        Assert.DoesNotContain("EAM", _ui.UltimaPregunta);
    }

    [Fact]
    public async Task Timeout_a_los_60_segundos_sin_linea_y_la_ventana_reaparece()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        _lineaDelFork = null;
        var antes = _t;
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.False(r.Correcto);
        Assert.Contains("No se ha podido confirmar la conexión en 60 s", r.Mensaje);
        Assert.Equal(1, _ui.Mostrada);
        var simulado = (_t - antes).TotalSeconds; // 1 s de "Abriendo" + 60 s de espera
        Assert.InRange(simulado, 60.9, 61.6);
    }

    [Fact]
    public async Task Una_linea_anterior_al_lanzamiento_no_cuenta()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        File.WriteAllText(Path.Combine(_cliente, "clientlog.txt"),
            $"{_t.AddMinutes(-5):yyyy-MM-dd HH:mm:ss.ffff} | X | SC-Radio EAM: conectado como Viejo\r\n");
        var r = await Ejecutar("2.4.1.0-sc.3");
        Assert.False(r.Correcto);
        Assert.Contains("No se ha podido confirmar", r.Mensaje);
    }

    [Fact]
    public async Task Fork_anterior_con_LastServer_usa_host_y_eam_y_pide_si_el_servidor_no_esta_en_favoritos()
    {
        Csv("Otro,10.0.0.9:5002,True,clave");
        Cfg("127.0.0.1:5002");
        _ui.Respuesta = Escrita;
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0-sc.2");

        Assert.True(r.Correcto);
        Assert.Equal(new[] { "-host=127.0.0.1:5002", "-eam" }, _lanzado!.ArgumentList);
        Assert.Equal(1, _ui.Preguntas);
        Assert.Equal(Escrita, Entorno(_lanzado));
    }

    [Fact]
    public async Task Fork_anterior_con_favorito_con_contrasena_no_pregunta()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        Cfg("127.0.0.1");
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0");

        Assert.True(r.Correcto);
        Assert.Equal(new[] { "-host=127.0.0.1", "-eam" }, _lanzado!.ArgumentList);
        Assert.Equal(0, _ui.Preguntas);
        Assert.Null(Entorno(_lanzado));
        // el aviso manual de un fork anterior habla del engranaje
    }

    [Fact]
    public async Task Fork_anterior_sin_LastServer_abre_sin_conectar_y_lo_dice()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        var antes = _t;
        var r = await Ejecutar("2.4.1.0-sc.2");

        Assert.Empty(_lanzado!.ArgumentList);
        Assert.False(r.Correcto);
        Assert.Contains("No hay último servidor en global.cfg", r.Mensaje);
        Assert.Equal(0, _ui.Preguntas);
        Assert.Equal(1, _ui.Ocultada);
        Assert.Equal(1, _ui.Mostrada);
        Assert.Equal(1, (_t - antes).TotalSeconds); // no espera linea del fork
    }

    [Fact]
    public async Task Fork_anterior_mensaje_manual_con_engranaje()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        Cfg("127.0.0.1:5002");
        _lineaDelFork = "no disponible (x)";
        var r = await Ejecutar("2.4.1.0-sc.2");
        Assert.Contains("engranaje", r.Mensaje);
    }

    [Fact]
    public async Task SinAutoConexion_abre_sin_argumentos_ni_contrasena_ni_espera()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        var antes = _t;
        var r = await Ejecutar("2.4.1.0-sc.3", Opciones.Parsear(new[] { "-SinAutoConexion" }));

        Assert.True(r.Correcto); Assert.Null(r.Mensaje);
        Assert.Empty(_lanzado!.ArgumentList);
        Assert.Null(Entorno(_lanzado));
        Assert.Equal(0, _ui.Preguntas);
        Assert.True(File.Exists(Dat));          // -SinAutoConexion no toca la contraseña
        Assert.Equal(1, _ui.Ocultada); Assert.Equal(0, _ui.Mostrada);
        Assert.Equal(1, (_t - antes).TotalSeconds);
    }

    [Fact]
    public async Task CambiarContrasenaEAM_borra_la_guardada_y_vuelve_a_preguntar()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.Respuesta = Escrita;
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar("2.4.1.0-sc.3", Opciones.Parsear(new[] { "-CambiarContrasenaEAM" }));

        Assert.True(r.Correcto);
        Assert.Equal(1, _ui.Preguntas);
        Assert.Equal(Escrita, Entorno(_lanzado!));
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
    }

    [Fact]
    public async Task CambiarContrasenaEAM_con_favorito_con_contrasena_borra_y_no_pregunta()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = "conectado como Piloto";
        await Ejecutar("2.4.1.0-sc.3", Opciones.Parsear(new[] { "--CambiarContrasenaEAM" }));

        Assert.Equal(0, _ui.Preguntas);
        Assert.False(File.Exists(Dat));
        Assert.Null(Entorno(_lanzado!));
    }

    [Fact]
    public async Task CambiarContrasenaEAM_sin_servidor_no_borra_nada()
    {
        // Como el ps1: el borrado va despues de decidir SinServidor.
        Csv();
        ContrasenaEam.Guardar(Dat, Guardada);
        await Ejecutar("2.4.1.0-sc.2", Opciones.Parsear(new[] { "/CambiarContrasenaEAM" }));
        Assert.True(File.Exists(Dat));
    }

    [Fact]
    public async Task Guardar_con_la_caja_vacia_cuenta_como_Sin_EAM()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _ui.Respuesta = null; // la ventana devuelve null tanto con [Sin EAM] como con [Guardar] y caja vacia
        _lineaDelFork = "sin contrasena (x)";
        var r = await Ejecutar("2.4.1.0-sc.3");
        Assert.False(File.Exists(Dat));
        Assert.False(r.Correcto);
    }

    [Fact]
    public async Task Si_no_se_puede_lanzar_el_exe_se_dice_y_reaparece()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        var c = new Conector(_ui, new Opciones(), iniciar: _ => throw new System.ComponentModel.Win32Exception("no se encuentra el archivo"),
            ahora: () => _t, esperar: (d, _) => { _t += d; return Task.CompletedTask; });
        var r = await c.EjecutarAsync(Exe, "2.4.1.0-sc.3", CancellationToken.None);

        Assert.False(r.Correcto);
        Assert.Contains("No se pudo abrir SC-Radio", r.Mensaje);
        Assert.Equal(0, _ui.Ocultada);
        Assert.Equal(1, _ui.Mostrada);
    }

    [Fact]
    public async Task Lee_el_log_aunque_SC_Radio_lo_tenga_abierto_escribiendo()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        var log = Path.Combine(_cliente, "clientlog.txt");
        using var escritor = new FileStream(log, FileMode.Create, FileAccess.Write, FileShare.Read);
        var c = new Conector(_ui, new Opciones(), iniciar: psi => _lanzado = psi, ahora: () => _t,
            esperar: (d, _) =>
            {
                _t += d;
                if (_lanzado is not null)
                {
                    var b = System.Text.Encoding.UTF8.GetBytes($"{_t:yyyy-MM-dd HH:mm:ss.ffff} | X | SC-Radio EAM: conectado como Piloto\r\n");
                    escritor.Write(b); escritor.Flush();
                }
                return Task.CompletedTask;
            });
        var r = await c.EjecutarAsync(Exe, "2.4.1.0-sc.3", CancellationToken.None);
        Assert.True(r.Correcto);
    }
}
