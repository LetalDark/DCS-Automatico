using System.Diagnostics;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio.Tests;

/// <summary>Pantalla falsa: apunta lo que se le pide y contesta lo configurado. Nunca guarda la contraseña que devuelve.</summary>
internal sealed class InterfazFalsa : IInterfaz
{
    public string? Respuesta; // lo que escribe el usuario en la caja del fork anterior (null = [Ahora no])
    public int Preguntas;
    public string? UltimaPregunta;
    public int Ocultada, Mostrada;
    public readonly List<string> Estados = new();
    public readonly List<(Paso Paso, EstadoPaso Estado)> Pasos = new();

    // Entrega 1d
    public readonly Queue<DatosConexion?> RespuestasDatos = new();        // una por pantalla de datos (null = botón secundario)
    public readonly List<SolicitudDatos> Solicitudes = new();
    public readonly Queue<int> Elecciones = new();                         // botón de cada ElegirAsync (por defecto, el último: Salir)
    public readonly List<(string Texto, bool Error, string[] Botones)> Avisos = new();
    public bool AjustesSolicitados { get; set; }
    public int AjustesOcultados, AjustesTomados;
    public bool TomarAjustes() { var v = AjustesSolicitados; AjustesSolicitados = false; if (v) AjustesTomados++; return v; }

    public void MarcarPaso(Paso paso, EstadoPaso estado, string? nota = null) => Pasos.Add((paso, estado));
    public void Estado(string texto) => Estados.Add(texto);
    public void Progreso(double? fraccion, string? detalle) { }
    public Action? AlPreguntar;
    public Task<int> ElegirAsync(string texto, bool esError, params string[] botones)
    {
        Avisos.Add((texto, esError, botones));
        AlPreguntar?.Invoke();
        return Task.FromResult(Elecciones.Count > 0 ? Elecciones.Dequeue() : botones.Length - 1);
    }
    /// <summary>Como la ventana real: si "Ajustes" está pulsado (o se pulsa al mostrar la pregunta) responde Ajustes sin esperar un botón.</summary>
    public Task<int> ElegirOAjustesAsync(string texto, bool esError, params string[] botones)
    {
        Avisos.Add((texto, esError, botones));
        AlPreguntar?.Invoke();
        if (AjustesSolicitados) return Task.FromResult(IInterfaz.EleccionAjustes);
        return Task.FromResult(Elecciones.Count > 0 ? Elecciones.Dequeue() : botones.Length - 1);
    }
    public Task<string?> PedirContrasenaAsync(string texto) { Preguntas++; UltimaPregunta = texto; return Task.FromResult(Respuesta); }
    public Task<DatosConexion?> PedirDatosAsync(SolicitudDatos solicitud)
    {
        Solicitudes.Add(solicitud);
        if (RespuestasDatos.Count == 0) throw new InvalidOperationException("no se esperaba una pantalla de datos");
        return Task.FromResult(RespuestasDatos.Dequeue());
    }
    public void OcultarAjustes() => AjustesOcultados++;
    /// <summary>El botón suelto que está a la vista (null = ninguno) y los que se han ofrecido.</summary>
    public Action? Boton;
    public readonly List<string> Ofrecidos = new();
    public void OfrecerBoton(string texto, Action alPulsar) { Ofrecidos.Add(texto); Boton = alPulsar; }
    public void QuitarBoton() => Boton = null;
    public void Pulsar() { var alPulsar = Boton!; Boton = null; alPulsar(); }
    public void BloquearCierre(bool bloquear) { }
    public void Ocultar() => Ocultada++;
    public void Mostrar() => Mostrada++;
}

/// <summary>El SC-Radio lanzado, simulado: sale (o no) cuando el escenario lo dice, y apunta si se le cerró a la fuerza.</summary>
internal sealed class ProcesoFalso : IProceso
{
    public bool Salido;
    public int Codigo;
    public bool Muerto, Liberado;
    public bool HaSalido => Salido;
    public int? CodigoSalida => Salido ? Codigo : null;
    public void Matar() { Muerto = true; Salido = true; Codigo = -1; }
    public void Dispose() => Liberado = true;
}

public class ConectorTests : IDisposable
{
    // Valores inventados: no son contraseñas reales.
    private const string Guardada = "clave-guardada-inventada";
    private const string Escrita = "clave-escrita-inventada";

    private readonly string _cliente = Path.Combine(Path.GetTempPath(), "yk-test-" + Guid.NewGuid().ToString("N"), "Client");
    private readonly InterfazFalsa _ui = new();
    private DateTime _t = DateTime.Now;
    private readonly List<ProcessStartInfo> _lanzamientos = new();
    private readonly List<ProcesoFalso> _procesos = new();
    private ProcessStartInfo? _lanzado => _lanzamientos.LastOrDefault();
    private string? _lineaDelFork;      // lo que "SC-Radio" escribe en clientlog.txt tras lanzarse (null = nada)
    private string?[]? _lineasPorIntento; // si se pone, la línea de cada lanzamiento (el último se repite)
    private int _codigoSinLinea;         // código con el que sale el proceso si no escribe línea (0 = se queda abierto)
    private int _pausasDesdeLanzar;
    private int _ajustesEnPausa;         // si > 0, "se pulsa Ajustes" en esa pausa de lectura del primer lanzamiento

    private string Exe => Path.Combine(_cliente, "SR-ClientRadio.exe");
    private string Dat => Path.Combine(_cliente, ContrasenaEam.NombreArchivo);

    public ConectorTests() => Directory.CreateDirectory(_cliente);
    public void Dispose() { try { Directory.Delete(Path.GetDirectoryName(_cliente)!, true); } catch { } }

    private void Csv(params string[] filas) => File.WriteAllLines(Path.Combine(_cliente, "FavouriteServers.csv"), filas);
    private void Cfg(string lastServer) => File.WriteAllLines(Path.Combine(_cliente, "global.cfg"), new[] { "[Algo]", $"LastServer={lastServer}" });
    /// <summary>global.cfg con el formato de SC-Radio: nombre (o sin línea si null; "" = línea vacía) y último servidor.</summary>
    private void CfgNombre(string? linea) => File.WriteAllLines(Path.Combine(_cliente, "global.cfg"),
        linea is null ? new[] { "[Client Settings]", "LastServer=127.0.0.1:5002" } : new[] { "[Client Settings]", $"LastSeenName={linea}", "LastServer=127.0.0.1:5002" });

    private string? LineaDelIntento(int i) => _lineasPorIntento is { Length: > 0 } l ? l[Math.Min(i, l.Length - 1)] : _lineaDelFork;

    private IProceso? Iniciar(ProcessStartInfo psi)
    {
        _lanzamientos.Add(psi);
        _pausasDesdeLanzar = 0;
        var p = new ProcesoFalso();
        _procesos.Add(p);
        return p;
    }

    private async Task Pausa(TimeSpan d)
    {
        _t += d;
        if (_lanzado is null) return;
        _pausasDesdeLanzar++;
        if (_ajustesEnPausa > 0 && _lanzamientos.Count == 1 && _pausasDesdeLanzar == _ajustesEnPausa) _ui.AjustesSolicitados = true;
        if (_pausasDesdeLanzar != 3) return;
        // El fork escribe su linea poco despues de lanzarse (hora del log = hora simulada) y, salvo si conecta, sale.
        var intento = _lanzamientos.Count - 1;
        var linea = LineaDelIntento(intento);
        var proceso = _procesos[intento];
        if (linea is not null)
        {
            File.AppendAllText(Path.Combine(_cliente, "clientlog.txt"), $"{_t:yyyy-MM-dd HH:mm:ss.ffff} | MainWindowViewModel | SC-Radio EAM: {linea}\r\n");
            if (!linea.StartsWith("conectado como")) proceso.Salido = true;
        }
        else if (_codigoSinLinea != 0)
        {
            proceso.Salido = true;
            proceso.Codigo = _codigoSinLinea;
        }
        await Task.CompletedTask;
    }

    private Conector Crear(Opciones? opciones = null) => new(_ui, opciones ?? new Opciones(), iniciar: Iniciar, ahora: () => _t,
        esperar: (d, _) => { var t = Pausa(d); return t; });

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
        var c = new Conector(_ui, new Opciones(), iniciar: (Func<ProcessStartInfo, IProceso?>)(_ => throw new System.ComponentModel.Win32Exception("no se encuentra el archivo")),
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
        var c = new Conector(_ui, new Opciones(), iniciar: Iniciar, ahora: () => _t,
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

    // =====================================================================================================
    // Entrega 1d: fork >= 2.4.1.0-sc.4 (arranque oculto, nombre y contraseña solo si faltan, contraseña incorrecta, errores en llano)
    // =====================================================================================================

    private const string Sc4 = "2.4.1.0-sc.4";
    private const string Mala = "no conectado (contrasena incorrecta)";
    private const string Bien = "conectado como Piloto";
    private static readonly string[] ArgsBase = { "-eam", "-ocultoHastaConectar" };

    private static DatosConexion Datos(string? nombre, string? clave) => new(nombre, clave);

    [Fact]
    public async Task Sc4_con_todo_lo_necesario_lanza_oculta_sin_preguntar_y_sin_pausa_de_apertura()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        _lineaDelFork = Bien;
        var antes = _t;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto); Assert.Null(r.Mensaje); Assert.False(r.UsuarioSalio);
        Assert.Equal(ArgsBase, _lanzado!.ArgumentList);        // sin -eamNombre: no se pidio el nombre
        Assert.Null(Entorno(_lanzado));                       // la contraseña es la del favorito
        Assert.True(_lanzado.CreateNoWindow);
        Assert.Empty(_ui.Solicitudes); Assert.Equal(0, _ui.Preguntas);
        Assert.Contains("Conectando con el servidor de radio…", _ui.Estados);
        Assert.DoesNotContain("Abriendo SC-Radio…", _ui.Estados);
        Assert.Equal(1, _ui.Ocultada);                         // se oculta al conectar (la radio aparece sola)
        Assert.Equal(0, _ui.Mostrada);
        Assert.Equal(1.5, (_t - antes).TotalSeconds);          // 3 lecturas de 0,5 s: ni 1 s de "Abriendo" ni espera de mas
        Assert.False(_procesos[0].Muerto); Assert.True(_procesos[0].Liberado); // la radio conectada se deja viva
        Assert.Equal(0, _ui.AjustesOcultados);   // con sc.4 el enlace sigue vivo mientras se conecta (lo quita el flujo al final)
    }

    [Theory]
    [InlineData("2.4.1.0-sc.4", true)]
    [InlineData("2.4.1.0-sc.4-nombre", true)]
    [InlineData("2.4.1.0-sc.5", true)]
    [InlineData("2.5.0.0-sc.1", true)]
    [InlineData("2.4.1.0-sc.3", false)]
    [InlineData("2.4.1.0-sc.3-oculto", false)]
    [InlineData("2.4.1.0", false)]
    public async Task El_camino_nuevo_solo_con_sc4_o_posterior(string version, bool nuevo)
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _lineaDelFork = Bien;
        await Ejecutar(version);
        Assert.Equal(nuevo, _lanzado!.ArgumentList.Contains("-ocultoHastaConectar"));
    }

    [Fact]
    public async Task Sc4_contrasena_guardada_va_solo_por_entorno_y_el_nombre_se_lee_con_comillas()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        ContrasenaEam.Guardar(Dat, Guardada);
        CfgNombre("\"Mi Nombre\"");   // SharpConfig guarda los nombres con espacios entre comillas
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Empty(_ui.Solicitudes);
        Assert.Equal(Guardada, Entorno(_lanzado!));
        Assert.DoesNotContain(_lanzado!.ArgumentList, a => a.Contains(Guardada));
        Assert.Null(Environment.GetEnvironmentVariable(Conector.VariableContrasena));
    }

    [Fact]
    public async Task Sc4_falta_la_contrasena_pide_solo_eso_con_Salir_la_guarda_cifrada_y_la_pasa()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.False(s.PedirNombre); Assert.True(s.PedirContrasena); Assert.False(s.ContrasenaOpcional);
        Assert.Null(s.Aviso); Assert.Equal("Salir", s.BotonSecundario);
        Assert.Equal(ArgsBase, _lanzado!.ArgumentList);
        Assert.Equal(Escrita, Entorno(_lanzado));
        Assert.DoesNotContain(Escrita, File.ReadAllText(Dat));
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
        Assert.Equal(0, _ui.Preguntas); // no usa la pregunta del fork anterior
    }

    [Theory]
    [InlineData(null)]   // sin la linea
    [InlineData("")]     // linea vacia
    [InlineData("   ")]
    [InlineData("\"\"")] // vacia entre comillas
    public async Task Sc4_falta_el_nombre_lo_pide_y_lo_pasa_con_eamNombre_en_un_solo_argumento(string? linea)
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre(linea);
        _ui.RespuestasDatos.Enqueue(Datos("Piloto Uno", null));
        _lineaDelFork = "conectado como Piloto Uno";
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.False(s.PedirContrasena); Assert.Null(s.NombreInicial);
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar", "-eamNombre=Piloto Uno" }, _lanzado!.ArgumentList);
        Assert.Null(Entorno(_lanzado));
    }

    [Theory]
    [InlineData("Apodo")]
    [InlineData("apodo ")]
    [InlineData("\"APODO\"")]
    public async Task Sc4_el_nombre_Apodo_se_trata_como_que_falta_y_se_pide_con_la_caja_vacia(string linea)
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre(linea);
        _ui.RespuestasDatos.Enqueue(Datos("Piloto Uno", null));
        _lineaDelFork = "conectado como Piloto Uno";
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.False(s.PedirContrasena); Assert.Null(s.NombreInicial);
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar", "-eamNombre=Piloto Uno" }, _lanzado!.ArgumentList);
    }

    [Fact]
    public async Task Sc4_si_la_pantalla_devuelve_Apodo_no_se_abre_la_radio()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Apodo");
        _ui.RespuestasDatos.Enqueue(Datos("apodo", null)); // una pantalla que no validara
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto);
        Assert.Null(_lanzado); // sin nombre de verdad no se lanza SC-Radio
    }

    [Fact]
    public async Task Sc4_un_nombre_valido_no_pide_nada_y_no_pasa_eamNombre()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        _lineaDelFork = "conectado como Piloto";
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Empty(_ui.Solicitudes);
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar" }, _lanzado!.ArgumentList);
    }

    [Fact]
    public async Task Sc4_sin_cfg_tambien_pide_el_nombre()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        _ui.RespuestasDatos.Enqueue(Datos("Piloto", null));
        _lineaDelFork = Bien;
        await Ejecutar(Sc4);
        Assert.True(Assert.Single(_ui.Solicitudes).PedirNombre);
        Assert.Contains("-eamNombre=Piloto", _lanzado!.ArgumentList);
    }

    [Fact]
    public async Task Sc4_faltan_los_dos_una_sola_pantalla()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _ui.RespuestasDatos.Enqueue(Datos(" Piloto ", Escrita));
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.True(s.PedirContrasena);
        Assert.Equal(new[] { "-eam", "-ocultoHastaConectar", "-eamNombre=Piloto" }, _lanzado!.ArgumentList); // recortado
        Assert.Equal(Escrita, Entorno(_lanzado));
    }

    [Fact]
    public async Task Sc4_Salir_en_la_pantalla_de_datos_no_abre_la_radio()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        _ui.RespuestasDatos.Enqueue(null);
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto); Assert.True(r.UsuarioSalio); Assert.Null(r.Mensaje);
        Assert.Empty(_lanzamientos);   // sin contraseña no se abre la radio
        Assert.False(File.Exists(Dat));
        Assert.Equal(0, _ui.Ocultada);
    }

    [Fact]
    public async Task Sc4_contrasena_incorrecta_borra_el_dat_avisa_repregunta_y_relanza_sin_ocultar_la_ventana()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineasPorIntento = new[] { Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal(2, _lanzamientos.Count);
        Assert.Equal(Guardada, Entorno(_lanzamientos[0]));
        Assert.Equal(Escrita, Entorno(_lanzamientos[1]));
        var s = Assert.Single(_ui.Solicitudes);
        Assert.Equal("Contraseña incorrecta", s.Aviso);
        Assert.False(s.PedirNombre); Assert.True(s.PedirContrasena); Assert.Equal("Salir", s.BotonSecundario);
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));        // la mala se borro y la nueva quedo guardada
        Assert.False(_procesos[0].Muerto);                              // salio solo
        Assert.True(_procesos[0].Liberado);
        Assert.Equal(1, _ui.Ocultada); Assert.Empty(_ui.Avisos);        // la ventana solo se oculta al conectar de verdad
        Assert.Equal("Contraseña incorrecta", Conector.AvisoContrasenaIncorrecta);
    }

    [Fact]
    public async Task Sc4_contrasena_incorrecta_y_el_usuario_sale_deja_el_dat_borrado_y_una_sola_radio_lanzada()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = Mala;
        _ui.RespuestasDatos.Enqueue(null);
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto); Assert.True(r.UsuarioSalio);
        Assert.Single(_lanzamientos);
        Assert.False(File.Exists(Dat));
        Assert.Equal(0, _ui.Ocultada);
    }

    [Fact]
    public async Task Sc4_el_nombre_pedido_se_vuelve_a_pasar_en_el_reintento_por_contrasena_incorrecta()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        _lineasPorIntento = new[] { Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos("Piloto", "primera-inventada"));
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        await Ejecutar(Sc4);

        Assert.Equal(2, _lanzamientos.Count);
        Assert.Contains("-eamNombre=Piloto", _lanzamientos[0].ArgumentList);
        Assert.Contains("-eamNombre=Piloto", _lanzamientos[1].ArgumentList); // aunque global.cfg siga sin la linea en la prueba
        Assert.False(_ui.Solicitudes[1].PedirNombre);                         // el nombre ya esta: solo la contraseña
        Assert.Equal("Contraseña incorrecta", _ui.Solicitudes[1].Aviso);
    }

    private string TextoCsv() => File.ReadAllText(Path.Combine(_cliente, "FavouriteServers.csv"));

    [Fact]
    public async Task Sc4_contrasena_del_favorito_rechazada_se_vacia_se_pide_en_la_ventana_y_conecta_con_la_nueva()
    {
        Csv("Otro,10.0.0.9:5002,False,otra-clave-inventada", "Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        _lineasPorIntento = new[] { Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto); Assert.Null(r.Mensaje);
        Assert.Equal(2, _lanzamientos.Count);
        Assert.Null(Entorno(_lanzamientos[0]));                    // la primera vez, la del favorito (no va por el entorno)
        Assert.Equal(Escrita, Entorno(_lanzamientos[1]));          // la segunda, la nueva, por el entorno
        var s = Assert.Single(_ui.Solicitudes);                    // misma pantalla que con la guardada del launcher
        Assert.Equal("Contraseña incorrecta", s.Aviso);
        Assert.False(s.PedirNombre); Assert.True(s.PedirContrasena); Assert.False(s.ContrasenaOpcional);
        Assert.Equal("Salir", s.BotonSecundario);
        Assert.Empty(_ui.Avisos);                                  // sin "Abrir SC-Radio" ni mandar a Ajustes > Servidores
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
        // Una sola fuente: la del launcher. La columna 4 del favorito queda vacía y las demás filas no se tocan.
        Assert.DoesNotContain("clave-del-favorito", TextoCsv());
        Assert.Equal("Otro,10.0.0.9:5002,False,otra-clave-inventada\r\nPrueba,127.0.0.1:5002,True,\r\n", TextoCsv());
        Assert.Equal(1, _ui.Ocultada);                             // la ventana solo se oculta al conectar de verdad
    }

    [Fact]
    public async Task Sc4_favorito_rechazado_con_otra_guardada_en_el_launcher_la_prueba_y_si_falla_tambien_pide()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineasPorIntento = new[] { Mala, Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal(3, _lanzamientos.Count);
        Assert.Null(Entorno(_lanzamientos[0]));
        Assert.Equal(Guardada, Entorno(_lanzamientos[1]));         // sin favorito mandando, manda la del launcher
        Assert.Equal(Escrita, Entorno(_lanzamientos[2]));
        Assert.Equal("Contraseña incorrecta", Assert.Single(_ui.Solicitudes).Aviso);
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
    }

    [Fact]
    public async Task Sc4_favorito_rechazado_y_el_usuario_sale_deja_el_favorito_vacio_y_una_sola_radio_lanzada()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        _lineaDelFork = Mala;
        _ui.RespuestasDatos.Enqueue(null); // [Salir]
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto); Assert.True(r.UsuarioSalio);
        Assert.Single(_lanzamientos);
        Assert.False(File.Exists(Dat));
        Assert.Equal("Prueba,127.0.0.1:5002,True,\r\n", TextoCsv());
    }

    [Fact]
    public async Task Sc4_favorito_rechazado_vacia_tambien_otra_fila_con_la_misma_direccion_y_normaliza_el_puerto()
    {
        // SC-Radio busca la contraseña por dirección (puerto 5002 por defecto): una fila hermana con clave seguiría contradiciendo.
        Csv("A,127.0.0.1,True,clave-a", "B,127.0.0.1:5002,False,clave-b", "C,127.0.0.1:6000,False,clave-c");
        CfgNombre("Piloto");
        _lineasPorIntento = new[] { Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal("A,127.0.0.1,True,\r\nB,127.0.0.1:5002,False,\r\nC,127.0.0.1:6000,False,clave-c\r\n", TextoCsv());
    }

    [Fact]
    public async Task Sc4_favorito_rechazado_con_el_csv_de_solo_lectura_no_puede_vaciarlo_y_ofrece_abrir_la_radio_como_antes()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = Mala;
        _ui.Elecciones.Enqueue(0); // [Abrir SC-Radio]
        var csv = Path.Combine(_cliente, "FavouriteServers.csv");
        File.SetAttributes(csv, FileAttributes.ReadOnly);
        try
        {
            var r = await Ejecutar(Sc4);

            var aviso = Assert.Single(_ui.Avisos);
            Assert.Equal(new[] { "Abrir SC-Radio", "Salir" }, aviso.Botones);
            Assert.Contains("Ajustes > Servidores", aviso.Texto);
            Assert.True(File.Exists(Dat));
            Assert.Equal(2, _lanzamientos.Count);
            Assert.Empty(_lanzamientos[1].ArgumentList);   // la segunda vez, abierta a la vista y sin conectar
            Assert.True(r.Correcto);
            Assert.Empty(_ui.Solicitudes);                 // no se entra en un bucle de peticiones
            Assert.Contains("clave-del-favorito", TextoCsv());
            Assert.Equal(1, _ui.AjustesOcultados);         // y "Ajustes" no se ofrece: aquí no arregla nada
            Assert.False(File.Exists(csv + ".nuevo"));
        }
        finally { File.SetAttributes(csv, FileAttributes.Normal); }
    }

    [Fact]
    public async Task Sc4_favorito_sin_contrasena_rechazada_sigue_igual_que_antes_sin_tocar_el_csv()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineasPorIntento = new[] { Mala, Bien };
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        var antes = TextoCsv();
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal("Contraseña incorrecta", Assert.Single(_ui.Solicitudes).Aviso);
        Assert.Equal(antes, TextoCsv());
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
    }

    [Theory]
    [InlineData("no disponible (servidor inaccesible: sin conexion, sin red o version incompatible)", "no hay conexión con el servidor")]
    [InlineData("no disponible (servidor inaccesible: direccion no valida)", "la dirección del servidor no es válida")]
    [InlineData("no disponible (EAM desactivado en el servidor)", "no tiene activado este modo de radio")]
    [InlineData("no disponible (el servidor no ha respondido a la contrasena)", "no ha respondido a la contraseña")]
    [InlineData("no disponible (tiempo agotado: sin resultado tras 55 s)", "se agotó el tiempo de espera")]
    [InlineData("no disponible (error inesperado al conectar)", "error inesperado")]
    [InlineData("no disponible (ya hay otra instancia de SC-Radio abierta)", "SC-Radio ya está abierto")]
    [InlineData("no disponible (algo nuevo)", "error inesperado")]
    [InlineData("algo que el launcher no conoce", "error inesperado")]
    public async Task Sc4_no_disponible_sale_en_llano_con_Reintentar_Salir_sin_borrar_la_contrasena(string linea, string esperado)
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = linea;
        var r = await Ejecutar(Sc4); // Elecciones vacia: elige el ultimo boton, [Salir]

        Assert.False(r.Correcto); Assert.True(r.UsuarioSalio);
        var aviso = Assert.Single(_ui.Avisos);
        Assert.True(aviso.Error);
        Assert.Equal(new[] { "Reintentar", "Salir" }, aviso.Botones);
        Assert.Contains(esperado, aviso.Texto);
        Assert.DoesNotContain(linea, aviso.Texto);
        Assert.DoesNotContain("EAM", aviso.Texto);
        Assert.True(File.Exists(Dat));                      // la contraseña no se toca
        Assert.Empty(_ui.Solicitudes);                      // y no se vuelve a pedir
        Assert.Equal(EstadoPaso.Error, _ui.Pasos[^1].Estado);
    }

    [Theory]
    [InlineData("no disponible (baneado del servidor)", "Estás baneado de este servidor\nHabla con un administrador.")]
    [InlineData("no disponible (expulsado del servidor)", "Te han expulsado del servidor")]
    public async Task Sc4_baneado_o_expulsado_avisa_solo_con_Salir_sin_reintentar_ni_abrir_la_radio(string linea, string textoEsperado)
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = linea;
        _ui.Elecciones.Enqueue(0); // lo único que se puede pulsar: [Salir]
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto); Assert.True(r.UsuarioSalio);
        var aviso = Assert.Single(_ui.Avisos);
        Assert.True(aviso.Error);
        Assert.Equal(new[] { "Salir" }, aviso.Botones);       // ni [Reintentar] ni [Abrir SC-Radio]
        Assert.Equal(textoEsperado, aviso.Texto);
        Assert.DoesNotContain("EAM", aviso.Texto);
        Assert.Single(_lanzamientos);                          // no relanza
        Assert.Equal(1, _ui.AjustesOcultados);                 // y el enlace "Ajustes" no se ofrece
        Assert.True(File.Exists(Dat));                         // la contraseña no se toca
        Assert.Empty(_ui.Solicitudes);                         // y no se vuelve a pedir nada
        Assert.True(_procesos[0].Salido);
        Assert.False(_procesos[0].Muerto);                     // salió solo: no hubo que cerrarlo
        Assert.Equal(EstadoPaso.Error, _ui.Pasos[^1].Estado);
    }

    [Fact]
    public async Task Sc4_no_disponible_sin_parentesis_de_las_lineas_viejas_sigue_igual()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineaDelFork = "no disponible";
        var r = await Ejecutar(Sc4);

        Assert.False(r.Correcto);
        var aviso = Assert.Single(_ui.Avisos);
        Assert.Equal(new[] { "Reintentar", "Salir" }, aviso.Botones);
        Assert.Contains("error inesperado", aviso.Texto);
    }

    [Fact]
    public async Task Sc4_Reintentar_vuelve_a_lanzar_sin_pedir_nada_y_puede_conectar()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineasPorIntento = new[] { "no disponible (servidor inaccesible: sin conexion, sin red o version incompatible)", Bien };
        _ui.Elecciones.Enqueue(0); // [Reintentar]
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal(2, _lanzamientos.Count);
        Assert.Equal(Guardada, Entorno(_lanzamientos[1]));
        Assert.Empty(_ui.Solicitudes);
        Assert.Equal(1, _ui.Ocultada);
        Assert.Equal(EstadoPaso.Hecho, _ui.Pasos[^1].Estado);
    }

    [Fact]
    public async Task Sc4_codigo_de_salida_3_sin_linea_dice_que_SC_Radio_ya_esta_abierto()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _lineaDelFork = null;
        _codigoSinLinea = 3;
        var antes = _t;
        var r = await Ejecutar(Sc4);

        Assert.True(r.UsuarioSalio);
        Assert.Contains("SC-Radio ya está abierto", Assert.Single(_ui.Avisos).Texto);
        Assert.Equal(1.5, (_t - antes).TotalSeconds); // no espera los 60 s: el proceso ya salio
    }

    [Fact]
    public async Task Sc4_la_radio_sale_sin_linea_ni_codigo_3_es_un_error_inesperado_sin_esperar_60_s()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _lineaDelFork = null;
        _codigoSinLinea = 1;
        var antes = _t;
        await Ejecutar(Sc4);

        Assert.Contains("error inesperado", Assert.Single(_ui.Avisos).Texto);
        Assert.True((_t - antes).TotalSeconds < 5);
    }

    [Fact]
    public async Task Sc4_sin_resultado_en_60_s_se_cierra_la_radio_que_lanzamos_y_se_avisa()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _lineaDelFork = null;      // y el proceso sigue vivo (_codigoSinLinea = 0)
        var antes = _t;
        var r = await Ejecutar(Sc4);

        Assert.True(r.UsuarioSalio);
        Assert.Contains("se agotó el tiempo de espera (60 s)", Assert.Single(_ui.Avisos).Texto);
        Assert.True(_procesos[0].Muerto);                  // oculta y sin dar señales: no se deja invisible
        Assert.InRange((_t - antes).TotalSeconds, 59.9, 61.6);
    }

    /// <summary>Un proceso que ignora que "debe salir": solo sale si se le cierra.</summary>
    private sealed class Rebelde : IProceso
    {
        private readonly ProcesoFalso _p;
        public Rebelde(ProcesoFalso p) => _p = p;
        public bool HaSalido => _p.Muerto;
        public int? CodigoSalida => _p.Muerto ? -1 : null;
        public void Matar() => _p.Matar();
        public void Dispose() => _p.Dispose();
    }

    [Fact]
    public async Task Sc4_si_el_proceso_no_sale_solo_tras_un_fallo_se_cierra_solo_ese()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _lineaDelFork = "no disponible (servidor inaccesible: direccion no valida)";
        var c = new Conector(_ui, new Opciones(),
            iniciar: psi => new Rebelde((ProcesoFalso)Iniciar(psi)!),
            ahora: () => _t, esperar: (d, _) => Pausa(d));
        await c.EjecutarAsync(Exe, Sc4, CancellationToken.None);
        Assert.True(_procesos[0].Muerto);
    }

    [Fact]
    public async Task Sc4_si_se_cierra_la_ventana_mientras_se_espera_se_cierra_la_radio_oculta_que_lanzamos()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        using var cts = new CancellationTokenSource();
        var c = new Conector(_ui, new Opciones(), iniciar: Iniciar, ahora: () => _t,
            esperar: (d, _) => { _t += d; cts.Cancel(); cts.Token.ThrowIfCancellationRequested(); return Task.CompletedTask; });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => c.EjecutarAsync(Exe, Sc4, cts.Token));
        Assert.True(_procesos[0].Muerto);
    }

    [Fact]
    public async Task Sc4_sin_favorito_no_pide_nada_lanza_y_explica_con_Abrir_SC_Radio_Salir()
    {
        Csv();
        _lineaDelFork = "sin favorito (no hay ningun servidor favorito al que conectar)";
        _ui.Elecciones.Enqueue(1); // [Salir]
        var r = await Ejecutar(Sc4);

        Assert.Empty(_ui.Solicitudes);
        Assert.Equal(ArgsBase, _lanzado!.ArgumentList);
        var aviso = Assert.Single(_ui.Avisos);
        Assert.Contains("No hay ningún servidor favorito", aviso.Texto);
        Assert.Contains("con la estrella", aviso.Texto);
        Assert.Equal(new[] { "Abrir SC-Radio", "Salir" }, aviso.Botones);
        Assert.True(r.UsuarioSalio);
    }

    [Fact]
    public async Task Sc4_Ajustes_con_todo_presente_muestra_nombre_y_contrasena_opcional_con_Cancelar()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(Datos("Otro Nombre", null)); // cambia el nombre y deja la contraseña vacia = no cambiarla
        _lineaDelFork = "conectado como Otro Nombre";
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.Equal("Piloto", s.NombreInicial);
        Assert.True(s.PedirContrasena); Assert.True(s.ContrasenaOpcional);
        Assert.Equal("Cancelar", s.BotonSecundario);
        Assert.Contains("-eamNombre=Otro Nombre", _lanzado!.ArgumentList);
        Assert.Equal(Guardada, Entorno(_lanzado));             // la contraseña no cambio
        Assert.Equal(Guardada, ContrasenaEam.Leer(Dat, out _));
        Assert.Equal(1, _ui.AjustesTomados); Assert.Equal(0, _ui.AjustesOcultados);
    }

    [Fact]
    public async Task Sc4_Ajustes_con_contrasena_nueva_la_guarda_y_con_el_mismo_nombre_no_pasa_eamNombre()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(Datos("Piloto", Escrita));
        _lineaDelFork = Bien;
        await Ejecutar(Sc4);

        Assert.Equal(ArgsBase, _lanzado!.ArgumentList);
        Assert.Equal(Escrita, Entorno(_lanzado));
        Assert.Equal(Escrita, ContrasenaEam.Leer(Dat, out _));
    }

    [Fact]
    public async Task Sc4_Ajustes_cancelados_siguen_con_lo_que_hay()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(null);
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Single(_ui.Solicitudes);
        Assert.Equal(ArgsBase, _lanzado!.ArgumentList);
        Assert.Equal(Guardada, Entorno(_lanzado));
    }

    [Fact]
    public async Task Sc4_Ajustes_cancelados_pero_con_algo_que_falta_vuelven_a_pedirlo_con_Salir()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");          // falta la contraseña
        _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(null);
        _ui.RespuestasDatos.Enqueue(null);
        var r = await Ejecutar(Sc4);

        Assert.Equal(2, _ui.Solicitudes.Count);
        Assert.Equal("Cancelar", _ui.Solicitudes[0].BotonSecundario);
        Assert.Equal("Salir", _ui.Solicitudes[1].BotonSecundario);
        Assert.False(_ui.Solicitudes[1].PedirNombre);
        Assert.True(r.UsuarioSalio);
        Assert.Empty(_lanzamientos);
    }

    [Fact]
    public async Task Sc4_Ajustes_con_contrasena_en_el_favorito_solo_ofrece_el_nombre()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave-del-favorito");
        CfgNombre("Piloto");
        _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(Datos("Nuevo", null));
        _lineaDelFork = "conectado como Nuevo";
        await Ejecutar(Sc4);

        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.False(s.PedirContrasena);
        Assert.Contains("-eamNombre=Nuevo", _lanzado!.ArgumentList);
    }

    [Fact]
    public async Task Fork_anterior_Ajustes_equivale_a_CambiarContrasenaEAM_y_no_toca_el_nombre()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        Cfg("127.0.0.1:5002");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.AjustesSolicitados = true;
        _ui.Respuesta = Escrita;
        _lineaDelFork = Bien;
        var r = await Ejecutar("2.4.1.0-sc.3");

        Assert.True(r.Correcto);
        Assert.Equal(1, _ui.Preguntas);                 // la pregunta de siempre
        Assert.Empty(_ui.Solicitudes);                  // sin pantalla de nombre
        Assert.Equal(Escrita, Entorno(_lanzado!));
        Assert.Equal(new[] { "-eam" }, _lanzado!.ArgumentList); // sin -ocultoHastaConectar ni -eamNombre
        Assert.Equal(1, _ui.AjustesTomados); Assert.Equal(1, _ui.AjustesOcultados); // fork anterior: el enlace se quita al conectar
    }

    [Fact]
    public async Task Sc4_CambiarContrasenaEAM_borra_la_guardada_y_pide_solo_la_contrasena()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ui.RespuestasDatos.Enqueue(Datos(null, Escrita));
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4, Opciones.Parsear(new[] { "-CambiarContrasenaEAM" }));

        Assert.True(r.Correcto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.False(s.PedirNombre); Assert.True(s.PedirContrasena);
        Assert.Equal(Escrita, Entorno(_lanzado!));
    }

    [Fact]
    public async Task Sc4_SinAutoConexion_abre_sin_argumentos_ni_pantallas()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        var r = await Ejecutar(Sc4, Opciones.Parsear(new[] { "-SinAutoConexion" }));

        Assert.True(r.Correcto);
        Assert.Empty(_lanzado!.ArgumentList);
        Assert.Empty(_ui.Solicitudes);
        Assert.Equal(1, _ui.Ocultada);
    }

    [Fact]
    public async Task Sc4_ni_los_avisos_ni_los_estados_ni_los_mensajes_mencionan_EAM_ni_llevan_la_contrasena()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        foreach (var linea in new[] { Mala, "no disponible (EAM desactivado en el servidor)", "sin contrasena (x)", "otra cosa", "sin favorito (x)" })
        {
            _lanzamientos.Clear(); _procesos.Clear();
            ContrasenaEam.Guardar(Dat, Guardada);
            _lineaDelFork = linea;
            _ui.RespuestasDatos.Enqueue(null); // si pide la contraseña de nuevo, sale
            await Ejecutar(Sc4);
        }
        Assert.All(_ui.Avisos, a => { Assert.DoesNotContain("EAM", a.Texto); Assert.DoesNotContain(Guardada, a.Texto); });
        Assert.All(_ui.Estados, e => Assert.DoesNotContain("EAM", e));
        Assert.All(_ui.Solicitudes, s => { Assert.DoesNotContain("EAM", s.Aviso ?? ""); Assert.DoesNotContain("EAM", s.Titulo ?? ""); });
    }

    [Fact]
    public async Task Sc4_si_no_se_puede_lanzar_se_dice_con_Reintentar_Salir()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        var c = new Conector(_ui, new Opciones(), iniciar: (Func<ProcessStartInfo, IProceso?>)(_ => throw new System.ComponentModel.Win32Exception("no se encuentra el archivo")),
            ahora: () => _t, esperar: (d, _) => { _t += d; return Task.CompletedTask; });
        var r = await c.EjecutarAsync(Exe, Sc4, CancellationToken.None);

        Assert.True(r.UsuarioSalio);
        var aviso = Assert.Single(_ui.Avisos);
        Assert.Contains("No se pudo abrir SC-Radio", aviso.Texto);
        Assert.Equal(new[] { "Reintentar", "Salir" }, aviso.Botones);
    }

    [Fact]
    public async Task Sc4_Ajustes_pulsado_mientras_se_conecta_cancela_ese_intento_cierra_solo_esa_radio_y_pide_los_datos()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _ajustesEnPausa = 2;                                   // antes de que el fork escriba su linea (pausa 3)
        _lineasPorIntento = new[] { Bien };
        _ui.RespuestasDatos.Enqueue(Datos("Piloto", Escrita));
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal(2, _lanzamientos.Count);
        Assert.True(_procesos[0].Muerto);                      // el intento a medias se cierra (era nuestro)
        Assert.False(_procesos[1].Muerto);
        var s = Assert.Single(_ui.Solicitudes);
        Assert.True(s.PedirNombre); Assert.True(s.ContrasenaOpcional); Assert.Equal("Cancelar", s.BotonSecundario);
        Assert.Equal(Escrita, Entorno(_lanzamientos[1]));
        Assert.Equal(1, _ui.AjustesTomados);
    }

    [Fact]
    public async Task Sc4_Ajustes_pulsado_con_el_resultado_ya_conectado_no_estropea_la_conexion()
    {
        Csv("Prueba,127.0.0.1:5002,True,clave");
        CfgNombre("Piloto");
        _ajustesEnPausa = 3;                                   // a la vez que llega la linea "conectado": gana la conexion
        _lineaDelFork = Bien;
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Single(_lanzamientos);
        Assert.False(_procesos[0].Muerto);
        Assert.Empty(_ui.Solicitudes);
    }

    [Fact]
    public async Task Sc4_Ajustes_pulsado_en_un_aviso_de_error_se_abre_al_momento_sin_pulsar_Reintentar()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        _lineasPorIntento = new[] { "no disponible (servidor inaccesible: sin conexion, sin red o version incompatible)", Bien };
        _ui.AlPreguntar = () => _ui.AjustesSolicitados = true; // en la pantalla de error pulsa Ajustes
        _ui.RespuestasDatos.Enqueue(null);                     // y en Ajustes, [Cancelar]
        var r = await Ejecutar(Sc4);

        Assert.True(r.Correcto);
        Assert.Equal(2, _lanzamientos.Count);
        Assert.Equal(new[] { "Reintentar", "Salir" }, Assert.Single(_ui.Avisos).Botones);
        Assert.Empty(_ui.Elecciones);                          // nadie pulsó [Reintentar]: Ajustes respondió por sí solo
        var s = Assert.Single(_ui.Solicitudes);
        Assert.Equal("Cancelar", s.BotonSecundario);
        Assert.Equal(1, _ui.AjustesTomados);
        Assert.Equal(Guardada, Entorno(_lanzamientos[1]));
    }

    [Fact]
    public async Task Sc4_Ajustes_pulsado_cuando_no_se_pudo_abrir_la_radio_se_abre_al_momento()
    {
        Csv("Prueba,127.0.0.1:5002,True,");
        CfgNombre("Piloto");
        ContrasenaEam.Guardar(Dat, Guardada);
        var intentos = 0;
        var c = new Conector(_ui, new Opciones(), iniciar: psi => { if (intentos++ == 0) throw new InvalidOperationException("no abre"); return Iniciar(psi); },
            ahora: () => _t, esperar: (d, _) => Pausa(d));
        _lineaDelFork = Bien;
        _ui.AlPreguntar = () => _ui.AjustesSolicitados = true;
        _ui.RespuestasDatos.Enqueue(null);                     // [Cancelar] en Ajustes
        var r = await c.EjecutarAsync(Exe, Sc4, CancellationToken.None);

        Assert.True(r.Correcto);
        Assert.Equal(1, _ui.AjustesTomados);
        Assert.Single(_ui.Solicitudes);
    }
}
