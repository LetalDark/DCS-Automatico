using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio;

/// <summary>Splash de Yokai Radio. Implementa IInterfaz: el flujo le dice que mostrar; todo en el hilo de la interfaz.</summary>
public partial class MainWindow : Window, IInterfaz
{
    private readonly Opciones _opciones;
    private readonly CancellationTokenSource _cts = new();
    private readonly TextBlock[] _iconos;
    private readonly TextBlock[] _notas;
    private bool _cierreBloqueado;
    private bool _indeterminada;
    private double _anchoAnimado; // ancho con el que se lanzó la animación indeterminada (0 = parada)
    private double? _fraccion = 0;

    public MainWindow(Opciones opciones)
    {
        _opciones = opciones;
        InitializeComponent();
        _iconos = new[] { Icono0, Icono1, Icono2, Icono3 };
        _notas = new[] { Nota0, Nota1, Nota2, Nota3 };
        TextoVersion.Text = $"Launcher {App.Version}";
        CargarLogo();
        foreach (var paso in Enum.GetValues<Paso>())
            MarcarPaso(paso, EstadoPaso.Pendiente);
        Pista.SizeChanged += (_, _) => PintarBarra();
        Loaded += async (_, _) => await EjecutarAsync();
        Closing += Ventana_Closing;
    }

    private void CargarLogo()
    {
        try
        {
            // El .ico trae un solo cuadro (256 px); se elige el mayor por si algun dia trae varios.
            var decoder = BitmapDecoder.Create(new Uri("pack://application:,,,/Yokai-SRS.ico"), BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            Logo.Source = decoder.Frames.OrderByDescending(f => f.PixelWidth).First();
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo cargar el logo: {ex.Message}");
        }
    }

    private async Task EjecutarAsync()
    {
        try
        {
            await new Flujo(this, _opciones).EjecutarAsync(_cts.Token);
        }
        catch (OperationCanceledException)
        {
            Registro.Info("Cancelado al cerrar la ventana");
        }
        catch (Exception ex)
        {
            Registro.Error($"Error inesperado: {ex}");
            MarcarPaso(Paso.ScRadio, EstadoPaso.Error);
            try
            {
                await ElegirAsync($"Error inesperado: {ex.Message}", true, "Salir");
            }
            catch (OperationCanceledException) { }
        }
        _cierreBloqueado = false;
        Close();
    }

    // === IInterfaz ===

    public void MarcarPaso(Paso paso, EstadoPaso estado, string? nota = null)
    {
        var i = (int)paso;
        var (glifo, pincel) = estado switch
        {
            EstadoPaso.Activo => ("●", (Brush)FindResource("Acento")),
            EstadoPaso.Hecho => ("✓", (Brush)FindResource("Bien")),
            EstadoPaso.Omitido => ("–", (Brush)FindResource("TextoSuave")),
            EstadoPaso.Error => ("✕", (Brush)FindResource("Acento")),
            _ => ("○", (Brush)FindResource("TextoSuave")),
        };
        _iconos[i].Text = glifo;
        _iconos[i].Foreground = pincel;
        _notas[i].Text = nota ?? "";
    }

    public void Estado(string texto)
    {
        TextoEstado.Foreground = (Brush)FindResource("Texto");
        TextoEstado.Text = texto;
        EnlaceDetalles.Visibility = Visibility.Collapsed;
        Registro.Info($"Estado: {texto}");
    }

    public void Progreso(double? fraccion, string? detalle)
    {
        _indeterminada = fraccion is null;
        _fraccion = fraccion;
        TextoDetalle.Text = detalle ?? "";
        PintarBarra();
    }

    public void BloquearCierre(bool bloquear)
    {
        _cierreBloqueado = bloquear;
        BotonCerrar.IsEnabled = !bloquear;
    }

    public void OfrecerBoton(string texto, Action alPulsar) => PonerBotones(new[] { texto }, _ =>
    {
        Registro.Info($"Elegido: {texto}");
        alPulsar();
    }, destacarPrimero: false);

    public void QuitarBoton()
    {
        Botones.Visibility = Visibility.Collapsed;
        Botones.Children.Clear();
    }

    public Task<int> ElegirAsync(string texto, bool esError, params string[] botones) => Elegir(texto, esError, botones, false);

    public Task<int> ElegirOAjustesAsync(string texto, bool esError, params string[] botones) => Elegir(texto, esError, botones, true);

    // Pregunta abierta que también responde "Ajustes" (null = ninguna, o una que no lo admite).
    private TaskCompletionSource<int>? _eleccionConAjustes;

    private Task<int> Elegir(string texto, bool esError, string[] botones, bool admiteAjustes)
    {
        Progreso(0, null); // esperando al usuario: la barra no corre
        TextoEstado.Foreground = esError ? (Brush)FindResource("Acento") : (Brush)FindResource("Texto");
        TextoEstado.Text = texto;
        EnlaceDetalles.Visibility = esError ? Visibility.Visible : Visibility.Collapsed; // solo con un error o aviso final
        Registro.Info($"Pregunta/aviso: {texto.Replace('\n', ' ')} [{string.Join(" / ", botones)}]");

        var tcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        _eleccionConAjustes = admiteAjustes ? tcs : null;
        PonerBotones(botones, indice =>
        {
            Registro.Info($"Elegido: {botones[indice]}");
            EnlaceDetalles.Visibility = Visibility.Collapsed;
            _eleccionConAjustes = null;
            tcs.TrySetResult(indice);
        });
        // "Ajustes" ya estaba pulsado al llegar aquí (p. ej. durante la espera anterior): responde de inmediato.
        if (admiteAjustes && AjustesSolicitados) ResponderConAjustes();
        return tcs.Task;
    }

    // Contraseña (y nombre): las cajas se vacían al leerlas y nada de lo escrito pasa por el registro (solo qué botón se pulsó).
    private bool _formularioActivo;

    public Task<string?> PedirContrasenaAsync(string texto)
    {
        Progreso(0, null);
        TextoEstado.Foreground = (Brush)FindResource("Texto");
        TextoEstado.Text = texto;
        EnlaceDetalles.Visibility = Visibility.Collapsed;
        Registro.Info("Pregunta: contraseña [Guardar / Ahora no]");

        var tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        AbrirFormulario(pedirNombre: false, nombreInicial: null, aviso: null, etiquetaClave: null);
        PonerBotones(new[] { "Guardar", "Ahora no" }, indice =>
        {
            var escrita = CajaContrasena.Password;
            CerrarFormulario();
            Registro.Info(indice == 0 ? "Elegido: Guardar" : "Elegido: Ahora no");
            tcs.TrySetResult(indice == 0 && escrita.Length > 0 ? escrita : null);
        });
        return tcs.Task;
    }

    /// <summary>Entrega 1d: nombre y/o contraseña con validación en la propia ventana (no vuelve hasta que sirven o se pulsa el secundario).</summary>
    public Task<DatosConexion?> PedirDatosAsync(SolicitudDatos s)
    {
        Progreso(0, null);
        TextoEstado.Foreground = (Brush)FindResource("TextoSuave");
        TextoEstado.Text = s.Titulo ?? "";
        EnlaceDetalles.Visibility = Visibility.Collapsed;
        Registro.Info($"Pantalla de datos: nombre={s.PedirNombre}, contraseña={s.PedirContrasena}{(s.ContrasenaOpcional ? " (opcional)" : "")}"
            + $"{(s.Aviso is null ? "" : $", aviso '{s.Aviso}'")} [Guardar / {s.BotonSecundario}]");

        var tcs = new TaskCompletionSource<DatosConexion?>(TaskCreationOptions.RunContinuationsAsynchronously);
        AbrirFormulario(s.PedirNombre, s.NombreInicial, s.Aviso, s.PedirContrasena ? Conector.TextoPregunta : null);
        if (!s.PedirContrasena) FilaClave.Visibility = Visibility.Collapsed;

        void Armar() => PonerBotones(new[] { "Guardar", s.BotonSecundario }, indice =>
        {
            if (indice == 0)
            {
                var error = Validar(s);
                if (error is not null)
                {
                    Registro.Info($"Datos no válidos: {error}");
                    AvisoFormulario.Text = error;
                    AvisoFormulario.Visibility = Visibility.Visible;
                    Armar(); // el formulario sigue abierto
                    EnfocarPrimeraCaja();
                    return;
                }
                var nombre = s.PedirNombre ? CajaNombre.Text.Trim() : null;
                var clave = s.PedirContrasena && CajaContrasena.Password.Length > 0 ? CajaContrasena.Password : null;
                CerrarFormulario();
                Registro.Info("Elegido: Guardar");
                tcs.TrySetResult(new DatosConexion(nombre, clave));
                return;
            }
            CerrarFormulario();
            Registro.Info($"Elegido: {s.BotonSecundario}");
            tcs.TrySetResult(null);
        });
        Armar();
        return tcs.Task;
    }

    private string? Validar(SolicitudDatos s)
    {
        if (s.PedirNombre)
        {
            var nombre = CajaNombre.Text.Trim();
            if (nombre != (s.NombreInicial ?? "")) // un nombre que ya estaba guardado no se vuelve a juzgar
            {
                var error = Conexion.NombreNoValido(nombre);
                if (error is not null) return error;
            }
            else if (nombre.Length == 0) return Conexion.NombreNoValido(nombre);
        }
        if (s.PedirContrasena && !s.ContrasenaOpcional && CajaContrasena.Password.Length == 0)
            return "Escribe la contraseña.";
        return null;
    }

    private void AbrirFormulario(bool pedirNombre, string? nombreInicial, string? aviso, string? etiquetaClave)
    {
        _formularioActivo = true;
        EnlaceAjustes.Visibility = Visibility.Collapsed; // el formulario ya es Ajustes
        Pasos.Visibility = pedirNombre || aviso is not null || etiquetaClave is not null ? Visibility.Collapsed : Visibility.Visible;
        AvisoFormulario.Text = aviso ?? "";
        AvisoFormulario.Visibility = aviso is null ? Visibility.Collapsed : Visibility.Visible;
        FilaNombre.Visibility = pedirNombre ? Visibility.Visible : Visibility.Collapsed;
        CajaNombre.Text = nombreInicial ?? "";
        FilaClave.Visibility = Visibility.Visible;
        EtiquetaClave.Text = etiquetaClave ?? "";
        EtiquetaClave.Visibility = etiquetaClave is null ? Visibility.Collapsed : Visibility.Visible;
        CajaContrasena.Clear();
        Formulario.Visibility = Visibility.Visible;
        EnfocarPrimeraCaja();
    }

    private void CerrarFormulario()
    {
        CajaContrasena.Clear();
        CajaNombre.Clear();
        Formulario.Visibility = Visibility.Collapsed;
        Pasos.Visibility = Visibility.Visible;
        if (!_ajustesOculto) EnlaceAjustes.Visibility = Visibility.Visible;
        _formularioActivo = false;
    }

    private void EnfocarPrimeraCaja() => Dispatcher.BeginInvoke(new Action(() =>
    {
        if (FilaNombre.Visibility == Visibility.Visible) CajaNombre.Focus();
        else CajaContrasena.Focus();
    }), System.Windows.Threading.DispatcherPriority.Input);

    // Enter en una caja = [Guardar]
    private void Caja_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _formularioActivo && Botones.Children.Count > 0)
            ((Button)Botones.Children[0]).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
    }

    // === Ajustes (enlace discreto de la splash) ===

    public bool AjustesSolicitados { get; private set; }
    private bool _ajustesOculto;

    public void OcultarAjustes()
    {
        _ajustesOculto = true;
        EnlaceAjustes.Visibility = Visibility.Collapsed;
    }

    public bool TomarAjustes()
    {
        var pedido = AjustesSolicitados;
        if (pedido)
        {
            AjustesSolicitados = false;
            EnlaceAjustes.IsEnabled = true;
            EnlaceAjustes.Opacity = 1;
            EnlaceAjustes.Content = "Ajustes";
        }
        return pedido;
    }

    private void Ajustes_Click(object sender, RoutedEventArgs e)
    {
        // El recorrido sigue (puede estar descargando o conectando): el flujo lo toma al llegar a la conexión o en el siguiente intento.
        AjustesSolicitados = true;
        EnlaceAjustes.IsEnabled = false;
        EnlaceAjustes.Opacity = 0.6;
        EnlaceAjustes.Content = "Ajustes: se abren enseguida";
        Registro.Info("Ajustes pedidos");
        ResponderConAjustes();
    }

    /// <summary>Si hay una pregunta abierta que admite "Ajustes", la cierra con <see cref="IInterfaz.EleccionAjustes"/> (sin los botones).</summary>
    private void ResponderConAjustes()
    {
        var tcs = _eleccionConAjustes;
        if (tcs is null) return;
        _eleccionConAjustes = null;
        QuitarBoton();
        EnlaceDetalles.Visibility = Visibility.Collapsed;
        tcs.TrySetResult(IInterfaz.EleccionAjustes);
    }

    public void Ocultar()
    {
        if (IsVisible) Hide();
    }

    public void Mostrar()
    {
        if (IsVisible) return;
        Show();
        Activate();
    }

    private void PonerBotones(string[] botones, Action<int> alElegir, bool destacarPrimero = true)
    {
        Botones.Children.Clear();
        for (var i = 0; i < botones.Length; i++)
        {
            var indice = i;
            var destacado = destacarPrimero && i == 0;
            var boton = new Button
            {
                Content = botones[i],
                Style = (Style)FindResource("Boton"),
                Background = (Brush)FindResource(destacado ? "Acento" : "Secundario"),
                Tag = (Brush)FindResource(destacado ? "AcentoHover" : "SecundarioHover"),
            };
            boton.Click += (_, _) =>
            {
                QuitarBoton();
                alElegir(indice);
            };
            Botones.Children.Add(boton);
        }
        Botones.Visibility = Visibility.Visible;
    }

    // === Barra: real (fraccion) o indeterminada (franja que va y viene) ===

    private void PintarBarra()
    {
        var ancho = Pista.ActualWidth > 0 ? Pista.ActualWidth : 510;
        if (_indeterminada)
        {
            if (_anchoAnimado == ancho) return; // ya corre: cambiar el texto no reinicia la franja
            _anchoAnimado = ancho;
            Relleno.Width = ancho * 0.3;
            var animacion = new DoubleAnimation(-ancho * 0.3, ancho, TimeSpan.FromSeconds(1.2)) { RepeatBehavior = RepeatBehavior.Forever };
            Mov.BeginAnimation(TranslateTransform.XProperty, animacion);
        }
        else
        {
            _anchoAnimado = 0;
            Mov.BeginAnimation(TranslateTransform.XProperty, null);
            Mov.X = 0;
            Relleno.Width = ancho * Math.Clamp(_fraccion ?? 0, 0, 1);
        }
    }

    // === Ventana ===

    private void Ventana_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        try { DragMove(); } catch (InvalidOperationException) { }
    }

    private void Ventana_Closing(object? sender, CancelEventArgs e)
    {
        if (_cierreBloqueado)
        {
            e.Cancel = true;
            return;
        }
        _cts.Cancel();
    }

    private void Cerrar_Click(object sender, RoutedEventArgs e) => Close();

    private void Detalles_Click(object sender, RoutedEventArgs e)
    {
        var ruta = Registro.Ruta;
        if (ruta is null || !File.Exists(ruta)) return;
        try
        {
            Process.Start(new ProcessStartInfo(ruta) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Registro.Aviso($"No se pudo abrir el registro: {ex.Message}");
        }
    }
}
