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

    public Task<int> ElegirAsync(string texto, bool esError, params string[] botones)
    {
        Progreso(0, null); // esperando al usuario: la barra no corre
        TextoEstado.Foreground = esError ? (Brush)FindResource("Acento") : (Brush)FindResource("Texto");
        TextoEstado.Text = texto;
        EnlaceDetalles.Visibility = esError ? Visibility.Visible : Visibility.Collapsed; // solo con un error o aviso final
        Registro.Info($"Pregunta/aviso: {texto.Replace('\n', ' ')} [{string.Join(" / ", botones)}]");

        var tcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        PonerBotones(botones, indice =>
        {
            Registro.Info($"Elegido: {botones[indice]}");
            EnlaceDetalles.Visibility = Visibility.Collapsed;
            tcs.TrySetResult(indice);
        });
        return tcs.Task;
    }

    // Contraseña EAM: la caja se vacía al leerla y nunca pasa por el registro (solo se registra qué botón se pulsó).
    private TaskCompletionSource<string?>? _clave;

    public Task<string?> PedirContrasenaAsync(string texto)
    {
        Progreso(0, null);
        TextoEstado.Foreground = (Brush)FindResource("Texto");
        TextoEstado.Text = texto;
        EnlaceDetalles.Visibility = Visibility.Collapsed;
        Registro.Info("Pregunta: contraseña EAM [Guardar / Ahora no]");

        var tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _clave = tcs;
        CajaContrasena.Clear();
        CajaContrasena.Visibility = Visibility.Visible;
        PonerBotones(new[] { "Guardar", "Ahora no" }, indice =>
        {
            var escrita = CajaContrasena.Password;
            CajaContrasena.Clear();
            CajaContrasena.Visibility = Visibility.Collapsed;
            _clave = null;
            Registro.Info(indice == 0 ? "Elegido: Guardar" : "Elegido: Ahora no (sin EAM)");
            tcs.TrySetResult(indice == 0 && escrita.Length > 0 ? escrita : null);
        });
        Dispatcher.BeginInvoke(new Action(() => CajaContrasena.Focus()), System.Windows.Threading.DispatcherPriority.Input);
        return tcs.Task;
    }

    // Enter en la caja = [Guardar]
    private void CajaContrasena_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _clave is not null && Botones.Children.Count > 0)
            ((Button)Botones.Children[0]).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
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

    private void PonerBotones(string[] botones, Action<int> alElegir)
    {
        Botones.Children.Clear();
        for (var i = 0; i < botones.Length; i++)
        {
            var indice = i;
            var boton = new Button
            {
                Content = botones[i],
                Style = (Style)FindResource("Boton"),
                Background = (Brush)FindResource(i == 0 ? "Acento" : "Secundario"),
                Tag = (Brush)FindResource(i == 0 ? "AcentoHover" : "SecundarioHover"),
            };
            boton.Click += (_, _) =>
            {
                Botones.Visibility = Visibility.Collapsed;
                Botones.Children.Clear();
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
