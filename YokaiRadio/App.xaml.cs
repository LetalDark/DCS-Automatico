using System.IO;
using System.Reflection;
using System.Windows;
using YokaiRadio.Logica;
using YokaiRadio.Servicios;

namespace YokaiRadio;

public partial class App : Application
{
    public static string Version { get; private set; } = "0.0.0";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // --comprobar: lo usa el ps1 migrador para saber que este exe arranca en este PC. Sin ventana, sin log, sin red.
        var opciones = Opciones.Parsear(e.Args);
        if (opciones.Comprobar)
        {
            Environment.Exit(0);
            return;
        }

        Version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? Version;
        var carpeta = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        Registro.Iniciar(carpeta);
        Registro.Info($"Yokai Radio {Version} arrancando");

        DispatcherUnhandledException += (_, args) =>
        {
            Registro.Error($"Excepción no controlada: {args.Exception}");
            args.Handled = true;
        };

        new MainWindow(opciones).Show();
    }
}
