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

        Version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? Version;
        var carpeta = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        Registro.Iniciar(carpeta);
        Registro.Info($"Yokai Radio {Version} arrancando");

        DispatcherUnhandledException += (_, args) =>
        {
            Registro.Error($"Excepción no controlada: {args.Exception}");
            args.Handled = true;
        };

        var opciones = Opciones.Parsear(e.Args);
        new MainWindow(opciones).Show();
    }
}
