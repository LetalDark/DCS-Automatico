namespace YokaiRadio.Logica;

/// <summary>Argumentos de linea de comandos: las tres opciones de hoy del ps1, <c>--comprobar</c> (lo usa el ps1 migrador) y varias solo para pruebas.</summary>
public sealed class Opciones
{
    /// <summary>Forzar descargar y reinstalar SC-Radio aunque ya este al dia.</summary>
    public bool Reinstalar { get; private set; }
    /// <summary>Abrir SC-Radio sin conectar.</summary>
    public bool SinAutoConexion { get; private set; }
    /// <summary>Olvidar la contrasena EAM guardada y volver a pedirla.</summary>
    public bool CambiarContrasenaEAM { get; private set; }
    /// <summary>Solo pruebas: carpeta que sustituye a %LOCALAPPDATA%\DCS-SimpleRadio-Standalone.</summary>
    public string? Raiz { get; private set; }
    /// <summary>Solo pruebas: repo de GitHub "dueno/nombre" que sustituye al del fork.</summary>
    public string? Repo { get; private set; }
    /// <summary>
    /// Solo pruebas (<c>--fuenteLauncher</c>): de donde sale la ultima version del launcher. Una carpeta (con
    /// YokaiRadio.exe, YokaiRadio.exe.sha256 y opcionalmente version.txt) o la URL base de un repo estilo
    /// https://github.com/dueno/nombre. Sin valor: las releases de LetalDark/DCS-Automatico.
    /// </summary>
    public string? FuenteLauncher { get; private set; }
    /// <summary>
    /// <c>--comprobar</c>: sale con codigo 0 sin abrir ninguna ventana. Lo usa el ps1 migrador para saber que este exe
    /// arranca en ese PC (runtime, antivirus) antes de pasarle el control.
    /// </summary>
    public bool Comprobar { get; private set; }
    /// <summary>
    /// Solo pruebas (<c>--canal</c>): de donde sale canal.txt. Un archivo, una URL o, sin valor, el de la rama main del repo.
    /// </summary>
    public string? FuenteCanal { get; private set; }
    /// <summary>Los argumentos tal como llegaron, para relanzar el exe actualizado con los mismos.</summary>
    public IReadOnlyList<string> ArgumentosOriginales { get; private set; } = Array.Empty<string>();
    public List<string> Desconocidos { get; } = new();

    /// <summary>Acepta -X, --X y /X (sin distinguir mayusculas); --raiz y --repo con valor separado o con '='.</summary>
    public static Opciones Parsear(IEnumerable<string> args)
    {
        var o = new Opciones();
        var lista = args.ToList();
        o.ArgumentosOriginales = lista.ToArray();
        for (var i = 0; i < lista.Count; i++)
        {
            var a = lista[i];
            var nombre = a.TrimStart('-', '/');
            string? valor = null;
            var igual = nombre.IndexOf('=');
            if (igual >= 0) { valor = nombre[(igual + 1)..]; nombre = nombre[..igual]; }

            switch (nombre.ToLowerInvariant())
            {
                case "reinstalar": o.Reinstalar = true; break;
                case "sinautoconexion": o.SinAutoConexion = true; break;
                case "cambiarcontrasenaeam": o.CambiarContrasenaEAM = true; break;
                case "comprobar": o.Comprobar = true; break;
                case "canal":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.FuenteCanal = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                case "raiz":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.Raiz = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                case "repo":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.Repo = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                case "fuentelauncher":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.FuenteLauncher = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                default: o.Desconocidos.Add(a); break;
            }
        }
        return o;
    }
}
