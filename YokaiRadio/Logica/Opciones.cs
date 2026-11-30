namespace YokaiRadio.Logica;

/// <summary>Argumentos de linea de comandos: las tres opciones de hoy del ps1 y dos solo para pruebas.</summary>
public sealed class Opciones
{
    /// <summary>Forzar descargar y reinstalar SC-Radio aunque ya este al dia.</summary>
    public bool Reinstalar { get; private set; }
    /// <summary>Abrir sin conectar (lo usa la entrega 1c).</summary>
    public bool SinAutoConexion { get; private set; }
    /// <summary>Olvidar la contrasena EAM guardada (lo usa la entrega 1c).</summary>
    public bool CambiarContrasenaEAM { get; private set; }
    /// <summary>Solo pruebas: carpeta que sustituye a %LOCALAPPDATA%\DCS-SimpleRadio-Standalone.</summary>
    public string? Raiz { get; private set; }
    /// <summary>Solo pruebas: repo de GitHub "dueno/nombre" que sustituye al del fork.</summary>
    public string? Repo { get; private set; }
    public List<string> Desconocidos { get; } = new();

    /// <summary>Acepta -X, --X y /X (sin distinguir mayusculas); --raiz y --repo con valor separado o con '='.</summary>
    public static Opciones Parsear(IEnumerable<string> args)
    {
        var o = new Opciones();
        var lista = args.ToList();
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
                case "raiz":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.Raiz = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                case "repo":
                    if (valor is null && i + 1 < lista.Count) valor = lista[++i];
                    o.Repo = string.IsNullOrWhiteSpace(valor) ? null : valor;
                    break;
                default: o.Desconocidos.Add(a); break;
            }
        }
        return o;
    }
}
