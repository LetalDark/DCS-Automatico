using System.IO;
using System.Text;

namespace YokaiRadio.Logica;

public sealed record ResultadoFusion(IReadOnlyList<string> Lineas, IReadOnlyList<string> Anadidos, IReadOnlyList<string> Renombrados)
{
    public bool HayCambios => Anadidos.Count > 0 || Renombrados.Count > 0;
}

/// <summary>
/// Port de Merge-FavouriteServers. Formato de cada fila: Nombre,Direccion,EsDefecto,Contrasena (la escribe y la lee SC-Radio).
/// El CSV local es del usuario (su contrasena EAM y su servidor por defecto): no se sobrescribe. De cada fila del repo, si su
/// direccion ya esta en local solo se actualiza el nombre; si no, se anade. Las filas locales, su columna 4 y su marca de defecto
/// se conservan; una fila nueva solo trae la marca de defecto si en local no hay ninguna.
/// Nunca se devuelve ni se registra la columna 4: solo nombres y recuentos.
/// </summary>
public static class Favoritos
{
    private static readonly UTF8Encoding Utf8 = new(false);

    public static ResultadoFusion Fusionar(IEnumerable<string> local, IEnumerable<string> repo)
    {
        // Filas locales: se guardan tal cual; solo se rehace la linea si se cambia el nombre
        var salida = new List<string>();
        var porDireccion = new Dictionary<string, int>();
        var hayDefecto = false;
        foreach (var linea in local)
        {
            if (linea.Trim().Length == 0) continue;
            salida.Add(linea);
            var p = linea.Split(',');
            if (p.Length >= 3)
            {
                var clave = p[1].Trim().ToLowerInvariant();
                if (clave.Length > 0 && !porDireccion.ContainsKey(clave)) porDireccion[clave] = salida.Count - 1;
                if (EsVerdadero(p[2])) hayDefecto = true;
            }
        }

        var anadidos = new List<string>();
        var renombrados = new List<string>();
        foreach (var linea in repo)
        {
            if (linea.Trim().Length == 0) continue;
            var r = linea.Split(',').ToList();
            if (r.Count < 3 || r[1].Trim().Length == 0) continue; // fila que SC-Radio tampoco leeria
            var nombre = r[0];
            var clave = r[1].Trim().ToLowerInvariant();
            if (porDireccion.TryGetValue(clave, out var i))
            {
                var p = salida[i].Split(',');
                if (p.Length >= 3 && !string.Equals(p[0], nombre, StringComparison.Ordinal))
                {
                    p[0] = nombre;
                    salida[i] = string.Join(',', p);
                    renombrados.Add(nombre);
                }
            }
            else
            {
                while (r.Count < 4) r.Add("");
                if (hayDefecto) r[2] = "False";
                else if (EsVerdadero(r[2])) hayDefecto = true;
                salida.Add(string.Join(',', r));
                porDireccion[clave] = salida.Count - 1;
                anadidos.Add(nombre);
            }
        }
        return new ResultadoFusion(salida, anadidos, renombrados);
    }

    /// <summary>
    /// Fusiona el archivo del repo en el local. Sin local, lo copia tal cual. Si hay cambios lo reescribe como SC-Radio
    /// (UTF-8 sin BOM, una fila por linea con CRLF) y lo sustituye de una vez; si no, no lo toca.
    /// </summary>
    public static ResultadoFusion? FusionarArchivos(string archivoRepo, string archivoLocal)
    {
        if (!File.Exists(archivoLocal))
        {
            File.Copy(archivoRepo, archivoLocal, overwrite: true);
            return null;
        }
        var resultado = Fusionar(File.ReadAllLines(archivoLocal, Utf8), File.ReadAllLines(archivoRepo, Utf8));
        if (!resultado.HayCambios) return resultado;
        var temporal = archivoLocal + ".nuevo";
        File.WriteAllText(temporal, string.Join("\r\n", resultado.Lineas) + "\r\n", Utf8);
        File.Move(temporal, archivoLocal, overwrite: true);
        return resultado;
    }

    /// <summary>Misma regla que SC-Radio (ScRadioSameAddress): sin distinguir mayúsculas y con el puerto 5002 por defecto.</summary>
    private static string NormalizarDireccion(string direccion)
    {
        var d = direccion.Trim();
        return d.Contains(':') ? d : d + ":5002";
    }

    /// <summary>
    /// Vacía la contraseña (columna 4) de las filas con esa dirección; el resto de filas no se toca. SC-Radio usa la del favorito
    /// antes que la del launcher, así que una contraseña rechazada se quita para no pisar la que se pida después. Devuelve las
    /// líneas nuevas y cuántas filas se vaciaron. Nunca devuelve ni registra el valor vaciado.
    /// </summary>
    public static (List<string> Lineas, int Vaciadas) VaciarContrasena(IEnumerable<string> lineas, string direccion)
    {
        var salida = new List<string>();
        var vaciadas = 0;
        var buscada = NormalizarDireccion(direccion);
        foreach (var linea in lineas)
        {
            var p = linea.Split(',');
            if (p.Length >= 4 && bool.TryParse(p[2], out _)
                && NormalizarDireccion(p[1]).Equals(buscada, StringComparison.OrdinalIgnoreCase) && p[3].Trim().Length > 0)
            {
                salida.Add($"{p[0]},{p[1]},{p[2]},"); // como lo escribe SC-Radio: cuatro columnas, la última vacía
                vaciadas++;
            }
            else salida.Add(linea);
        }
        return (salida, vaciadas);
    }

    /// <summary>
    /// Vacía en el archivo la contraseña de los favoritos con esa dirección (SC-Radio debe estar cerrado: reescribe el archivo
    /// entero en cada cambio). Mismo formato que SC-Radio (UTF-8 sin BOM, CRLF) y sustitución de una vez. Devuelve cuántas filas
    /// se vaciaron; 0 si no había nada que vaciar. Si no se puede leer o escribir, lanza (el llamador decide).
    /// </summary>
    public static int VaciarContrasenaEnArchivo(string archivo, string direccion)
    {
        if (!File.Exists(archivo)) return 0;
        var (lineas, vaciadas) = VaciarContrasena(File.ReadAllLines(archivo, Utf8), direccion);
        if (vaciadas == 0) return 0;
        var temporal = archivo + ".nuevo";
        try
        {
            File.WriteAllText(temporal, string.Join("\r\n", lineas) + "\r\n", Utf8);
            File.Move(temporal, archivo, overwrite: true);
        }
        catch
        {
            try { File.Delete(temporal); } catch (Exception) { }
            throw;
        }
        return vaciadas;
    }

    private static bool EsVerdadero(string campo) => campo.Trim().Equals("True", StringComparison.OrdinalIgnoreCase);
}
