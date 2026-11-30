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

    private static bool EsVerdadero(string campo) => campo.Trim().Equals("True", StringComparison.OrdinalIgnoreCase);
}
