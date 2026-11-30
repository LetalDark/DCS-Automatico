namespace YokaiRadio.Logica;

/// <summary>
/// El interruptor de la migracion: lo que dice <c>canal.txt</c> en la rama main del repo.
/// <c>ps1</c> = todos siguen con SRS-Launcher.cmd/.ps1; <c>exe</c> = el ps1 instala y lanza YokaiRadio.exe sin tocar los accesos;
/// <c>exe-accesos</c> = ademas cambia los accesos directos hacia el exe.
/// </summary>
public enum Canal
{
    Ps1,
    Exe,
    ExeAccesos,
}

public static class Canales
{
    /// <summary>
    /// Primera linea con texto (se saltan las vacias y las que empiezan por '#'), sin espacios ni BOM y sin distinguir mayusculas.
    /// Cualquier otra cosa (vacio, una palabra rara, una pagina de error) = null. El ps1 hace exactamente lo mismo (ConvertTo-Canal).
    /// </summary>
    public static Canal? Parsear(string? texto)
    {
        if (texto is null) return null;
        foreach (var cruda in texto.Split('\n'))
        {
            var linea = cruda.Trim().TrimStart('﻿').Trim();
            if (linea.Length == 0 || linea.StartsWith('#')) continue;
            return linea.ToLowerInvariant() switch
            {
                "ps1" => Canal.Ps1,
                "exe" => Canal.Exe,
                "exe-accesos" => Canal.ExeAccesos,
                _ => null,
            };
        }
        return null;
    }
}
