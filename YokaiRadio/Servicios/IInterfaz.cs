namespace YokaiRadio.Servicios;

public enum Paso { Launcher, ScRadio, Archivos, Radio }

public enum EstadoPaso { Pendiente, Activo, Hecho, Omitido, Error }

/// <summary>Lo que el flujo necesita de la pantalla. Todas las llamadas se hacen desde el hilo de la interfaz.</summary>
public interface IInterfaz
{
    void MarcarPaso(Paso paso, EstadoPaso estado, string? nota = null);
    void Estado(string texto);
    /// <summary>fraccion 0..1 = barra real; null = indeterminada.</summary>
    void Progreso(double? fraccion, string? detalle);
    /// <summary>Muestra el texto y los botones y espera el elegido (indice). esError pinta el texto como error.</summary>
    Task<int> ElegirAsync(string texto, bool esError, params string[] botones);
    /// <summary>
    /// Muestra el texto con una caja de contraseña y [Guardar]/[Ahora no]. Devuelve la contraseña escrita, o null si se
    /// elige [Ahora no] o se guarda con la caja vacía (como el Enter vacío del ps1). Nunca se registra.
    /// </summary>
    Task<string?> PedirContrasenaAsync(string texto);
    /// <summary>true mientras hay que impedir cerrar la ventana (extraer a medias dejaria SC-Radio roto).</summary>
    void BloquearCierre(bool bloquear);
    /// <summary>Oculta la ventana (el proceso sigue vivo). Idempotente.</summary>
    void Ocultar();
    /// <summary>Vuelve a mostrar la ventana si estaba oculta. Idempotente.</summary>
    void Mostrar();
}
