namespace YokaiRadio.Servicios;

public enum Paso { Launcher, ScRadio, Archivos, Radio }

public enum EstadoPaso { Pendiente, Activo, Hecho, Omitido, Error }

/// <summary>Lo que se pide en la pantalla de datos (1d). Nombre null = no se pidió; Contrasena null/vacía = no se pidió o se deja la actual.</summary>
public sealed record DatosConexion(string? Nombre, string? Contrasena);

/// <param name="PedirNombre">Mostrar la caja del nombre (con <paramref name="NombreInicial"/> escrito).</param>
/// <param name="PedirContrasena">Mostrar la caja de la contraseña (texto de <c>Conector.TextoPregunta</c>, exacto).</param>
/// <param name="ContrasenaOpcional">Ajustes: la contraseña vacía significa "no cambiarla".</param>
/// <param name="Aviso">Línea en rojo encima de las cajas (p. ej. "Contraseña incorrecta"), o null.</param>
/// <param name="Titulo">Línea de contexto bajo el título (solo Ajustes), o null.</param>
/// <param name="BotonSecundario">"Salir" (faltan datos: sin ellos no se abre la radio) o "Cancelar" (Ajustes).</param>
public sealed record SolicitudDatos(bool PedirNombre, string? NombreInicial, bool PedirContrasena, bool ContrasenaOpcional,
    string? Aviso, string? Titulo, string BotonSecundario);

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
    /// Un botón suelto mientras algo corre: no espera respuesta. Al pulsarlo se quita y llama a <paramref name="alPulsar"/>.
    /// </summary>
    void OfrecerBoton(string texto, Action alPulsar);
    /// <summary>Quita el botón de <see cref="OfrecerBoton"/>. Idempotente.</summary>
    void QuitarBoton();
    /// <summary>Lo que devuelve <see cref="ElegirOAjustesAsync"/> si se pulsa "Ajustes" en lugar de un botón.</summary>
    const int EleccionAjustes = -1;
    /// <summary>
    /// Como <see cref="ElegirAsync"/>, pero pulsar "Ajustes" mientras se espera también responde: devuelve <see cref="EleccionAjustes"/>
    /// y deja la petición pendiente para <see cref="TomarAjustes"/> (el enlace no se queda esperando a que se pulse un botón).
    /// </summary>
    Task<int> ElegirOAjustesAsync(string texto, bool esError, params string[] botones);
    /// <summary>
    /// Muestra el texto con una caja de contraseña y [Guardar]/[Ahora no]. Devuelve la contraseña escrita, o null si se
    /// elige [Ahora no] o se guarda con la caja vacía (como el Enter vacío del ps1). Nunca se registra.
    /// </summary>
    Task<string?> PedirContrasenaAsync(string texto);
    /// <summary>
    /// Entrega 1d (fork &gt;= sc.4): pantalla con el nombre y/o la contraseña, según <see cref="SolicitudDatos"/>. Valida en la
    /// ventana (nombre con <c>Conexion.NombreNoValido</c>, contraseña obligatoria salvo <c>ContrasenaOpcional</c>) y no devuelve
    /// hasta que los datos sirven o se pulsa el botón secundario (null). La contraseña nunca se registra.
    /// </summary>
    Task<DatosConexion?> PedirDatosAsync(SolicitudDatos solicitud);
    /// <summary>true si el usuario pulsó "Ajustes" en la splash y aún no se ha atendido (no lo consume).</summary>
    bool AjustesSolicitados { get; }
    /// <summary>
    /// Devuelve si se pulsó "Ajustes" y lo da por atendido (el enlace vuelve a poder pulsarse). Con true, la conexión pide nombre y
    /// contraseña aunque no falten.
    /// </summary>
    bool TomarAjustes();
    /// <summary>Quita el enlace "Ajustes" (ya no se puede cambiar nada). Idempotente.</summary>
    void OcultarAjustes();
    /// <summary>true mientras hay que impedir cerrar la ventana (extraer a medias dejaria SC-Radio roto).</summary>
    void BloquearCierre(bool bloquear);
    /// <summary>Oculta la ventana (el proceso sigue vivo). Idempotente.</summary>
    void Ocultar();
    /// <summary>Vuelve a mostrar la ventana si estaba oculta. Idempotente.</summary>
    void Mostrar();
}
