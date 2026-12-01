namespace YokaiRadio.Logica;

/// <summary>
/// Un SR-ClientRadio que ya está en ejecución cuando arranca el launcher.
/// <paramref name="Ventana"/> = ventana visible a la que se puede traer al frente (0 = ninguna).
/// </summary>
public sealed record InfoCliente(int Pid, DateTime? Inicio, int VentanasTotales, int VentanasVisibles, bool Responde, long Ventana)
{
    /// <summary>
    /// "No se ve": ninguna ventana visible (proceso retenido antes de arrancar, sin interfaz) o ventana colgada.
    /// Una radio minimizada cuenta como visible (sigue en la barra de tareas).
    /// </summary>
    public bool NoSeVe => VentanasVisibles == 0 || !Responde;

    /// <summary>
    /// Red de seguridad: un proceso de menos de <paramref name="gracia"/> puede estar arrancando (una radio lanzada oculta no tiene
    /// ventanas hasta conectar), así que nunca se trata como retenido. Sin hora de inicio se cuenta como reciente (el que llama acota la espera).
    /// </summary>
    public bool EsReciente(DateTime ahora, TimeSpan gracia) => Inicio is not { } i || ahora - i < gracia;

    /// <summary>
    /// Línea para launcher-log.txt: PID, hora de inicio y ventanas. "Responde" solo se sabe de las ventanas visibles (IsHungAppWindow):
    /// sin ninguna visible no hay nada que responda, y decir "responde" despistaba (1.0.3).
    /// </summary>
    public string Describir()
    {
        var inicio = Inicio is { } i ? i.ToString("yyyy-MM-dd HH:mm:ss") : "desconocida";
        var estado = VentanasVisibles == 0 ? "sin ventanas visibles" : Responde ? "responde" : "no responde";
        return $"PID {Pid}, inicio {inicio}, {VentanasTotales} ventanas ({VentanasVisibles} visibles), "
            + $"{estado} -> {(NoSeVe ? "no se ve" : "se ve")}";
    }
}
