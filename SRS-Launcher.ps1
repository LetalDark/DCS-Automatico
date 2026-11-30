# === SRS-Launcher.ps1 - TODO EN AppData (SIN ADMIN NUNCA) ===
# Uso normal: lo lanza SRS-Launcher.cmd sin parametros.
# -Reinstalar: fuerza descargar y reinstalar SRS aunque ya este en la ultima version (reparar / probar).
# -SinAutoConexion: abre SRS sin conectar al servidor, EAM ni panel AWACS (como antes).
# -CambiarContrasenaEAM: olvida la contrasena EAM guardada y la vuelve a pedir.
# RELEVO al launcher nuevo: actualiza SRS-Launcher.cmd, instala (si hace falta) y abre %LOCALAPPDATA%\Yokai Radio\YokaiRadio.exe con
# estos mismos argumentos y se cierra. Aqui NO se hace nada de la radio (SC-Radio, archivos del grupo, contrasena, conexion): lo hace el exe.
# Interruptor de emergencia: canal.txt del repo = ps1 -> flujo antiguo completo (el resto de este archivo, sin cambios).
param([switch]$Reinstalar, [switch]$SinAutoConexion, [switch]$CambiarContrasenaEAM)

# === CONFIGURACION GLOBAL (antes de cualquier descarga) ===
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
# Sin barra de progreso: en PowerShell 5.1 hace Invoke-WebRequest ~10 veces mas lento
$ProgressPreference = 'SilentlyContinue'
# TLS 1.2 siempre; TLS 1.3 solo si el .NET instalado lo conoce
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13
} catch { }

# SRS que se instala: SC-Radio, el fork de DCS-SimpleRadioStandalone con el panel de radios
# como ventana principal y la conexion EAM automatica (-host=<servidor> -eam).
# Sus versiones son "<version oficial>-sc.<N>", por ejemplo 2.4.1.0-sc.1.
$SrsRepo = "LetalDark/DCS-SimpleRadioStandalone"

# === RELEVO AL LAUNCHER .EXE (YokaiRadio.exe) ===
# Circuito: el launcher viejo se actualiza (el .cmd), instala/abre el nuevo y se cierra; el nuevo hace todo lo demas.
# canal.txt (rama main del repo) es solo el interruptor de emergencia: "ps1" = flujo antiguo completo (sin exe); cualquier otra cosa,
# o sin red / ilegible = relevo. "exe-accesos" = relevo y ademas se cambian los accesos directos al exe: solo el "SRS Yokai Radio.lnk"
# del escritorio y un "Yokai Radio.lnk" nuevo en el menu Inicio del usuario (nunca los anclados de la barra de tareas ni del menu Inicio).
# Si el exe no se puede instalar o abrir (sin hash, sin runtime, descarga, hash malo, no arranca...): mensaje en llano y se cierra,
# sin flujo viejo de radio. El exe se baja de una release FIJA (no latest) y se comprueba con este SHA-256; despues el propio exe se
# actualiza solo.
$CanalUrl  = "https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/canal.txt"
$ExeUrl    = "https://github.com/LetalDark/DCS-Automatico/releases/download/launcher-v1.0.0/YokaiRadio.exe"
# SHA-256 de YokaiRadio.exe en la release launcher-v1.0.0 (el de su archivo YokaiRadio.exe.sha256). Mientras no sea un hash
# de 64 caracteres hexadecimales la migracion queda desactivada (se sigue con el flujo de siempre).
$ExeSha256 = "9f14e2cbabf6cf318a1724172725e5f8ba633404e349053594f25b45ef33538d"

# SRS-Launcher.cmd (lo que abre el acceso directo) se actualiza desde aqui, como PRIMER paso (ver Update-LauncherCmd).
$CmdUrl    = "https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/SRS-Launcher.cmd"

# "ps1" | "exe" | "exe-accesos" a partir del texto de canal.txt: primera linea con texto (sin vacias ni '#'), sin espacios ni BOM,
# sin distinguir mayusculas. Cualquier otra cosa = $null. Igual que Canales.Parsear del exe.
function ConvertTo-Canal([string]$Texto) {
    if ($null -eq $Texto) { return $null }
    foreach ($cruda in ($Texto -split "`n")) {
        $linea = $cruda.Trim().TrimStart([char]0xFEFF).Trim()
        if ($linea.Length -eq 0 -or $linea.StartsWith('#')) { continue }
        $v = $linea.ToLowerInvariant()
        if ($v -eq 'ps1' -or $v -eq 'exe' -or $v -eq 'exe-accesos') { return $v }
        return $null
    }
    return $null
}

# Lee canal.txt (por defecto de GitHub; $Fuente = archivo o URL, solo para pruebas). $null = no se pudo leer o no se entiende.
function Get-CanalLauncher([string]$Fuente = '') {
    try {
        if ($Fuente -and $Fuente -notmatch '^https?://') {
            if (-not (Test-Path -LiteralPath $Fuente)) { return $null }
            return (ConvertTo-Canal ([System.IO.File]::ReadAllText($Fuente)))
        }
        $url = $Fuente
        if (-not $url) { $url = $script:CanalUrl }
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop
        return (ConvertTo-Canal ([string]$r.Content))
    } catch {
        return $null
    }
}

# El exe necesita el runtime de escritorio de .NET 10 (el mismo que SC-Radio). Sin el, el exe no arranca y Windows muestra un aviso:
# mejor no probarlo. $Raices = carpetas "dotnet" donde mirar (por defecto DOTNET_ROOT y Program Files).
function Test-RuntimeDesktop10([string[]]$Raices = @()) {
    if ($Raices.Count -eq 0) {
        $pf = $env:ProgramW6432
        if (-not $pf) { $pf = $env:ProgramFiles }
        $Raices = @($env:DOTNET_ROOT, (Join-Path $pf 'dotnet')) | Where-Object { $_ }
    }
    foreach ($r in $Raices) {
        $d = Join-Path $r 'shared\Microsoft.WindowsDesktop.App'
        if (Test-Path -LiteralPath $d) {
            $hay = Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '10.*' }
            if ($hay) { return $true }
        }
    }
    return $false
}

# YokaiRadio.exe --comprobar: sale con 0 sin abrir ventana. Si tarda mas de $SegundosMax (por ejemplo un aviso de Windows
# esperando a que lo cierren) se cierra ESE proceso y cuenta como fallo.
function Test-ExeLauncher([string]$Exe, [int]$SegundosMax = 15) {
    $p = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = '--comprobar'
        $psi.WorkingDirectory = Split-Path $Exe -Parent
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        if (-not $p.WaitForExit($SegundosMax * 1000)) {
            try { $p.Kill() } catch { }
            return $false
        }
        return ($p.ExitCode -eq 0)
    } catch {
        return $false
    } finally {
        if ($p) { $p.Dispose() }
    }
}

# Motivo (en llano) del ultimo fallo al preparar o abrir el exe; lo muestra Invoke-RelevoExe. Nunca lleva la contrasena (el script no la toca).
$script:MotivoRelevo = ''

# Baja el exe de $Fuente (URL o archivo local para pruebas) a "<exe>.part", comprueba el SHA-256, lo mueve, lo comprueba con
# --comprobar y vuelve a mirar a los 2 s (un antivirus puede borrarlo o cambiarlo justo despues de la primera ejecucion).
# $true = instalado y verificado. Cualquier fallo deja la carpeta sin exe a medias, apunta el motivo y devuelve $false.
function Install-ExeLauncher([string]$Exe, [string]$Fuente, [string]$Sha256) {
    if ($Sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        $script:MotivoRelevo = 'este launcher aun no tiene fijada la version del nuevo (falta el hash de la release)'
        return $false
    }
    $part = "$Exe.part"
    $paso = 'no se pudo preparar la carpeta de instalacion'
    try {
        $null = New-Item -ItemType Directory -Path (Split-Path $Exe -Parent) -Force -ErrorAction Stop
        Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        Write-Host "[DEBUG] Instalando YokaiRadio.exe desde $Fuente" -ForegroundColor Gray
        $paso = 'no se pudo descargar'
        if ($Fuente -match '^https?://') {
            Invoke-WebRequest -Uri $Fuente -OutFile $part -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
        } else {
            Copy-Item -LiteralPath $Fuente -Destination $part -Force -ErrorAction Stop
        }
        $paso = 'no se pudo comprobar lo descargado'
        if ((Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash -ne $Sha256) {
            $script:MotivoRelevo = 'lo descargado no coincide con la version esperada del launcher nuevo (no se instala)'
            Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
            return $false
        }
        $paso = 'no se pudo instalar'
        Move-Item -LiteralPath $part -Destination $Exe -Force -ErrorAction Stop
        Unblock-File -LiteralPath $Exe -ErrorAction SilentlyContinue
        if (-not (Test-ExeLauncher $Exe)) {
            $script:MotivoRelevo = 'el launcher nuevo no arranca en este PC (comprobacion fallida)'
            Remove-Item -LiteralPath $Exe -Force -ErrorAction SilentlyContinue
            return $false
        }
        Start-Sleep -Seconds 2
        if ((-not (Test-Path -LiteralPath $Exe)) -or ((Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash -ne $Sha256)) {
            $script:MotivoRelevo = 'el launcher nuevo ha desaparecido o cambiado nada mas instalarlo (antivirus?)'
            Remove-Item -LiteralPath $Exe -Force -ErrorAction SilentlyContinue
            return $false
        }
        return $true
    } catch {
        $script:MotivoRelevo = "$paso ($($_.Exception.Message))"
        Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        return $false
    }
}

# Lanza el exe con los mismos argumentos y espera 2 s: si se ha cerrado con error (se ha caido al arrancar) devuelve $false y apunta
# el motivo. Si sigue abierto, o ha salido con 0 (por ejemplo se ha actualizado y relanzado), $true.
function Start-ExeLauncher([string]$Exe, [string[]]$Argumentos = @()) {
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = ($Argumentos -join ' ')
        $psi.WorkingDirectory = Split-Path $Exe -Parent
        $psi.UseShellExecute = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        if ($p) {
            if ($p.WaitForExit(2000) -and $p.ExitCode -ne 0) {
                $script:MotivoRelevo = "se ha cerrado nada mas abrirlo (codigo $($p.ExitCode))"
                return $false
            }
        }
        return $true
    } catch {
        $script:MotivoRelevo = "no se pudo abrir ($($_.Exception.Message))"
        return $false
    }
}

# Espera una tecla antes de cerrar la consola (para que se lea el mensaje). Sin consola interactiva (pruebas), no espera.
function Wait-AntesDeCerrar {
    try {
        if ([Console]::IsInputRedirected) { return }
        Write-Host ""
        Write-Host "Pulsa una tecla para cerrar esta ventana..." -ForegroundColor Gray
        $null = [Console]::ReadKey($true)
    } catch {
        Start-Sleep -Seconds 10
    }
}

# --- Accesos directos (solo con canal exe-accesos) ---

# Carpetas de los accesos. $Raiz (solo pruebas) = carpeta con Escritorio\ e Inicio\ en lugar de las reales.
function Get-RutasAccesos([string]$Raiz = '') {
    if ($Raiz) {
        return @{ Escritorio = (Join-Path $Raiz 'Escritorio'); Inicio = (Join-Path $Raiz 'Inicio') }
    }
    return @{
        Escritorio = [Environment]::GetFolderPath('Desktop')
        Inicio     = [Environment]::GetFolderPath('Programs')
    }
}

function Read-Enlace($Shell, [string]$Ruta) {
    try {
        $l = $Shell.CreateShortcut($Ruta)
        return [pscustomobject]@{
            Ruta = $Ruta; Objetivo = [string]$l.TargetPath; Argumentos = [string]$l.Arguments; DirTrabajo = [string]$l.WorkingDirectory
            Icono = [string]$l.IconLocation; Ventana = [int]$l.WindowStyle; Creado = $false
        }
    } catch {
        return $null
    }
}

function Write-Enlace($Shell, [string]$Ruta, $Datos) {
    $l = $Shell.CreateShortcut($Ruta)
    $l.TargetPath = $Datos.Objetivo
    $l.Arguments = $Datos.Argumentos
    $l.WorkingDirectory = $Datos.DirTrabajo
    if ($Datos.Icono) { $l.IconLocation = $Datos.Icono }
    $l.WindowStyle = [int]$Datos.Ventana
    $l.Save()
}

function Get-NombreObjetivo([string]$Objetivo) {
    if ([string]::IsNullOrWhiteSpace($Objetivo)) { return '' }
    return (Split-Path $Objetivo -Leaf)
}

function Write-ManifiestoAccesos([string]$Ruta, $Entradas) {
    $lista = @($Entradas | ForEach-Object {
        [pscustomobject]@{
            Ruta = [string]$_.Ruta; Objetivo = [string]$_.Objetivo; Argumentos = [string]$_.Argumentos; DirTrabajo = [string]$_.DirTrabajo
            Icono = [string]$_.Icono; Ventana = [int]$_.Ventana; Creado = [bool]$_.Creado
        }
    })
    $json = ConvertTo-Json -InputObject ([pscustomobject]@{ Accesos = $lista }) -Depth 4
    [System.IO.File]::WriteAllText($Ruta, $json, (New-Object System.Text.UTF8Encoding($false)))
}

# Cambia al exe el acceso "SRS Yokai Radio.lnk" del escritorio (el mismo que reescribe Create-DesktopShortcut) si apunta a
# SRS-Launcher.cmd o Radio.bat (mismo icono; si no tenia uno propio, el del exe) y crea "Yokai Radio.lnk" en el menu Inicio del
# usuario si no existe. Nada mas: ni otros accesos del menu Inicio ni los anclados de la barra de tareas.
# Apunta en accesos.json (junto al exe) como era cada uno, para poder devolverlo. Idempotente: lo que ya apunta al exe no se toca.
function Set-AccesosHaciaExe([string]$Exe, [string]$Raiz = '') {
    $carpetaExe = Split-Path $Exe -Parent
    $manifiesto = Join-Path $carpetaExe 'accesos.json'
    $rutas = Get-RutasAccesos $Raiz
    $shell = New-Object -ComObject WScript.Shell

    $entradas = @{}
    if (Test-Path -LiteralPath $manifiesto) {
        try {
            $previo = [System.IO.File]::ReadAllText($manifiesto) | ConvertFrom-Json
            foreach ($a in @($previo.Accesos)) { if ($a.Ruta) { $entradas[([string]$a.Ruta).ToLowerInvariant()] = $a } }
        } catch { }
    }

    $cambiados = 0

    # 1. Escritorio
    $desk = Join-Path $rutas.Escritorio 'SRS Yokai Radio.lnk'
    if (Test-Path -LiteralPath $desk) {
        $e = Read-Enlace $shell $desk
        if ($e) {
            $nombre = Get-NombreObjetivo $e.Objetivo
            if ($nombre -ieq 'SRS-Launcher.cmd' -or $nombre -ieq 'Radio.bat') {
                $icono = $e.Icono
                if ((-not $icono) -or ($icono -match '^\s*,')) { $icono = "$Exe,0" }
                try {
                    Write-Enlace $shell $desk ([pscustomobject]@{ Objetivo = $Exe; Argumentos = ''; DirTrabajo = $carpetaExe; Icono = $icono; Ventana = 1 })
                    $entradas[$desk.ToLowerInvariant()] = $e
                    $cambiados++
                    Write-Host "[DEBUG] Acceso del escritorio cambiado al exe: $desk" -ForegroundColor Gray
                } catch {
                    Write-Host "[ERROR] No se pudo cambiar el acceso $desk : $($_.Exception.Message)" -ForegroundColor Red
                }
            }
        }
    }

    # 2. Menu Inicio del usuario: uno nuevo, solo si no existe ya
    if (Test-Path -LiteralPath $rutas.Inicio) {
        $nuevo = Join-Path $rutas.Inicio 'Yokai Radio.lnk'
        if (-not (Test-Path -LiteralPath $nuevo)) {
            try {
                Write-Enlace $shell $nuevo ([pscustomobject]@{ Objetivo = $Exe; Argumentos = ''; DirTrabajo = $carpetaExe; Icono = "$Exe,0"; Ventana = 1 })
                $entradas[$nuevo.ToLowerInvariant()] = [pscustomobject]@{ Ruta = $nuevo; Objetivo = $Exe; Argumentos = ''; DirTrabajo = $carpetaExe; Icono = "$Exe,0"; Ventana = 1; Creado = $true }
                $cambiados++
                Write-Host "[DEBUG] Acceso creado en el menu Inicio: $nuevo" -ForegroundColor Gray
            } catch {
                Write-Host "[ERROR] No se pudo crear el acceso del menu Inicio: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
    }

    if ($cambiados -gt 0) { Write-ManifiestoAccesos $manifiesto @($entradas.Values) }
}

# Vuelta atras: devuelve los accesos de accesos.json a como eran (solo los que siguen apuntando al exe) y borra el manifiesto.
# Con algun fallo el manifiesto se queda para reintentar.
function Restore-AccesosDesdeManifiesto([string]$CarpetaExe) {
    $manifiesto = Join-Path $CarpetaExe 'accesos.json'
    if (-not (Test-Path -LiteralPath $manifiesto)) { return }
    try {
        $m = [System.IO.File]::ReadAllText($manifiesto) | ConvertFrom-Json
        $shell = New-Object -ComObject WScript.Shell
        $fallos = 0
        foreach ($a in @($m.Accesos)) {
            try {
                if ((-not $a.Ruta) -or (-not (Test-Path -LiteralPath $a.Ruta))) { continue }
                $actual = Read-Enlace $shell $a.Ruta
                if ((-not $actual) -or ((Get-NombreObjetivo $actual.Objetivo) -ine 'YokaiRadio.exe')) { continue }
                if ($a.Creado) {
                    Remove-Item -LiteralPath $a.Ruta -Force -ErrorAction Stop
                } else {
                    Write-Enlace $shell $a.Ruta $a
                }
                Write-Host "[DEBUG] Acceso devuelto: $($a.Ruta)" -ForegroundColor Gray
            } catch {
                $fallos++
                Write-Host "[ERROR] No se pudo devolver el acceso $($a.Ruta): $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        if ($fallos -eq 0) { Remove-Item -LiteralPath $manifiesto -Force -ErrorAction SilentlyContinue }
    } catch {
        Write-Host "[ERROR] No se pudo leer accesos.json: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# Relevo al exe. Devuelve (y nada mas) una de tres palabras:
#   'abierto' = el exe esta abierto con los mismos argumentos: este script debe terminar sin tocar nada de la radio.
#   'error'   = no se pudo instalar/abrir el exe: ya se ha escrito el mensaje en llano; este script debe terminar (sin flujo viejo).
#   'viejo'   = interruptor de emergencia (canal.txt = ps1 leido de verdad) o lo ha lanzado el exe al volver a ps1: flujo antiguo completo.
# Los parametros de abajo existen solo para probar sin tocar nada real.
function Invoke-RelevoExe {
    param(
        [string[]]$ArgumentosExe = @(),
        [string]$FuenteCanal = '',  # pruebas: archivo o URL de canal.txt
        [string]$FuenteExe = '',    # pruebas: archivo local o URL del exe
        [string]$Sha256 = '',       # pruebas
        [string]$CarpetaExe = '',   # pruebas: en lugar de %LOCALAPPDATA%\Yokai Radio
        [string]$RaizAccesos = ''   # pruebas: carpeta con Escritorio\ e Inicio\
    )
    if (-not $CarpetaExe) { $CarpetaExe = Join-Path $env:LOCALAPPDATA 'Yokai Radio' }
    if (-not $FuenteExe) { $FuenteExe = $script:ExeUrl }
    if (-not $Sha256) { $Sha256 = $script:ExeSha256 }

    # Lo ha lanzado el exe al volver a ps1: no se le devuelve el control (evita un bucle si canal.txt cambia entre medias).
    if ($env:YOKAI_SIN_EXE -eq '1') {
        Write-Host "[DEBUG] Lanzado desde el exe al volver a ps1: flujo antiguo" -ForegroundColor Gray
        return 'viejo'
    }

    $leido = Get-CanalLauncher $FuenteCanal
    if ($leido) {
        Write-Host "[DEBUG] Canal del launcher: $leido" -ForegroundColor Gray
    } else {
        Write-Host "[DEBUG] canal.txt no se pudo leer: se usa el launcher nuevo" -ForegroundColor Gray
    }
    if ($leido -eq 'ps1') {
        # Solo con un "ps1" leido de verdad (un corte de red no debe deshacer nada).
        Write-Host "[AVISO] Interruptor de emergencia activo: se usa el launcher antiguo" -ForegroundColor Yellow
        $null = Restore-AccesosDesdeManifiesto $CarpetaExe
        return 'viejo'
    }
    $canal = $leido
    if (-not $canal) { $canal = 'exe' }

    $exe = Join-Path $CarpetaExe 'YokaiRadio.exe'
    $script:MotivoRelevo = ''
    $listo = $false
    if (-not (Test-RuntimeDesktop10)) {
        $script:MotivoRelevo = 'falta el runtime de escritorio de .NET 10 en este PC'
    } else {
        if (Test-Path -LiteralPath $exe) {
            if (Test-ExeLauncher $exe) {
                $listo = $true
            } else {
                Write-Host "[DEBUG] El YokaiRadio.exe instalado no pasa --comprobar: se vuelve a instalar" -ForegroundColor Gray
            }
        }
        if (-not $listo) { $listo = Install-ExeLauncher $exe $FuenteExe $Sha256 }
        if ($listo) {
            Write-Host "[DEBUG] Abriendo YokaiRadio.exe" -ForegroundColor Gray
            $listo = Start-ExeLauncher $exe $ArgumentosExe
        }
    }
    if (-not $listo) {
        if (-not $script:MotivoRelevo) { $script:MotivoRelevo = 'motivo desconocido' }
        Write-Host ""
        Write-Host "No se pudo abrir el launcher nuevo: $($script:MotivoRelevo)" -ForegroundColor Red
        return 'error'
    }

    # Los accesos se cambian solo cuando el exe ya ha arrancado bien.
    if ($canal -eq 'exe-accesos') {
        try { $null = Set-AccesosHaciaExe $exe $RaizAccesos }
        catch { Write-Host "[ERROR] No se pudieron cambiar los accesos: $($_.Exception.Message)" -ForegroundColor Red }
    }
    return 'abierto'
}

# === ACTUALIZAR SRS-Launcher.cmd (primer paso visible del script) ===
# El .cmd que nos lanza sigue abierto mientras corremos: al terminar este PowerShell, cmd.exe vuelve a leer el archivo por la
# posicion en la que se quedo, asi que reescribirlo mal ejecutaria lineas sueltas. Defensas (probadas con cmd real, ver guides/launcher.md):
#  - el .cmd nuevo lleva "exit /b" dentro del bloque if (cmd analiza el bloque entero antes de ejecutarlo: despues ya no lee mas del archivo);
#  - el unico .cmd anterior (1226 bytes) seguiria leyendo a partir del byte 1226: el nuevo no pasa de esos bytes, asi que ahi ya no hay nada;
#  - se baja a un archivo temporal de la misma carpeta, se comprueba y se sustituye de golpe (nunca queda un .cmd a medias).
# Se actualiza el .cmd que lleva el nombre de este script (SRS-Launcher.ps1 -> SRS-Launcher.cmd). Si no existe no se crea.
# Devuelve Estado = Actualizado | AlDia | Omitido | Error. $Cmd y $Fuente (archivo o URL) existen solo para pruebas.
function Update-LauncherCmd {
    param([string]$Cmd = '', [string]$Fuente = '')
    if (-not $Cmd) {
        if (-not $PSCommandPath) { return [pscustomobject]@{ Estado = 'Omitido'; Detalle = 'sin ruta de script' } }
        $Cmd = [System.IO.Path]::ChangeExtension($PSCommandPath, '.cmd')
    }
    if (-not $Fuente) { $Fuente = $script:CmdUrl }
    $nombre = Split-Path $Cmd -Leaf
    if (-not (Test-Path -LiteralPath $Cmd)) {
        Write-Host "  No hay $nombre junto al script: no se toca nada." -ForegroundColor Gray
        return [pscustomobject]@{ Estado = 'Omitido'; Detalle = "no existe $nombre" }
    }
    Write-Host "  Comprobando $nombre..." -ForegroundColor Gray
    $nuevo = $Cmd + '.new'
    try {
        if ($Fuente -match '^https?://') {
            Invoke-WebRequest -Uri $Fuente -OutFile $nuevo -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        } else {
            Copy-Item -LiteralPath $Fuente -Destination $nuevo -Force -ErrorAction Stop
        }
        $bytesNuevo = [System.IO.File]::ReadAllBytes($nuevo)
        # Lo bajado tiene que parecer el .cmd (no una pagina de error ni un archivo a medias).
        $ini = 0
        if ($bytesNuevo.Length -ge 3 -and $bytesNuevo[0] -eq 0xEF -and $bytesNuevo[1] -eq 0xBB -and $bytesNuevo[2] -eq 0xBF) { $ini = 3 }
        $texto = [System.Text.Encoding]::ASCII.GetString($bytesNuevo, $ini, $bytesNuevo.Length - $ini)
        if ($bytesNuevo.Length -lt 200 -or $bytesNuevo.Length -gt 20000 -or $texto -notmatch '(?i)^@echo off' -or $texto -notmatch 'SRS-Launcher\.ps1') {
            throw "lo descargado no parece un SRS-Launcher.cmd ($($bytesNuevo.Length) bytes)"
        }
        $bytesLocal = [System.IO.File]::ReadAllBytes($Cmd)
        $igual = ($bytesLocal.Length -eq $bytesNuevo.Length)
        if ($igual) {
            for ($i = 0; $i -lt $bytesLocal.Length; $i++) {
                if ($bytesLocal[$i] -ne $bytesNuevo[$i]) { $igual = $false; break }
            }
        }
        if ($igual) {
            Write-Host "  $nombre ya esta al dia." -ForegroundColor Gray
            return [pscustomobject]@{ Estado = 'AlDia'; Detalle = $nombre }
        }
        Write-Host "  Hay una version nueva de ${nombre}: actualizando..." -ForegroundColor Yellow
        for ($intento = 1; $intento -le 3; $intento++) {
            try { [System.IO.File]::Replace($nuevo, $Cmd, [NullString]::Value); break }
            catch { if ($intento -eq 3) { throw }; Start-Sleep -Milliseconds 400 }
        }
        Write-Host "  $nombre actualizado." -ForegroundColor Green
        return [pscustomobject]@{ Estado = 'Actualizado'; Detalle = $nombre }
    }
    catch {
        Write-Host "  [AVISO] No se pudo actualizar ${nombre}: $($_.Exception.Message)" -ForegroundColor Yellow
        return [pscustomobject]@{ Estado = 'Error'; Detalle = $_.Exception.Message }
    }
    finally {
        Remove-Item -LiteralPath $nuevo -Force -ErrorAction SilentlyContinue
    }
}

# === FUNCION AUXILIAR: Cerrar procesos SRS ===
function Stop-SRSProcesses {
    Write-Host "[DEBUG] Iniciando Stop-SRSProcesses..." -ForegroundColor Gray
    $processes = @("SR-ClientRadio", "SRS-Server")
    Write-Host "[DEBUG] Procesos a cerrar: $($processes -join ', ')" -ForegroundColor Gray
    $allStopped = $true
    foreach ($procName in $processes) {
        Write-Host "[DEBUG] Revisando proceso: $procName" -ForegroundColor Gray
        $running = Get-Process -Name $procName -ErrorAction SilentlyContinue
        if ($running) {
            Write-Host "Detectado proceso $procName.exe en ejecucion..." -ForegroundColor Yellow
            try {
                Write-Host "[DEBUG] Intentando cerrar $procName.exe (PID: $($running.Id))" -ForegroundColor Gray
                $running | Stop-Process -Force -ErrorAction Stop
                Start-Sleep -Seconds 1.5
                $stillRunning = Get-Process -Name $procName -ErrorAction SilentlyContinue
                if ($stillRunning) {
                    Write-Host "[DEBUG] Proceso $procName.exe sigue vivo despues de Stop-Process" -ForegroundColor Yellow
                    $allStopped = $false
                } else {
                    Write-Host " -> $procName.exe cerrado correctamente" -ForegroundColor Green
                }
            } catch {
                Write-Host " -> No se pudo cerrar $procName.exe automaticamente" -ForegroundColor Red
                Write-Host "[ERROR] Detalle: $($_.Exception.Message)" -ForegroundColor Red
                $allStopped = $false
            }
        } else {
            Write-Host "[DEBUG] Proceso $procName.exe no estaba en ejecucion" -ForegroundColor Gray
        }
    }
    Write-Host "[DEBUG] Stop-SRSProcesses finalizado. Todos cerrados: $allStopped" -ForegroundColor Gray
    return $allStopped
}

# === FUNCION: Detectar si SR-ClientRadio esta abierto (solo detecta) ===
function Test-SRSClientRunning {
    Write-Host "[DEBUG] Iniciando Test-SRSClientRunning..." -ForegroundColor Gray
    Write-Host "[DEBUG] Buscando proceso exacto: SR-ClientRadio" -ForegroundColor Gray
    $proc = Get-Process -Name "SR-ClientRadio" -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Host "[DEBUG] Proceso SR-ClientRadio encontrado (PID: $($proc.Id))" -ForegroundColor Yellow
        Write-Host "SR-ClientRadio.exe ya esta en ejecucion." -ForegroundColor Yellow
        Write-Host "[DEBUG] Test-SRSClientRunning retorna: TRUE" -ForegroundColor Gray
        return $true
    } else {
        Write-Host "[DEBUG] Proceso SR-ClientRadio NO encontrado" -ForegroundColor Gray
        Write-Host "[DEBUG] Test-SRSClientRunning retorna: FALSE" -ForegroundColor Gray
        return $false
    }
}

# === FUNCION 1: Comprobar SRS instalado ===
function Get-SRSInstalled {
    Write-Host "[DEBUG] Iniciando Get-SRSInstalled..." -ForegroundColor Gray
    $baseFolder = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone\Client"
    $path = Join-Path $baseFolder "SR-ClientRadio.exe"
    Write-Host "[DEBUG] Ruta que se esta revisando: $path" -ForegroundColor Gray
    if (Test-Path $path) {
        Write-Host "[DEBUG] Archivo SR-ClientRadio.exe encontrado en AppData" -ForegroundColor Green
        $version = (Get-Item $path).VersionInfo.ProductVersion
        Write-Host "[DEBUG] Version detectada: $version" -ForegroundColor Gray
        Write-Host "[DEBUG] Get-SRSInstalled retorna: Installed = true" -ForegroundColor Gray
        return @{ Installed = $true; Version = $version; Path = $path }
    } else {
        Write-Host "[DEBUG] Archivo SR-ClientRadio.exe NO encontrado en AppData" -ForegroundColor Gray
        Write-Host "[DEBUG] Get-SRSInstalled retorna: Installed = false" -ForegroundColor Gray
        return @{ Installed = $false; Version = $null; Path = $null }
    }
}

# === FUNCION 2: Obtener ultima version ===
# Sigue la redireccion de releases/latest -> releases/tag/<version>.
# Funciona en Windows PowerShell 5.1 (ResponseUri) y en PowerShell 7 (RequestMessage.RequestUri).
function Get-SRSLatestVersion {
    Write-Host "[DEBUG] Iniciando Get-SRSLatestVersion..." -ForegroundColor Gray
    Write-Host "[DEBUG] Consultando GitHub releases/latest..." -ForegroundColor Gray
    try {
        $response = Invoke-WebRequest -Uri "https://github.com/$SrsRepo/releases/latest" -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        $base = $response.BaseResponse
        $finalUri = if ($base.PSObject.Properties.Name -contains 'ResponseUri') { $base.ResponseUri } else { $base.RequestMessage.RequestUri }
        $version = $finalUri.AbsoluteUri.TrimEnd('/').Split('/')[-1].TrimStart('v')
        if (-not $version -or $version -eq 'latest') { throw "No se pudo leer la version de la URL final: $finalUri" }
        Write-Host "[DEBUG] Version obtenida de GitHub: $version" -ForegroundColor Green
        Write-Host "[DEBUG] Get-SRSLatestVersion retorna: Success = true" -ForegroundColor Gray
        return @{ Success = $true; Version = $version }
    } catch {
        Write-Host "[ERROR] No se pudo obtener la version de GitHub: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "[DEBUG] Get-SRSLatestVersion retorna: Success = false" -ForegroundColor Gray
        return @{ Success = $false; Version = $null }
    }
}

# === FUNCION 3: Construir enlace de descarga (reutiliza la version ya consultada) ===
function Get-SRSLatestDownloadUrl {
    param([string]$Version)
    Write-Host "[DEBUG] Iniciando Get-SRSLatestDownloadUrl..." -ForegroundColor Gray
    if (-not $Version) {
        $latest = Get-SRSLatestVersion
        if (-not $latest.Success) {
            Write-Host "[DEBUG] Get-SRSLatestDownloadUrl retorna: Success = false" -ForegroundColor Gray
            return @{ Success = $false; Version = $null; DownloadUrl = $null }
        }
        $Version = $latest.Version
    }
    $downloadUrl = "https://github.com/$SrsRepo/releases/download/$Version/DCS-SimpleRadioStandalone-$Version.zip"
    Write-Host "[DEBUG] URL de descarga construida: $downloadUrl" -ForegroundColor Gray
    Write-Host "[DEBUG] Get-SRSLatestDownloadUrl retorna: Success = true" -ForegroundColor Gray
    return @{ Success = $true; Version = $Version; DownloadUrl = $downloadUrl }
}

# === FUNCION 4: Descargar ZIP ===
function Download-SRSLatestZip {
    param([string]$DownloadUrl)
    Write-Host "[DEBUG] Iniciando Download-SRSLatestZip..." -ForegroundColor Gray
    $baseFolder = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone"
    $destinationFolder = Join-Path $baseFolder "temp"
    $fileName = [System.IO.Path]::GetFileName($DownloadUrl)
    $destinationPath = Join-Path $destinationFolder $fileName
    $minSizeBytes = 265MB
    Write-Host "[DEBUG] Carpeta destino: $destinationFolder" -ForegroundColor Gray
    Write-Host "[DEBUG] Archivo ZIP que se va a guardar: $destinationPath" -ForegroundColor Gray
    try {
        if (-not (Test-Path $destinationFolder)) {
            Write-Host "[DEBUG] Creando carpeta temp en AppData..." -ForegroundColor Gray
            New-Item -Path $destinationFolder -ItemType Directory -Force | Out-Null
        }
        if (Test-Path $destinationPath) {
            $size = (Get-Item $destinationPath).Length
            if ($size -lt $minSizeBytes) {
                Write-Host "ZIP encontrado pero corrupto ($([math]::Round($size/1MB,1)) MB). Se borra y se vuelve a descargar." -ForegroundColor Yellow
                Write-Host "[DEBUG] Borrando ZIP corrupto..." -ForegroundColor Gray
                Remove-Item $destinationPath -Force
            } else {
                Write-Host "El ZIP ya existe y parece correcto ($([math]::Round($size/1MB,1)) MB). Se omite la descarga." -ForegroundColor Cyan
                Write-Host "[DEBUG] Download-SRSLatestZip retorna: Success = true (usando cache)" -ForegroundColor Gray
                return @{ Success = $true; FilePath = $destinationPath }
            }
        }
        Write-Host "Descargando SRS ZIP (~290 MB, sin barra de progreso para ir mas rapido)..." -ForegroundColor White
        Write-Host "Destino: $destinationPath" -ForegroundColor Gray
        Write-Host "[DEBUG] Iniciando descarga desde: $DownloadUrl" -ForegroundColor Gray
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $destinationPath -UseBasicParsing -ErrorAction Stop
        $sw.Stop()
        Write-Host "[DEBUG] Descarga terminada en $([math]::Round($sw.Elapsed.TotalSeconds,1)) s" -ForegroundColor Gray
        $size = (Get-Item $destinationPath).Length
        if ($size -lt $minSizeBytes) {
            Write-Host "Descarga terminada pero parece corrupto ($([math]::Round($size/1MB,1)) MB)" -ForegroundColor Red
            Write-Host "[DEBUG] Borrando ZIP corrupto despues de descarga..." -ForegroundColor Gray
            Remove-Item $destinationPath -Force -ErrorAction SilentlyContinue
            Write-Host "[DEBUG] Download-SRSLatestZip retorna: Success = false" -ForegroundColor Gray
            return @{ Success = $false; FilePath = $null }
        }
        Write-Host "Descarga completada correctamente! ($([math]::Round($size/1MB,1)) MB)" -ForegroundColor Green
        Write-Host "[DEBUG] Download-SRSLatestZip retorna: Success = true" -ForegroundColor Gray
        return @{ Success = $true; FilePath = $destinationPath }
    } catch {
        Write-Host "Error al descargar: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "[DEBUG] Download-SRSLatestZip retorna: Success = false (excepcion)" -ForegroundColor Gray
        return @{ Success = $false; FilePath = $null }
    }
}

# === FUNCION 5: Extraer ZIP (TODO menos carpetas Server) ===
function Expand-SRSZip {
    param([string]$ZipPath)
    Write-Host "[DEBUG] Iniciando Expand-SRSZip (todo menos Server)..." -ForegroundColor Gray
    $destination = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone"
    Write-Host "[DEBUG] Carpeta destino de instalacion: $destination" -ForegroundColor Gray
    try {
        if (-not (Test-Path $ZipPath)) {
            Write-Host "Error: ZIP no encontrado" -ForegroundColor Red
            Write-Host "[DEBUG] Expand-SRSZip retorna: Success = false (ZIP no existe)" -ForegroundColor Gray
            return @{ Success = $false }
        }
        if (-not (Test-Path $destination)) {
            Write-Host "[DEBUG] Creando carpeta principal en AppData..." -ForegroundColor Gray
            New-Item -Path $destination -ItemType Directory -Force | Out-Null
        }
        Write-Host "Comprobando procesos SRS antes de extraer..." -ForegroundColor Cyan
        if (-not (Stop-SRSProcesses)) {
            Write-Host "Extraccion cancelada: cierra manualmente SRS-Server.exe y vuelve a intentarlo" -ForegroundColor Red
            Write-Host "[DEBUG] Expand-SRSZip retorna: Success = false (procesos no cerrados)" -ForegroundColor Gray
            return @{ Success = $false }
        }
        Write-Host "Extrayendo el ZIP completo..." -ForegroundColor White
        Write-Host "Destino: $destination" -ForegroundColor Gray
        Write-Host "[DEBUG] Ejecutando Expand-Archive (todo el contenido)..." -ForegroundColor Gray
        Expand-Archive -Path $ZipPath -DestinationPath $destination -Force -ErrorAction Stop
        # === BORRAR SOLO LAS CARPETAS SERVER (lo que no quieres) ===
        $unwantedFolders = @("Server", "ServerCommandLine-Linux", "ServerCommandLine-Windows")
        foreach ($folder in $unwantedFolders) {
            $fullPath = Join-Path $destination $folder
            if (Test-Path $fullPath) {
                Write-Host "[DEBUG] Borrando carpeta no deseada: $folder" -ForegroundColor Gray
                Remove-Item $fullPath -Recurse -Force
            }
        }
        Write-Host "Extraccion completada correctamente!" -ForegroundColor Green
        Write-Host "-> Se han eliminado las carpetas Server (no necesarias)" -ForegroundColor Cyan
        Write-Host "[DEBUG] Expand-SRSZip retorna: Success = true" -ForegroundColor Gray
        return @{ Success = $true }
    }
    catch {
        Write-Host "Error durante la extraccion: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Causa probable: archivo SRS sigue en uso. Cierra todos los SRS y vuelve a intentarlo." -ForegroundColor Yellow
        Write-Host "[DEBUG] Expand-SRSZip retorna: Success = false (excepcion)" -ForegroundColor Gray
        return @{ Success = $false }
    }
}

# === FUNCION 6: Corregir permisos (versión definitiva) ===
function Fix-SRSInstallation {
    Write-Host "[DEBUG] Iniciando Fix-SRSInstallation (solo Unblock-File)..." -ForegroundColor Gray
    $installPath = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone"
    Write-Host "[DEBUG] Carpeta principal en AppData: $installPath" -ForegroundColor Gray
    try {
        if (Test-Path $installPath) {
            Write-Host "[DEBUG] Aplicando Unblock-File a todos los archivos..." -ForegroundColor Gray
            Get-ChildItem -Path $installPath -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
            Write-Host "[DEBUG] Unblock-File completado en todos los archivos" -ForegroundColor Gray
            Write-Host "[OK] Archivos desbloqueados correctamente" -ForegroundColor Green
        } else {
            Write-Host "[DEBUG] Carpeta principal aun no existe (se creara durante la extraccion)" -ForegroundColor Gray
            Write-Host "[OK] No hay archivos que desbloquear aun" -ForegroundColor Green
        }
        Write-Host "[DEBUG] Fix-SRSInstallation retorna: Success = true" -ForegroundColor Gray
        return @{ Success = $true }
    }
    catch {
        Write-Host "[ERROR] Error al desbloquear archivos: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "[DEBUG] Fix-SRSInstallation retorna: Success = false (excepcion)" -ForegroundColor Gray
        return @{ Success = $false }
    }
}

# === FUNCION HELPER 7a: GitHub Commits API por archivo (PROTECCION CACHE) ===
function Get-GitHubFileDates {
    param(
        [array]$FileNames,
        [string]$ClientPath = ""
    )
    Write-Host "[DEBUG] Iniciando Get-GitHubFileDates..." -ForegroundColor Gray
    # === USAR CARPETA AppData si no se pasa parametro ===
    if (-not $ClientPath) {
        $ClientPath = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone\Client"
        Write-Host "[DEBUG] Usando ClientPath por defecto en AppData: $ClientPath" -ForegroundColor Gray
    } else {
        Write-Host "[DEBUG] ClientPath recibido por parametro: $ClientPath" -ForegroundColor Gray
    }
    $logFile = Join-Path $ClientPath "SRS-GitHub-API-Log.json"
    $cacheFile = Join-Path $ClientPath "SRS-CustomFiles-Cache.json"
    $maxCallsPerHour = 45
    $minSecondsBetweenCalls = 60
    $cacheValidMinutes = 10
    $currentTime = Get-Date
    $remoteDates = @{}
    $logData = @{ Calls = @() }
    $fetchedSuccessfully = $false
    Write-Host "[DEBUG] logFile: $logFile" -ForegroundColor Gray
    Write-Host "[DEBUG] cacheFile: $cacheFile" -ForegroundColor Gray
    # === Cargar log existente ===
    if (Test-Path $logFile) {
        try {
            $logData = Get-Content $logFile -Raw | ConvertFrom-Json
            if (-not ($logData.PSObject.Properties.Name -contains 'Calls')) {
                $logData = @{ Calls = @() }
            }
            Write-Host "[DEBUG] Log cargado correctamente" -ForegroundColor Gray
        } catch {
            $logData = @{ Calls = @() }
            Write-Host "[DEBUG] Error al leer log, se crea nuevo" -ForegroundColor Yellow
        }
    } else {
        Write-Host "[DEBUG] No existe logFile aun, se creara nuevo" -ForegroundColor Gray
    }
    # === Filtrar llamadas recientes (ultima hora) ===
    $recentCalls = @()
    foreach ($ts in $logData.Calls) {
        try {
            $callTime = [DateTime]::Parse($ts)
            if (($currentTime - $callTime).TotalMinutes -lt 60) {
                $recentCalls += $callTime
            }
        } catch { }
    }
    $lastCallTime = if ($recentCalls.Count -gt 0) { $recentCalls[-1] } else { $null }
    $canMakeAPICall = $true
    # Cada ejecucion hace una llamada por archivo: hay que tener hueco para todas
    if (($recentCalls.Count + $FileNames.Count) -gt $maxCallsPerHour) {
        Write-Host "[DEBUG] Rate limit: $($recentCalls.Count) llamadas en la ultima hora, no caben $($FileNames.Count) mas (max $maxCallsPerHour)" -ForegroundColor Yellow
        $canMakeAPICall = $false
    }
    elseif ($lastCallTime -and (($currentTime - $lastCallTime).TotalSeconds -lt $minSecondsBetweenCalls)) {
        Write-Host "[DEBUG] Solo 1 llamada por minuto (espera activa)" -ForegroundColor Yellow
        $canMakeAPICall = $false
    }
    Write-Host "[DEBUG] Podemos llamar API: $canMakeAPICall" -ForegroundColor Gray
    # === Intentar cache primero ===
    if (Test-Path $cacheFile) {
        try {
            $cacheData = Get-Content $cacheFile -Raw | ConvertFrom-Json
            $cacheTime = [DateTime]::Parse($cacheData.Timestamp)
            $age = ($currentTime - $cacheTime).TotalMinutes
            if ($age -lt $cacheValidMinutes) {
                foreach ($prop in $cacheData.Dates.PSObject.Properties) {
                    $remoteDates[$prop.Name] = [DateTime]::Parse($prop.Value)
                }
                Write-Host "[DEBUG] Cache valido usado (edad: $([math]::Round($age,1)) min)" -ForegroundColor Green
                Write-Host "[DEBUG] Get-GitHubFileDates retorna cache (sin llamar API)" -ForegroundColor Gray
                return $remoteDates
            } else {
                Write-Host "[DEBUG] Cache expirado, se intentara API" -ForegroundColor Gray
            }
        } catch {
            Write-Host "[DEBUG] Error al leer cache, se intentara API" -ForegroundColor Yellow
        }
    } else {
        Write-Host "[DEBUG] No existe cache aun" -ForegroundColor Gray
    }
    # === Solo si podemos llamar API ===
    if ($canMakeAPICall) {
        $headers = @{ "User-Agent" = "SRS-Automatic-Installer" }
        Write-Host "[DEBUG] Iniciando llamadas a GitHub API para $($FileNames.Count) archivos..." -ForegroundColor Gray
        $callsThisRun = @()
        $rateLimited = $false
        foreach ($name in $FileNames) {
            if ($rateLimited) {
                $remoteDates[$name] = [DateTime]::new(2000,1,1)
                continue
            }
            try {
                $apiUrl = "https://api.github.com/repos/LetalDark/DCS-Automatico/commits?path=$name&ref=main&per_page=1"
                Write-Host "[DEBUG] Llamando API para: $name" -ForegroundColor Gray
                $callsThisRun += (Get-Date).ToString("o")
                $response = Invoke-WebRequest -Uri $apiUrl -Headers $headers -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
                $commits = $response.Content | ConvertFrom-Json
                if ($commits -and $commits.Count -gt 0) {
                    $dateStr = $commits[0].commit.committer.date
                    $parsedDate = [DateTimeOffset]::Parse($dateStr).UtcDateTime.ToLocalTime()
                    $remoteDates[$name] = $parsedDate
                    Write-Host "[DEBUG] Fecha REMOTA para $name : $parsedDate" -ForegroundColor Green
                    $fetchedSuccessfully = $true
                } else {
                    Write-Host "[DEBUG] No se obtuvo commit para $name" -ForegroundColor Yellow
                    $remoteDates[$name] = [DateTime]::new(2000,1,1)
                }
            } catch {
                Write-Host "[DEBUG] Error en API para $name : $($_.Exception.Message)" -ForegroundColor Red
                $remoteDates[$name] = [DateTime]::new(2000,1,1)
                # 403/429 = GitHub nos ha limitado: no seguir gastando llamadas
                $status = $null
                try { $status = [int]$_.Exception.Response.StatusCode } catch { }
                if ($status -eq 403 -or $status -eq 429) {
                    Write-Host "[DEBUG] GitHub ha limitado las llamadas (HTTP $status). Se omiten las restantes." -ForegroundColor Yellow
                    $rateLimited = $true
                }
            }
            Start-Sleep -Milliseconds 800
        }
        # === Guardar log SIEMPRE: cada llamada cuenta para el limite de GitHub ===
        # Solo se conservan las de la ultima hora para que el archivo no crezca sin fin
        $keptCalls = @($recentCalls | ForEach-Object { $_.ToString("o") }) + $callsThisRun
        ([PSCustomObject]@{ Calls = $keptCalls }) | ConvertTo-Json -Depth 10 | Set-Content $logFile -Force
        Write-Host "[DEBUG] Log guardado: $($callsThisRun.Count) llamadas en esta ejecucion" -ForegroundColor Gray
        # === Guardar cache SOLO si conseguimos datos reales ===
        if ($fetchedSuccessfully) {
            $datesObj = [PSCustomObject]@{}
            foreach ($k in $remoteDates.Keys) {
                $datesObj | Add-Member -NotePropertyName $k -NotePropertyValue $remoteDates[$k].ToString("o")
            }
            $cacheObj = [PSCustomObject]@{ Timestamp = $currentTime.ToString("o"); Dates = $datesObj }
            $cacheObj | ConvertTo-Json -Depth 10 | Set-Content $cacheFile -Force
            Write-Host "[DEBUG] Cache guardada correctamente" -ForegroundColor Green
        } else {
            Write-Host "[DEBUG] NO se guardo cache (rate limit o errores)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "[DEBUG] No se llamo API por rate limit" -ForegroundColor Yellow
    }
    Write-Host "[DEBUG] Get-GitHubFileDates finalizado. Fechas obtenidas: $($remoteDates.Count)" -ForegroundColor Gray
    return $remoteDates
}

# === FUNCION 6b: Fusionar FavouriteServers.csv del repo con el del usuario ===
# Formato de cada fila: Nombre,Direccion,EsDefecto,Contrasena (la escribe y la lee SC-Radio).
# El CSV local es del usuario (lleva su contrasena EAM y su servidor por defecto), asi que no
# se sobrescribe: de cada fila del repo, si su direccion ya esta en local solo se actualiza el
# nombre; si no esta, se anade. Las filas locales, su columna 4 y su marca de defecto se
# conservan. Una fila nueva solo lleva la marca de defecto si en local no hay ninguna.
# La columna 4 nunca se muestra ni se registra: solo se escriben nombres y recuentos.
function Merge-FavouriteServers {
    param(
        [Parameter(Mandatory = $true)][string]$RepoFile,
        [Parameter(Mandatory = $true)][string]$LocalFile
    )
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    # Sin archivo local: se copia tal cual, como siempre
    if (-not (Test-Path $LocalFile)) {
        Copy-Item -Path $RepoFile -Destination $LocalFile -Force
        Write-Host "Favoritos: no habia archivo local, se copia el del repositorio" -ForegroundColor White
        return
    }
    $localLines = @([System.IO.File]::ReadAllLines($LocalFile, $utf8))
    $repoLines  = @([System.IO.File]::ReadAllLines($RepoFile, $utf8))

    # Filas locales: se guardan tal cual; solo se rehace la linea si se cambia el nombre
    $out = New-Object System.Collections.ArrayList
    $byAddress = @{}      # direccion (minusculas) -> indice en $out
    $hayDefecto = $false
    foreach ($line in $localLines) {
        if (-not $line.Trim()) { continue }
        [void]$out.Add($line)
        $p = $line.Split(',')
        if ($p.Count -ge 3) {
            $key = $p[1].Trim().ToLowerInvariant()
            if ($key -and -not $byAddress.ContainsKey($key)) { $byAddress[$key] = $out.Count - 1 }
            if ($p[2].Trim() -ieq 'True') { $hayDefecto = $true }
        }
    }

    $anadidos = @()
    $renombrados = @()
    foreach ($line in $repoLines) {
        if (-not $line.Trim()) { continue }
        $r = @($line.Split(','))
        if ($r.Count -lt 3 -or -not $r[1].Trim()) { continue }   # fila que SC-Radio tampoco leeria
        $name = $r[0]
        $key  = $r[1].Trim().ToLowerInvariant()
        if ($byAddress.ContainsKey($key)) {
            $i = $byAddress[$key]
            $p = $out[$i].Split(',')
            if ($p.Count -ge 3 -and $p[0] -cne $name) {
                $p[0] = $name
                $out[$i] = ($p -join ',')
                $renombrados += $name
            }
        } else {
            while ($r.Count -lt 4) { $r += '' }
            if ($hayDefecto) { $r[2] = 'False' }
            elseif ($r[2].Trim() -ieq 'True') { $hayDefecto = $true }
            [void]$out.Add(($r -join ','))
            $byAddress[$key] = $out.Count - 1
            $anadidos += $name
        }
    }

    if ($anadidos.Count -eq 0 -and $renombrados.Count -eq 0) {
        Write-Host "Favoritos: sin cambios (ya estan todos los del repositorio)" -ForegroundColor White
        return
    }
    # Se escribe como SC-Radio (UTF-8 sin BOM, una fila por linea con CRLF) y se sustituye de una vez
    $tmp = "$LocalFile.nuevo"
    [System.IO.File]::WriteAllText($tmp, (($out -join "`r`n") + "`r`n"), $utf8)
    Move-Item -Path $tmp -Destination $LocalFile -Force
    if ($anadidos.Count -gt 0)     { Write-Host "Favoritos anadidos: $($anadidos -join ', ')" -ForegroundColor Green }
    if ($renombrados.Count -gt 0)  { Write-Host "Favoritos renombrados: $($renombrados -join ', ')" -ForegroundColor Green }
}

# === FUNCION 7: Actualizar archivos custom SRS (si no existe = descargar siempre) ===
function Update-CustomSRSFiles {
    param(
        [string]$ClientPath = ""
    )
    Write-Host "[DEBUG] Iniciando Update-CustomSRSFiles..." -ForegroundColor Gray
    # === USAR AppData si no se pasa parametro ===
    if (-not $ClientPath) {
        $ClientPath = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone\Client"
        Write-Host "[DEBUG] ClientPath por defecto (AppData): $ClientPath" -ForegroundColor Gray
    } else {
        Write-Host "[DEBUG] ClientPath recibido: $ClientPath" -ForegroundColor Gray
    }
    if (-not (Test-Path $ClientPath)) {
        Write-Host "[DEBUG] Creando carpeta Client en AppData..." -ForegroundColor Gray
        New-Item -Path $ClientPath -ItemType Directory -Force | Out-Null
    }
    Write-Host "`n=== Comprobando archivos personalizados de SRS ===" -ForegroundColor Cyan
    $customFiles = @(
        @{ Name = "awacs-radios-custom.json"; Mandatory = $true },
        @{ Name = "FavouriteServers.csv"; Mandatory = $true },
        @{ Name = "global.cfg"; Mandatory = $false },
        @{ Name = "default.cfg"; Mandatory = $false },
        @{ Name = "Global.txt"; Mandatory = $true },
		@{ Name = "Comandancia.txt"; Mandatory = $true },
		@{ Name = "Flotas.txt"; Mandatory = $true },
		@{ Name = "Naves.txt"; Mandatory = $true },
		@{ Name = "Tripulacion.txt"; Mandatory = $true },
		@{ Name = "Terrestre.txt"; Mandatory = $true },
		@{ Name = "Equipo-Terrestre.txt"; Mandatory = $true },
		@{ Name = "Otros.txt"; Mandatory = $true }
    )
    $fileNames = $customFiles | ForEach-Object { $_.Name }
    Write-Host "[DEBUG] Archivos a comprobar: $($fileNames -join ', ')" -ForegroundColor Gray
    $remoteDates = Get-GitHubFileDates -FileNames $fileNames -ClientPath $ClientPath
    if ($remoteDates.Count -eq 0) {
        Write-Host "Sin datos remotos disponibles esta vez" -ForegroundColor Yellow
        Write-Host "`nComprobacion de archivos personalizados finalizada" -ForegroundColor Cyan
        Write-Host "[DEBUG] Update-CustomSRSFiles finalizado sin datos remotos" -ForegroundColor Gray
        return
    }
    foreach ($file in $customFiles) {
        $localFullPath = Join-Path $ClientPath $file.Name
        Write-Host "`nProcesando archivo: $($file.Name)" -ForegroundColor Magenta
        Write-Host "Ruta local: $localFullPath" -ForegroundColor White
        $localDate = $null
        if (Test-Path $localFullPath) {
            $localDate = (Get-Item $localFullPath).LastWriteTime
            Write-Host "Fecha LOCAL: $($localDate.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor White
            Write-Host "[DEBUG] Archivo existe localmente" -ForegroundColor Gray
        } else {
            Write-Host "Fecha LOCAL: No existe el archivo" -ForegroundColor White
            Write-Host "[DEBUG] Archivo NO existe localmente" -ForegroundColor Gray
        }
        $remoteDate = $null
        if ($remoteDates.ContainsKey($file.Name)) {
            $remoteDate = $remoteDates[$file.Name]
            Write-Host "Fecha REMOTA: $($remoteDate.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor White
            Write-Host "[DEBUG] Fecha remota obtenida" -ForegroundColor Gray
        } else {
            Write-Host "Fecha REMOTA: Archivo no encontrado" -ForegroundColor Red
            Write-Host "[DEBUG] No hay fecha remota para este archivo" -ForegroundColor Gray
            continue
        }
        $shouldUpdate = $false
        if (-not $localDate) {
            $shouldUpdate = $true
            Write-Host "DECISION: Archivo no existe localmente -> Se descarga siempre" -ForegroundColor Blue
            Write-Host "[DEBUG] Decision: descargar (no existe)" -ForegroundColor Gray
        }
        elseif ($remoteDate -gt $localDate) {
            $shouldUpdate = $true
            Write-Host "DECISION: Version REMOTA es mas reciente -> Proceder a actualizar" -ForegroundColor Blue
            Write-Host "[DEBUG] Decision: actualizar (remota mas nueva)" -ForegroundColor Gray
        }
        else {
            Write-Host "DECISION: Archivo local es igual o mas reciente -> No se actualiza" -ForegroundColor Blue
            Write-Host "[DEBUG] Decision: no actualizar" -ForegroundColor Gray
            continue
        }
        if ($shouldUpdate) {
            if (-not $file.Mandatory -and $localDate) {
                Write-Host "Este archivo es OPCIONAL y ya existe localmente" -ForegroundColor Yellow
                Write-Host "Quieres actualizarlo con la version mas reciente? (S/N)" -ForegroundColor Yellow -NoNewline
                $respuesta = Read-Host " "
                if ($respuesta -notmatch '^[sS]') {
                    Write-Host "Usuario cancelo" -ForegroundColor Yellow
                    Write-Host "[DEBUG] Usuario cancelo actualizacion opcional" -ForegroundColor Gray
                    continue
                }
            } else {
                if (-not $file.Mandatory) {
                    Write-Host "Archivo OPCIONAL pero no existe localmente -> Instalando automaticamente" -ForegroundColor Yellow
                    Write-Host "[DEBUG] Instalando opcional que no existia" -ForegroundColor Gray
                } else {
                    Write-Host "Archivo OBLIGATORIO -> Actualizando automaticamente" -ForegroundColor Yellow
                    Write-Host "[DEBUG] Actualizando obligatorio" -ForegroundColor Gray
                }
            }
            $url = "https://raw.githubusercontent.com/LetalDark/DCS-Automatico/refs/heads/main/$($file.Name)"
            try {
                Write-Host "Descargando archivo desde GitHub..." -ForegroundColor White
                Write-Host "[DEBUG] URL: $url" -ForegroundColor Gray
                if ($file.Name -eq "FavouriteServers.csv" -and (Test-Path $localFullPath)) {
                    # El CSV local es del usuario (contrasena, defecto): se fusiona, no se sobrescribe
                    $repoCopy = "$localFullPath.repo"
                    try {
                        Invoke-WebRequest -Uri $url -OutFile $repoCopy -UseBasicParsing -TimeoutSec 30
                        Merge-FavouriteServers -RepoFile $repoCopy -LocalFile $localFullPath
                    } finally {
                        Remove-Item $repoCopy -Force -ErrorAction SilentlyContinue
                    }
                } else {
                    Invoke-WebRequest -Uri $url -OutFile $localFullPath -UseBasicParsing -TimeoutSec 30
                }
                if ($remoteDate) {
                    (Get-Item $localFullPath).LastWriteTime = $remoteDate
                    Write-Host "[DEBUG] Fecha del archivo actualizada a remota" -ForegroundColor Gray
                }
                Write-Host "Archivo actualizado correctamente" -ForegroundColor Green
                Write-Host "[DEBUG] Descarga y guardado OK" -ForegroundColor Gray
            }
            catch {
                Write-Host "ERROR al descargar: $($_.Exception.Message)" -ForegroundColor Red
                Write-Host "[DEBUG] Error en descarga" -ForegroundColor Red
            }
        }
    }
    Write-Host "`nComprobacion de archivos personalizados finalizada" -ForegroundColor Cyan
    Write-Host "[DEBUG] Update-CustomSRSFiles finalizado completamente" -ForegroundColor Gray
}

# === FUNCION 8: Crear/Actualizar acceso directo en Escritorio con icono Yokai ===
function Create-DesktopShortcut {
    Write-Host "[DEBUG] Iniciando Create-DesktopShortcut..." -ForegroundColor Gray

    $desktop = [Environment]::GetFolderPath("Desktop")
    $shortcutPath = Join-Path $desktop "SRS Yokai Radio.lnk"
    $targetCmd = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone\Client\SRS-Launcher.cmd"
    $iconPath   = Join-Path $env:LOCALAPPDATA "DCS-SimpleRadio-Standalone\Client\Yokai-SRS.ico"

    # 1. Solo se ejecuta si SRS está instalado
    if (-not (Get-SRSInstalled).Installed) {
        Write-Host "[DEBUG] SRS no instalado → no se crea acceso directo" -ForegroundColor Gray
        return
    }

    # 2. Descargar icono si no existe (siempre se asegura de tenerlo)
    $icoUrl = "https://github.com/LetalDark/DCS-Automatico/raw/refs/heads/main/Yokai-SRS.ico"
    if (-not (Test-Path $iconPath)) {
        Write-Host "[DEBUG] Descargando Yokai-SRS.ico..." -ForegroundColor Gray
        try {
            Invoke-WebRequest -Uri $icoUrl -OutFile $iconPath -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
            Write-Host "[OK] Icono Yokai descargado correctamente" -ForegroundColor Green
        } catch {
            Write-Host "[ERROR] No se pudo descargar el icono (se creará shortcut sin icono)" -ForegroundColor Red
        }
    } else {
        Write-Host "[DEBUG] Icono Yokai-SRS.ico ya existe" -ForegroundColor Gray
    }

    # 3. Crear o actualizar el acceso directo
    try {
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $targetCmd
        $shortcut.WorkingDirectory = Split-Path $targetCmd -Parent
        $shortcut.IconLocation = "$iconPath,0"
        $shortcut.Save()

        if (Test-Path $shortcutPath) {
            Write-Host "[OK] Acceso directo 'SRS Yokai Radio.lnk' creado/actualizado correctamente con icono Yokai" -ForegroundColor Green
        }
    } catch {
        Write-Host "[ERROR] No se pudo crear/actualizar el acceso directo: $($_.Exception.Message)" -ForegroundColor Red
    }
}

# === FUNCION 9: Abrir SRS y conectar todo automaticamente ===
# Con SC-Radio 2.4.1.0-sc.3 o posterior abre SRS con solo "-eam": SRS conecta al servidor
# favorito por defecto (la estrella de la pestana Servidores; si no hay ninguna, el primero) y
# despues al EAM, y arranca mostrando el panel de radios. Con un SC-Radio anterior (que no lo
# entiende) abre con -host=<LastServer> -eam, como antes. La contrasena EAM la toma SRS del
# favorito (columna 4 de FavouriteServers.csv; el script nunca la lee ni la escribe).
# El resultado se lee de clientlog.txt ("SC-Radio EAM: ...").
# Si algo falla solo avisa: SRS queda abierto y se puede conectar a mano (ver Get-AvisoConexionManual).
#
# Contrasena EAM: si el favorito no la trae (el CSV del repo no la lleva: se dice por voz),
# se pide UNA vez en la consola y se guarda en eam-password.dat cifrada con DPAPI de Windows
# (solo la puede leer ese usuario en ese PC). Si el EAM no conecta con ella, se borra y
# la siguiente vez se vuelve a pedir.
function Get-SavedEAMPassword([string]$File) {
    if (-not (Test-Path $File)) { return $null }
    try {
        $sec  = (Get-Content $File -Raw).Trim() | ConvertTo-SecureString -ErrorAction Stop
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    } catch {
        Write-Host "[DEBUG] No se pudo leer $File (otro usuario/PC?): se pedira de nuevo" -ForegroundColor Yellow
        Remove-Item $File -Force -ErrorAction SilentlyContinue
        return $null
    }
}

# Texto de "conecta a mano" segun el fork. Con SC-Radio 2.4.1.0-sc.3 o posterior (-ForkNuevo) el
# bloque EAM y el boton Conectar estan ocultos (ya no hay engranaje donde conectar): la contrasena
# se pone en Ajustes > Servidores y se pulsa el icono de conexion del panel. Con un fork anterior
# sigue valiendo el engranaje del panel de radios.
function Get-AvisoConexionManual([bool]$ForkNuevo) {
    if ($ForkNuevo) {
        return "pon la contrasena en Ajustes > Servidores (o marca el servidor con la estrella) y pulsa el icono de conexion del panel."
    }
    return "pulsa el engranaje del panel de radios y conecta a mano."
}

function Request-EAMPassword([string]$File, [bool]$ForkNuevo = $false) {
    Write-Host ""
    Write-Host "=== Contrasena EAM (la primera vez) ===" -ForegroundColor Cyan
    Write-Host "Escribe la contrasena de coalicion EAM que os dicen por voz." -ForegroundColor White
    if ($ForkNuevo) {
        Write-Host "Se guarda cifrada en este PC y no se vuelve a pedir. Enter vacio = sin EAM por ahora (despues: Ajustes > Servidores y el icono de conexion del panel)." -ForegroundColor Gray
    } else {
        Write-Host "Se guarda cifrada en este PC y no se vuelve a pedir. Enter vacio = conectar el EAM a mano." -ForegroundColor Gray
    }
    $sec = Read-Host "Contrasena EAM" -AsSecureString
    if ($sec.Length -eq 0) {
        if ($ForkNuevo) {
            Write-Host "[INFO] Sin contrasena: el EAM no se conecta solo. Despues: $(Get-AvisoConexionManual $true)" -ForegroundColor Yellow
        } else {
            Write-Host "[INFO] Sin contrasena: el EAM se conecta a mano" -ForegroundColor Yellow
        }
        return $null
    }
    $sec | ConvertFrom-SecureString | Set-Content $File -Force
    Write-Host "[OK] Contrasena EAM guardada en este PC" -ForegroundColor Green
    return Get-SavedEAMPassword $File
}

# --- Eleccion de servidor y argumentos de arranque (funciones puras: no tocan nada, se pueden probar solas) ---

# SC-Radio entiende "-eam" sin "-host" (conecta solo al favorito por defecto) desde la 2.4.1.0-sc.3.
# Se decide por el ProductVersion del exe: el workflow de releases lo deja igual que el tag
# "<version oficial>-sc.<N>" (y lo comprueba), el script ya lo lee y no cuesta una llamada a GitHub
# ni un archivo extra. Una version que no se entiende cuenta como anterior: "-host=... -eam" lo
# aceptan todos los forks, asi que ese es el camino seguro.
function Test-ForkEamFavorito([string]$ProductVersion, [string]$Minima = '2.4.1.0-sc.3') {
    $patron = '^(\d+(?:\.\d+){1,3})-sc\.(\d+)'
    $v = [regex]::Match($ProductVersion, $patron)
    $m = [regex]::Match($Minima, $patron)
    if (-not $v.Success -or -not $m.Success) { return $false }
    $verV = [version]$v.Groups[1].Value; $verM = [version]$m.Groups[1].Value
    if ($verV -ne $verM) { return ($verV -gt $verM) }
    return ([int]$v.Groups[2].Value -ge [int]$m.Groups[2].Value)
}

# Lee FavouriteServers.csv con el mismo criterio que SC-Radio: nombre,direccion,defecto,contrasena;
# una fila necesita 3 columnas como minimo y la 3 debe ser True/False (si no, SC-Radio la ignora).
# De la columna 4 solo se mira si esta vacia: su valor nunca se lee.
function Read-Favoritos([string]$File) {
    $favs = @()
    if (-not (Test-Path $File)) { return $favs }
    foreach ($linea in @(Get-Content $File)) {
        $c = $linea.Split(',')
        $defecto = $false
        if ($c.Count -lt 3 -or -not [bool]::TryParse($c[2], [ref]$defecto)) { continue }
        $favs += [PSCustomObject]@{ Nombre = $c[0]; Direccion = $c[1]; Defecto = $defecto; TienePass = ($c.Count -ge 4 -and $c[3].Trim() -ne '') }
    }
    return $favs
}

# Favorito por defecto, como SC-Radio: el primero con defecto True; si ninguno, el primero de la lista.
function Get-FavoritoPorDefecto($Favs) {
    $Favs = @($Favs | Where-Object { $_ })
    $d = @($Favs | Where-Object { $_.Defecto }) | Select-Object -First 1
    if ($d) { return $d }
    return ($Favs | Select-Object -First 1)
}

# Plan de arranque: Modo = Favorito (fork nuevo: solo -eam), LastServer (fork anterior: -host=<LastServer> -eam)
# o SinServidor (fork anterior y sin LastServer: se abre sin conectar). Fav = favorito implicado (o $null).
# NecesitaPass = hay que tener una contrasena propia para pasarla por SRS_EAM_PASSWORD: el favorito no la
# trae, o (solo con LastServer) el servidor no esta entre los favoritos. Sin ningun favorito en modo Favorito
# no se pide nada: SC-Radio avisa con "SC-Radio EAM: sin favorito (...)".
function Get-PlanAutoConexion([string]$ProductVersion, $Favs, [string]$LastServer) {
    $Favs = @($Favs | Where-Object { $_ })
    if (Test-ForkEamFavorito $ProductVersion) {
        $fav = Get-FavoritoPorDefecto $Favs
        $server = $null
        if ($fav) { $server = $fav.Direccion }
        return [PSCustomObject]@{ Modo = 'Favorito'; Server = $server; Fav = $fav; Args = @('-eam'); NecesitaPass = [bool]($fav -and -not $fav.TienePass) }
    }
    if (-not $LastServer) {
        return [PSCustomObject]@{ Modo = 'SinServidor'; Server = $null; Fav = $null; Args = @(); NecesitaPass = $false }
    }
    # Mismo criterio que SC-Radio: el favorito cuya direccion es la del servidor (con o sin puerto).
    $fav = $null
    foreach ($f in $Favs) {
        if ($f.Direccion -eq $LastServer -or $f.Direccion -like "${LastServer}:*" -or $LastServer -like "$($f.Direccion):*") { $fav = $f; break }
    }
    $necesita = $true
    if ($fav) { $necesita = -not $fav.TienePass }
    return [PSCustomObject]@{ Modo = 'LastServer'; Server = $LastServer; Fav = $fav; Args = @("-host=$LastServer", '-eam'); NecesitaPass = $necesita }
}
function Start-SRSAutoConnect {
    param(
        [string]$ExePath,
        [int]$TimeoutSec = 30,
        [switch]$CambiarContrasenaEAM
    )
    $clientDir = Split-Path $ExePath -Parent
    $passFile  = Join-Path $clientDir "eam-password.dat"
    Write-Host "[DEBUG] Iniciando Start-SRSAutoConnect..." -ForegroundColor Gray

    # --- Que fork hay instalado, a que servidor conectar y con que argumentos ---
    $version = (Get-Item $ExePath).VersionInfo.ProductVersion
    $lastServer = $null
    $cfg = Join-Path $clientDir "global.cfg"
    if (Test-Path $cfg) {
        $m = Select-String -Path $cfg -Pattern '^LastServer=(.+)$' | Select-Object -First 1
        if ($m) { $lastServer = $m.Matches[0].Groups[1].Value.Trim() }
    }
    $favs = @(Read-Favoritos (Join-Path $clientDir "FavouriteServers.csv"))
    $plan = Get-PlanAutoConexion $version $favs $lastServer
    $server = $plan.Server
    Write-Host "[DEBUG] SC-Radio $version, modo de conexion: $($plan.Modo), argumentos: $($plan.Args -join ' ')" -ForegroundColor Gray

    if ($plan.Modo -eq 'SinServidor') {
        Write-Host "[INFO] No hay ultimo servidor en global.cfg: se abre SRS sin conexion automatica" -ForegroundColor Yellow
        Start-Process -FilePath $ExePath -WorkingDirectory $clientDir
        return
    }

    # --- Contrasena EAM: favorito > guardada en este PC > pedirla (antes de abrir SRS) ---
    $savedPass = $null
    if ($CambiarContrasenaEAM) { Remove-Item $passFile -Force -ErrorAction SilentlyContinue }
    if ($plan.NecesitaPass) {
        $savedPass = Get-SavedEAMPassword $passFile
        if (-not $savedPass) { $savedPass = Request-EAMPassword $passFile ($plan.Modo -eq 'Favorito') }
    }

    if ($plan.Modo -eq 'Favorito' -and $plan.Fav) {
        Write-Host "[AUTO] Abriendo SRS y conectando al servidor favorito '$($plan.Fav.Nombre)' ($server) (servidor + EAM)..." -ForegroundColor Cyan
    } elseif ($plan.Modo -eq 'Favorito') {
        Write-Host "[INFO] No hay servidores favoritos: SRS se abre y avisa; anade uno y marcalo con la estrella." -ForegroundColor Yellow
    } else {
        Write-Host "[AUTO] Abriendo SRS y conectando a $server (servidor + EAM)..." -ForegroundColor Cyan
    }
    $logFile = Join-Path $clientDir "clientlog.txt"
    $inicio  = Get-Date

    # La contrasena guardada se pasa solo a SRS en la variable de entorno SRS_EAM_PASSWORD
    # (no en la linea de comandos, que puede ver cualquier programa). SRS la borra al leerla.
    # Si el favorito del servidor ya trae contrasena, SRS usa esa y aqui no se pasa nada.
    if ($savedPass) { $env:SRS_EAM_PASSWORD = $savedPass }
    try {
        Start-Process -FilePath $ExePath -WorkingDirectory $clientDir -ArgumentList $plan.Args | Out-Null
    } finally {
        Remove-Item Env:SRS_EAM_PASSWORD -ErrorAction SilentlyContinue
    }

    # SRS deja el resultado en clientlog.txt: "SC-Radio EAM: conectado como <nombre>",
    # "no conectado (...)", "no disponible (...)" o "sin contrasena (...)".
    $texto  = $null
    $limite = $inicio.AddSeconds($TimeoutSec + 30)
    while (-not $texto -and (Get-Date) -lt $limite) {
        Start-Sleep -Milliseconds 500
        foreach ($linea in @(Get-Content $logFile -Tail 300 -ErrorAction SilentlyContinue)) {
            if ($linea -match '^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\S* .*SC-Radio EAM: (.+?)\s*$') {
                $cuando = [datetime]::ParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $null)
                if ($cuando -ge $inicio.AddSeconds(-1)) { $texto = $Matches[2] }
            }
        }
    }

    $manual = Get-AvisoConexionManual ($plan.Modo -eq 'Favorito')
    if (-not $texto) {
        Write-Host "[AVISO] No se ha podido confirmar la conexion en $($TimeoutSec + 30) s." -ForegroundColor Yellow
        Write-Host "        SRS sigue abierto: $manual" -ForegroundColor Yellow
    }
    elseif ($texto -like 'conectado como*') {
        if ($server) {
            Write-Host "[OK] Conectado al servidor $server y al EAM $($texto.Substring(10))" -ForegroundColor Green
        } else {
            Write-Host "[OK] Conectado al EAM $($texto.Substring(10))" -ForegroundColor Green
        }
    }
    elseif ($texto -like 'sin favorito*') {
        Write-Host "[AVISO] No hay ningun servidor favorito al que conectar." -ForegroundColor Yellow
        Write-Host "        Anade uno en la pestana Servidores de SC-Radio y marcalo con la estrella (el favorito por defecto)." -ForegroundColor Yellow
        Write-Host "        SRS sigue abierto: cuando tengas el favorito, pulsa el icono de conexion del panel." -ForegroundColor Yellow
    }
    else {
        if ($texto -like 'no conectado*' -and $savedPass) {
            Remove-Item $passFile -Force -ErrorAction SilentlyContinue
            Write-Host "[AVISO] El EAM no se ha conectado: la contrasena guardada parece incorrecta." -ForegroundColor Yellow
            Write-Host "        Se ha borrado y la proxima vez se pedira de nuevo." -ForegroundColor Yellow
        } else {
            Write-Host "[AVISO] Conexion automatica incompleta: $texto" -ForegroundColor Yellow
        }
        Write-Host "        SRS sigue abierto: $manual" -ForegroundColor Yellow
    }
}

# ====================== INICIO DEL SCRIPT ======================

# Este script es el relevo: actualiza el .cmd, instala/abre el launcher nuevo y se cierra. Nada de la radio aqui, salvo con el
# interruptor de emergencia (canal.txt = ps1), que sigue con el flujo antiguo de abajo.
Write-Host "[AUTO-UPDATE] Actualizando launcher..." -ForegroundColor Cyan
$resCmd = Update-LauncherCmd
$argsExe = @()
if ($Reinstalar) { $argsExe += '-Reinstalar' }
if ($SinAutoConexion) { $argsExe += '-SinAutoConexion' }
if ($CambiarContrasenaEAM) { $argsExe += '-CambiarContrasenaEAM' }
$relevo = @(Invoke-RelevoExe -ArgumentosExe $argsExe)[-1]
if ($relevo -eq 'abierto') {
    Write-Host "[OK] Launcher al dia: se abre Yokai Radio" -ForegroundColor Green
    exit
}
if ($relevo -eq 'error') {
    Wait-AntesDeCerrar
    exit 1
}
# 'viejo' (interruptor de emergencia): flujo antiguo completo.
if ($resCmd.Estado -eq 'Error') {
    Write-Host "[AVISO] Launcher sin comprobar: se sigue con la version que hay" -ForegroundColor Yellow
} elseif ($resCmd.Estado -eq 'Actualizado') {
    Write-Host "[OK] Launcher al dia ($($resCmd.Detalle) actualizado)" -ForegroundColor Green
} else {
    Write-Host "[OK] Launcher al dia" -ForegroundColor Green
}
Write-Host ""

Write-Host "[DEBUG] === INICIO DEL SCRIPT PRINCIPAL ===" -ForegroundColor Gray
Write-Host "[DEBUG] Usando carpeta completa en AppData: $env:LOCALAPPDATA\DCS-SimpleRadio-Standalone" -ForegroundColor Gray

# === Detectar si SR-ClientRadio ya esta abierto ===
if (Test-SRSClientRunning) {
    Write-Host "`nSR-ClientRadio.exe ya esta en ejecucion." -ForegroundColor Yellow
    Write-Host "Cierra el cliente antes de ejecutar este script." -ForegroundColor Yellow
    Write-Host "El script se cerrara ahora." -ForegroundColor Yellow
    Start-Sleep -Seconds 3
    exit
}

$accionRealizada = $false

# === Obtener estado actual ===
$instalado = Get-SRSInstalled
$ultima = Get-SRSLatestVersion

Write-Host "SRS instalado: " -NoNewline -ForegroundColor Yellow
Write-Host $instalado.Installed -ForegroundColor White
if ($instalado.Installed) {
    Write-Host "Version instalada: " -NoNewline -ForegroundColor Yellow
    Write-Host $instalado.Version -ForegroundColor White
    Write-Host "Ruta: " -NoNewline -ForegroundColor Yellow
    Write-Host $instalado.Path -ForegroundColor White
}
if ($ultima.Success) {
    Write-Host "Ultima version en GitHub: " -NoNewline -ForegroundColor Yellow
    Write-Host $ultima.Version -ForegroundColor White
}

# === LOGICA DE DECISION ===
if ($Reinstalar) {
    Write-Host "Opcion -Reinstalar: se descargara e instalara SRS de nuevo." -ForegroundColor Yellow
    $accionRealizada = $true
}
elseif (-not $instalado.Installed) {
    Write-Host "SRS no esta instalado. Procediendo con la instalacion automatica..." -ForegroundColor Yellow
    $accionRealizada = $true
}
elseif ($instalado.Installed -and $ultima.Success -and $instalado.Version -notlike '*-sc.*') {
    # El SRS oficial no entiende -eam: se cambia a SC-Radio sin preguntar.
    Write-Host "Cambiando del SRS oficial a SC-Radio $($ultima.Version) (panel de radios y conexion automatica)..." -ForegroundColor Yellow
    $accionRealizada = $true
}
elseif ($instalado.Installed -and $ultima.Success -and $instalado.Version -ne $ultima.Version) {
    Write-Host "Hay una version nueva disponible: $($ultima.Version)" -ForegroundColor Yellow
    $respuesta = Read-Host "Quieres actualizar SRS ahora? (S/N)"
    if ($respuesta -match '^[sS]') {
        $accionRealizada = $true
        Write-Host "Actualizacion aceptada por el usuario." -ForegroundColor Green
    } else {
        Write-Host "Actualizacion cancelada por el usuario." -ForegroundColor Yellow
    }
}

# === EJECUCION DE INSTALACION (sin elevacion) ===
if ($accionRealizada) {
    Write-Host "[DEBUG] Iniciando proceso de descarga e instalacion..." -ForegroundColor Gray
    $descarga = Get-SRSLatestDownloadUrl -Version $ultima.Version
    if ($descarga.Success) {
        $resultadoDescarga = Download-SRSLatestZip -DownloadUrl $descarga.DownloadUrl
        if ($resultadoDescarga.Success) {
            Write-Host "[DEBUG] ZIP descargado correctamente, procediendo a extraer..." -ForegroundColor Gray
            $resultadoExtraccion = Expand-SRSZip -ZipPath $resultadoDescarga.FilePath
            if ($resultadoExtraccion.Success) {
                Write-Host "[DEBUG] Extraccion OK, aplicando Fix..." -ForegroundColor Gray
                $fix = Fix-SRSInstallation
                if ($fix.Success) {
                    Write-Host "[DEBUG] Instalacion completada sin necesidad de administrador" -ForegroundColor Green
                }
                # === Limpiar ZIPs: ya instalado, no hace falta guardarlos (~290 MB cada uno) ===
                $tempFolder = Split-Path $resultadoDescarga.FilePath -Parent
                Get-ChildItem -Path $tempFolder -Filter "DCS-SimpleRadioStandalone-*.zip" -File -ErrorAction SilentlyContinue | ForEach-Object {
                    Write-Host "[DEBUG] Borrando ZIP ya instalado/antiguo: $($_.Name)" -ForegroundColor Gray
                    Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } else {
        Write-Host "No se pudo obtener el enlace de descarga" -ForegroundColor Red
    }
}

# ====================== MENSAJE FINAL + EJECUCION AUTOMATICA ======================
Write-Host "`n--------------------------------------------------" -ForegroundColor DarkGray
$checkFinal = Get-SRSInstalled
if ($checkFinal.Installed) {
    if ($accionRealizada) {
        Write-Host "INSTALACION / ACTUALIZACION COMPLETADA CON EXITO!" -ForegroundColor Green
        Write-Host "Version instalada: $($checkFinal.Version)" -ForegroundColor Green
        Write-Host "Ruta: $($checkFinal.Path)" -ForegroundColor Cyan
    } else {
        Write-Host "SRS ya esta instalado y actualizado." -ForegroundColor Green
    }
    Write-Host "--------------------------------------------------" -ForegroundColor DarkGray

    # === ACTUALIZAR ARCHIVOS CUSTOM ANTES DE EJECUTAR SRS ===
    $clientPath = Split-Path $checkFinal.Path -Parent
    Write-Host "[DEBUG] Actualizando archivos personalizados en: $clientPath" -ForegroundColor Gray
    Update-CustomSRSFiles -ClientPath $clientPath

    # === EJECUTAR SRS ===
    $exePath = $checkFinal.Path
    $workingDir = Split-Path $exePath -Parent
    Write-Host "`n--------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "Ejecutando DCS-SRS Client..." -ForegroundColor Green
    Write-Host "--------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "[DEBUG] Ejecutando: $exePath" -ForegroundColor Gray
    Write-Host "[DEBUG] Directorio de trabajo: $workingDir" -ForegroundColor Gray
    if ($SinAutoConexion) {
        Write-Host "[INFO] Opcion -SinAutoConexion: se abre SRS sin conectar" -ForegroundColor Yellow
        Start-Process -FilePath $exePath -WorkingDirectory $workingDir
    } else {
        Start-SRSAutoConnect -ExePath $exePath -CambiarContrasenaEAM:$CambiarContrasenaEAM
    }
} else {
    Write-Host "La instalacion parece haber fallado" -ForegroundColor Yellow
}

# === Crear acceso directo en Escritorio (solo primera vez) ===
Create-DesktopShortcut

Write-Host "[DEBUG] === FIN DEL SCRIPT PRINCIPAL ===" -ForegroundColor Gray
