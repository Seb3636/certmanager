param([switch]$Install, [switch]$Uninstall, [switch]$Force)
# © Sebastian Hansen 2026
# CertManager Pull-Agent für Windows/IIS.
#   Einmalig als Administrator:  powershell -ExecutionPolicy Bypass -File .\certmanager-agent.ps1 -Install
#   Danach läuft der Agent als geplante Aufgabe (SYSTEM) alle 6 Stunden und beim Systemstart.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # PS 5.1: Fortschrittsanzeige bremst Downloads stark
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$ServerUrl = '__SERVER_URL__'
$Token     = '__TOKEN__'
$SkipTls   = [bool]::Parse('__SKIP_TLS__')

$BaseDir  = Join-Path $env:ProgramData 'CertManager'
$TaskName = 'CertManager Agent __NAME__'
$Target   = Join-Path $BaseDir 'agent-__TOKEN_SHORT__.ps1'

#__CORE__#

if (-not (Test-Path -LiteralPath $BaseDir)) { New-Item -ItemType Directory -Path $BaseDir -Force | Out-Null }
$script:CmLogFile = Join-Path $BaseDir 'agent-__TOKEN_SHORT__.log'
if ((Test-Path -LiteralPath $script:CmLogFile) -and ((Get-Item -LiteralPath $script:CmLogFile).Length -gt 1MB)) {
    Move-Item -LiteralPath $script:CmLogFile -Destination ($script:CmLogFile + '.1') -Force
}

$principalOk = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $principalOk) { throw 'Der Agent muss als Administrator bzw. SYSTEM laufen.' }

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue
    Write-CmLog "Geplante Aufgabe '$TaskName' entfernt."
    exit 0
}

if ($Install) {
    Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination $Target -Force
    $acl = Get-Acl -LiteralPath $BaseDir
    $acl.SetAccessRuleProtection($true, $false)
    # Well-known SIDs statt Kontonamen (sprachunabhängig, z. B. 'VORDEFINIERT\Administratoren' auf deutschem Windows)
    foreach ($id in @('S-1-5-18', 'S-1-5-32-544')) {   # SYSTEM, Administratoren
        $sid = New-Object System.Security.Principal.SecurityIdentifier($id)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $BaseDir -AclObject $acl
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Target`""
    $start = (Get-Date).Date.AddHours(1).AddMinutes((Get-Random -Minimum 0 -Maximum 59))
    $daily = New-ScheduledTaskTrigger -Daily -At $start
    $daily.Repetition = (New-ScheduledTaskTrigger -Once -At $start -RepetitionInterval (New-TimeSpan -Hours 6) -RepetitionDuration (New-TimeSpan -Days 1)).Repetition
    $boot = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($daily, $boot) -Principal $principal -Settings $settings -Force | Out-Null
    Write-CmLog "Geplante Aufgabe '$TaskName' registriert ($Target). Erster Lauf jetzt."
}

# TLS 1.2 ergänzen (PS 5.1 nutzt sonst ggf. nur TLS 1.0), System-Standard (z. B. TLS 1.3) beibehalten
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
Write-CmLog "CertManager: $ServerUrl"
if ($SkipTls) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }

function Send-CmReport([bool]$Ok, $Result, [string]$ErrorText) {
    $body = @{ ok = $Ok; result = $Result; error = $ErrorText; host = $env:COMPUTERNAME } | ConvertTo-Json -Depth 6 -Compress
    try {
        Invoke-RestMethod -Uri "$ServerUrl/agent/v1/$Token/report" -Method Post -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json; charset=utf-8' -UseBasicParsing | Out-Null
    } catch { Write-CmLog "Report fehlgeschlagen: $($_.Exception.Message)" }
}

$tmp = $null
try {
    $meta = Invoke-RestMethod -Uri "$ServerUrl/agent/v1/$Token/meta" -UseBasicParsing
    if (-not $meta.thumbprint) { Write-CmLog 'Noch kein Zertifikat ausgestellt.'; Send-CmReport $true $null 'kein Zertifikat'; exit 0 }
    $thumb = ('' + $meta.thumbprint).ToUpperInvariant()
    $present = Test-Path -LiteralPath "Cert:\LocalMachine\My\$thumb"
    if ($present -and -not $Force) {
        Write-CmLog "Zertifikat $thumb vorhanden - prüfe Bindings"
        $res = Invoke-CmDeploy -Thumbprint $thumb -Opts $meta.options
    } else {
        Write-CmLog "Lade Zertifikat $thumb"
        $tmp = Join-Path $BaseDir ("dl-{0}.pfx" -f [guid]::NewGuid().ToString('N'))
        Invoke-WebRequest -Uri "$ServerUrl/agent/v1/$Token/pfx" -OutFile $tmp -UseBasicParsing
        $res = Invoke-CmDeploy -PfxPath $tmp -PfxPassword $meta.pfx_password -Opts $meta.options
    }
    Send-CmReport $true $res ''
    Write-CmLog 'Fertig.'
    exit 0
} catch {
    $msg = $_.Exception.Message
    Write-CmLog "FEHLER: $msg"
    Send-CmReport $false $null $msg
    exit 1
} finally {
    if ($tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
