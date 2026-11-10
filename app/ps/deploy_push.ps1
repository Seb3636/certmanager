param([Parameter(Mandatory = $true)][string]$ConfigPath)
# © Sebastian Hansen 2026
# CertManager - Push-Deploy (per SSH hochgeladen und ausgeführt). Kernfunktionen werden davor eingefügt.
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

#__CORE__#

$cfg = $null
$exitCode = 1
try {
    $cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $res = Invoke-CmDeploy -PfxPath $cfg.pfx_path -PfxPassword $cfg.pfx_password -Opts $cfg.options
    [Console]::Out.WriteLine('CM_RESULT:' + ($res | ConvertTo-Json -Compress -Depth 6))
    $exitCode = 0
} catch {
    [Console]::Out.WriteLine('CM_ERROR:' + $_.Exception.Message + ' @ ' + $_.InvocationInfo.PositionMessage)
    $exitCode = 1
} finally {
    if ($cfg -and $cfg.pfx_path) { Remove-Item -LiteralPath $cfg.pfx_path -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $ConfigPath -Force -ErrorAction SilentlyContinue
}
exit $exitCode
