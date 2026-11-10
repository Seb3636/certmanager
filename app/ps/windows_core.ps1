# © Sebastian Hansen 2026
# CertManager - Windows-Kernlogik: PFX-Import, IIS-Bindings, Aufräumen.
# Wird sowohl vom Push-Deploy (SSH) als auch vom Pull-Agent verwendet. Kompatibel mit Windows PowerShell 5.1.

$script:CmLogFile = $null

function Write-CmLog([string]$Message) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    [Console]::Out.WriteLine($line)
    if ($script:CmLogFile) {
        try { Add-Content -LiteralPath $script:CmLogFile -Value $line -Encoding UTF8 } catch { }
    }
}

function Get-CmDnsNames($Cert) {
    $names = @()
    try { $names = @($Cert.DnsNameList | ForEach-Object { $_.Unicode }) } catch { $names = @() }
    if ($names.Count -eq 0) {
        $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        if ($ext) {
            $names = @(($ext.Format($false) -split ',\s*') | Where-Object { $_ -match '^DNS' } |
                ForEach-Object { ($_ -split '[=:]', 2)[1].Trim() })
        }
    }
    return , @($names | ForEach-Object { $_.ToLowerInvariant() })
}

function Test-CmHostMatch([string]$HostName, [string[]]$Names) {
    if (-not $HostName) { return $false }
    $h = $HostName.ToLowerInvariant()
    foreach ($n in $Names) {
        if ($n -eq $h) { return $true }
        if ($n.StartsWith('*.')) {
            $suffix = $n.Substring(1)
            if ($h.EndsWith($suffix)) {
                $label = $h.Substring(0, $h.Length - $suffix.Length)
                if ($label -and $label -notmatch '\.') { return $true }
            }
        }
    }
    return $false
}

function Split-CmBindingInfo([string]$Info) {
    # Format: IP:Port:Host  (IPv6: [::1]:443:host)
    $m = [regex]::Match($Info, '^(.*):(\d+):(.*)$')
    if (-not $m.Success) { return @{ ip = '*'; port = 443; host = '' } }
    return @{ ip = $m.Groups[1].Value; port = [int]$m.Groups[2].Value; host = $m.Groups[3].Value }
}

function Import-CmPfx([string]$PfxPath, [string]$Password, [bool]$Exportable, [string]$FriendlyName) {
    $F = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
    $flags = $F::MachineKeySet -bor $F::PersistKeySet
    if ($Exportable) { $flags = $flags -bor $F::Exportable }
    $coll = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $coll.Import($PfxPath, $Password, $flags)

    $leaf = $null
    foreach ($c in $coll) { if ($c.HasPrivateKey) { $leaf = $c } }
    if (-not $leaf) { throw 'PFX enthält kein Zertifikat mit privatem Schlüssel' }
    $thumb = $leaf.Thumbprint.ToUpperInvariant()

    $my = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $my.Open('ReadWrite')
    try {
        if ($my.Certificates.Find('FindByThumbprint', $thumb, $false).Count -eq 0) {
            if ($FriendlyName) { $leaf.FriendlyName = $FriendlyName }
            $my.Add($leaf)
            Write-CmLog "Zertifikat importiert: $thumb"
        } else {
            Write-CmLog "Zertifikat bereits vorhanden: $thumb"
        }
    } finally { $my.Close() }

    $ca = New-Object System.Security.Cryptography.X509Certificates.X509Store('CA', 'LocalMachine')
    $ca.Open('ReadWrite')
    try {
        foreach ($c in $coll) {
            if (-not $c.HasPrivateKey -and $c.Subject -ne $c.Issuer) {
                if ($ca.Certificates.Find('FindByThumbprint', $c.Thumbprint, $false).Count -eq 0) {
                    $ca.Add($c)
                    Write-CmLog "Zwischenzertifikat importiert: $($c.Subject)"
                }
            }
        }
    } finally { $ca.Close() }
    return $thumb
}

function Set-CmBindingCert($Binding, [string]$Site, [string]$Thumb) {
    $info = $Binding.bindingInformation
    $p = Split-CmBindingInfo $info
    $sni = (([int]$Binding.sslFlags) -band 1) -eq 1
    try {
        try { $Binding.RemoveSslCertificate() } catch { }
        $Binding.AddSslCertificate($Thumb, 'My')
    } catch {
        Write-CmLog "AddSslCertificate fehlgeschlagen ($($_.Exception.Message)) - Fallback netsh"
        $appid = '{4dc3e181-e14b-4a21-b022-59fc669b0914}'
        if ($sni) {
            $ep = "hostnameport=$($p.host):$($p.port)"
        } else {
            $ipx = $p.ip
            if (-not $ipx -or $ipx -eq '*') { $ipx = '0.0.0.0' }
            $ep = "ipport=$($ipx):$($p.port)"
        }
        & netsh http delete sslcert $ep 2>&1 | Out-Null
        $out = & netsh http add sslcert $ep "certhash=$Thumb" 'certstorename=MY' "appid=$appid" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "netsh fehlgeschlagen: $out" }
    }
    Write-CmLog "Binding gesetzt: $Site [$info]"
    return [pscustomobject]@{ site = $Site; binding = $info; status = 'gebunden' }
}

function Get-CmHttpsBindings([string]$Site) {
    return @(Get-WebBinding -Name $Site -Protocol https -ErrorAction SilentlyContinue)
}

function Set-CmIisBindings([string]$Thumb, [string[]]$Names, [string[]]$OldThumbs, $Opts) {
    $result = @()
    $mode = '' + $Opts.bind_mode
    if (-not $mode) { $mode = 'auto' }
    if ($mode -eq 'none') { Write-CmLog 'IIS-Bindings: deaktiviert'; return , $result }
    if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
        if ($mode -eq 'explicit') { throw 'IIS (WebAdministration) ist nicht installiert' }
        Write-CmLog 'IIS nicht installiert - nur Import'
        return , $result
    }
    Import-Module WebAdministration -ErrorAction Stop

    if ($mode -eq 'explicit') {
        foreach ($line in (('' + $Opts.bindings) -split "`r?`n")) {
            $l = $line.Trim()
            if (-not $l -or $l.StartsWith('#')) { continue }
            $parts = $l -split '\|'
            $site = $parts[0].Trim()
            $hostName = ''; if ($parts.Count -gt 1) { $hostName = $parts[1].Trim() }
            $port = 443; if ($parts.Count -gt 2 -and $parts[2].Trim()) { $port = [int]$parts[2].Trim() }
            $ip = '*'; if ($parts.Count -gt 3 -and $parts[3].Trim()) { $ip = $parts[3].Trim() }
            if (-not (Get-Website -Name $site)) { throw "IIS-Site '$site' nicht gefunden" }
            $wanted = "$($ip):$($port):$hostName"
            $b = Get-CmHttpsBindings $site | Where-Object { $_.bindingInformation -eq $wanted } | Select-Object -First 1
            if (-not $b) {
                $sslFlags = 0; if ($hostName) { $sslFlags = 1 }
                New-WebBinding -Name $site -Protocol https -Port $port -HostHeader $hostName -IPAddress $ip -SslFlags $sslFlags | Out-Null
                Write-CmLog "Binding angelegt: $site [$wanted]"
                $b = Get-CmHttpsBindings $site | Where-Object { $_.bindingInformation -eq $wanted } | Select-Object -First 1
                if (-not $b) { throw "Binding $wanted konnte nicht angelegt werden" }
            }
            if (('' + $b.certificateHash).ToUpperInvariant() -eq $Thumb) {
                $result += [pscustomobject]@{ site = $site; binding = $wanted; status = 'aktuell' }
            } else {
                $result += Set-CmBindingCert $b $site $Thumb
            }
        }
    } else {
        foreach ($s in @(Get-Website)) {
            foreach ($b in (Get-CmHttpsBindings $s.Name)) {
                $p = Split-CmBindingInfo $b.bindingInformation
                $cur = ('' + $b.certificateHash).ToUpperInvariant()
                if ($cur -eq $Thumb) {
                    $result += [pscustomobject]@{ site = $s.Name; binding = $b.bindingInformation; status = 'aktuell' }
                    continue
                }
                if (($cur -and ($OldThumbs -contains $cur)) -or (Test-CmHostMatch $p.host $Names)) {
                    $result += Set-CmBindingCert $b $s.Name $Thumb
                }
            }
        }
        if ($result.Count -eq 0) { Write-CmLog 'Auto-Modus: keine passenden HTTPS-Bindings gefunden' }
    }

    # Kontrolle: jedes bearbeitete Binding muss jetzt den neuen Hash tragen
    foreach ($r in $result) {
        $b = Get-CmHttpsBindings $r.site | Where-Object { $_.bindingInformation -eq $r.binding } | Select-Object -First 1
        $cur = ''
        if ($b) { $cur = ('' + $b.certificateHash).ToUpperInvariant() }
        if ($cur -ne $Thumb) {
            $p = Split-CmBindingInfo $r.binding
            $sslPath = if ($p.host -and ((([int]$b.sslFlags) -band 1) -eq 1)) { "IIS:\SslBindings\!$($p.port)!$($p.host)" } else {
                $ipx = $p.ip; if (-not $ipx -or $ipx -eq '*') { $ipx = '0.0.0.0' }; "IIS:\SslBindings\$ipx!$($p.port)" }
            $sb = Get-Item -LiteralPath $sslPath -ErrorAction SilentlyContinue
            if (-not $sb -or ('' + $sb.Thumbprint).ToUpperInvariant() -ne $Thumb) {
                throw "Kontrolle fehlgeschlagen: $($r.site) [$($r.binding)] nutzt nicht $Thumb"
            }
        }
    }
    return , $result
}

function Remove-CmOldCerts([string[]]$OldThumbs) {
    $removed = @()
    $inUse = @()
    try { $inUse = @(Get-ChildItem IIS:\SslBindings -ErrorAction SilentlyContinue | ForEach-Object { ('' + $_.Thumbprint).ToUpperInvariant() }) } catch { }
    try {
        $netsh = (& netsh http show sslcert 2>$null) -join "`n"
        $inUse += @([regex]::Matches($netsh, '(?im)^\s*(Certificate Hash|Zertifikathash)\s*:\s*([0-9a-f]{40})') | ForEach-Object { $_.Groups[2].Value.ToUpperInvariant() })
    } catch { }
    foreach ($t in $OldThumbs) {
        if ($inUse -contains $t) { Write-CmLog "Altes Zertifikat $t noch in Verwendung - bleibt"; continue }
        try {
            Remove-Item -LiteralPath "Cert:\LocalMachine\My\$t" -DeleteKey -ErrorAction Stop
            Write-CmLog "Altes Zertifikat entfernt: $t"
            $removed += $t
        } catch { Write-CmLog "Entfernen von $t fehlgeschlagen: $($_.Exception.Message)" }
    }
    return , $removed
}

function Invoke-CmDeploy {
    param(
        [string]$PfxPath,
        [string]$PfxPassword,
        [string]$Thumbprint,
        $Opts
    )
    if ($PfxPath) {
        $friendly = ('' + $Opts.friendly_name)
        if ($friendly) { $friendly = $friendly.Replace('{date}', (Get-Date -Format 'yyyy-MM-dd')) }
        $thumb = Import-CmPfx -PfxPath $PfxPath -Password $PfxPassword -Exportable ([bool]$Opts.exportable) -FriendlyName $friendly
    } else {
        $thumb = $Thumbprint.ToUpperInvariant()
    }

    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumb" -ErrorAction Stop
    if (-not $cert.HasPrivateKey) { throw "Zertifikat $thumb hat im Speicher keinen privaten Schlüssel" }
    $names = Get-CmDnsNames $cert

    $issuerOrg = ($cert.Issuer -split ',\s*' | Where-Object { $_ -like 'O=*' } | Select-Object -First 1)
    $old = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object {
            $_.Thumbprint -ne $thumb -and $_.HasPrivateKey -and $_.NotAfter -le $cert.NotAfter -and
            (-not $issuerOrg -or $_.Issuer -like "*$issuerOrg*") -and
            (@(Get-CmDnsNames $_ | Where-Object { $names -contains $_ }).Count -gt 0)
        } | ForEach-Object { $_.Thumbprint.ToUpperInvariant() })
    if ($old.Count -gt 0) { Write-CmLog "Vorgänger-Zertifikate: $($old -join ', ')" }

    $bindings = Set-CmIisBindings -Thumb $thumb -Names $names -OldThumbs $old -Opts $Opts

    if (('' + $Opts.post_ps).Trim()) {
        Write-CmLog 'Führe zusätzliches PowerShell aus'
        $Thumbprint = $thumb
        $OldThumbprints = $old
        $sb = [scriptblock]::Create('' + $Opts.post_ps)
        $postOut = & $sb 2>&1 | Out-String
        if ($postOut.Trim()) { Write-CmLog $postOut.Trim() }
    }

    $removed = @()
    if ([bool]$Opts.remove_old -and $old.Count -gt 0) { $removed = Remove-CmOldCerts $old }

    return [pscustomobject]@{
        thumbprint = $thumb
        not_after  = $cert.NotAfter.ToUniversalTime().ToString('o')
        names      = $names
        bindings   = $bindings
        removed    = $removed
        host       = $env:COMPUTERNAME
    }
}
