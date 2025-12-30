# ================================
#   ADVANCED SINGLE-IP SCANNER
# ================================

# Prompt for target IP
$TargetIP = Read-Host "Enter the IP address to scan"

# Prompt for ports
$PortInput = Read-Host "Enter ports to scan (e.g., 1-1024 or 22,80,443). Leave blank for 1-1024"

if ([string]::IsNullOrWhiteSpace($PortInput)) {
    $Ports = 1..1024
} elseif ($PortInput -match "^\d+-\d+$") {
    $range = $PortInput.Split("-")
    $Ports = $range[0]..$range[1]
} else {
    $Ports = $PortInput.Split(",") | ForEach-Object { [int]$_ }
}

Write-Host "`nScanning $TargetIP ..." -ForegroundColor Cyan

# ================================
#   CORE HELPERS
# ================================

function Get-Banner {
    param($client)

    try {
        $stream = $client.GetStream()
        $buffer = New-Object Byte[] 4096
        $stream.ReadTimeout = 800

        Start-Sleep -Milliseconds 150

        if ($stream.DataAvailable) {
            $bytes = $stream.Read($buffer, 0, $buffer.Length)
            if ($bytes -gt 0) {
                return [System.Text.Encoding]::ASCII.GetString($buffer, 0, $bytes)
            }
        }
    } catch {}
    return $null
}

# ================================
#   CORE HELPERS
# ================================

function Send-DataAndRead {
    param(
        [System.Net.Sockets.TcpClient]$client,
        [string]$data,
        [int]$sleepMs = 200
    )

    try {
        $stream = $client.GetStream()
        $bytesToSend = [System.Text.Encoding]::ASCII.GetBytes($data)
        $stream.Write($bytesToSend, 0, $bytesToSend.Length)
        $stream.Flush()

        Start-Sleep -Milliseconds $sleepMs

        $buffer = New-Object Byte[] 4096
        if ($stream.DataAvailable) {
            $bytes = $stream.Read($buffer, 0, $buffer.Length)
            if ($bytes -gt 0) {
                return [System.Text.Encoding]::ASCII.GetString($buffer, 0, $bytes)
            }
        }
    } catch {}
    return $null
}

# ================================
#   SERVICE FINGERPRINTING
# ================================

function Fingerprint-Service {
    param($port, $banner)

    if ($banner) {
        if ($banner -match "IIS") { return "Microsoft IIS Web Server" }
        if ($banner -match "Apache") { return "Apache HTTP Server" }
        if ($banner -match "nginx") { return "Nginx Web Server" }
        if ($banner -match "SSH") { return "SSH Service" }
        if ($banner -match "FTP") { return "FTP Service" }
        if ($banner -match "SMTP") { return "SMTP Mail Server" }
        if ($banner -match "POP3") { return "POP3 Mail Server" }
        if ($banner -match "IMAP") { return "IMAP Mail Server" }
        if ($banner -match "Redis") { return "Redis" }
        if ($banner -match "MySQL") { return "MySQL" }
        if ($banner -match "PostgreSQL") { return "PostgreSQL" }
        if ($banner -match "MongoDB") { return "MongoDB" }
        if ($banner -match "Elasticsearch") { return "Elasticsearch" }
    }

    switch ($port) {
        21   { return "Possible FTP" }
        22   { return "Possible SSH" }
        23   { return "Possible Telnet" }
        25   { return "Possible SMTP" }
        53   { return "Possible DNS" }
        80   { return "Possible HTTP" }
        110  { return "Possible POP3" }
        123  { return "Possible NTP" }
        143  { return "Possible IMAP" }
        161  { return "Possible SNMP (UDP commonly, but sometimes TCP)" }
        389  { return "Possible LDAP" }
        443  { return "Possible HTTPS" }
        445  { return "Possible SMB" }
        502  { return "Possible Modbus/TCP" }
        5060 { return "Possible SIP" }
        5432 { return "Possible PostgreSQL" }
        5900 { return "Possible VNC" }
        6379 { return "Possible Redis" }
        8080 { return "Possible HTTP proxy or alt-HTTP" }
        9200 { return "Possible Elasticsearch" }
        11211 { return "Possible Memcached" }
        27017 { return "Possible MongoDB" }
        3389 { return "Possible RDP" }
        default { return "Unknown service" }
    }
}

# ================================
#   OS FINGERPRINTING
# ================================

function Get-OSFingerprint {
    param($TargetIP)

    try {
        $ping = Test-Connection -Count 1 -Quiet:$false -ComputerName $TargetIP -ErrorAction Stop
        $ttl = $ping.IPv4Address.TTL

        if ($ttl -ge 120 -and $ttl -le 130) { return "Likely Windows (TTL ~128)" }
        if ($ttl -ge 60 -and $ttl -le 70)   { return "Likely Linux/Unix/macOS (TTL ~64)" }
        if ($ttl -ge 240 -and $ttl -le 255) { return "Likely network device/appliance (TTL ~255)" }
        if ($ttl -le 40) { return "Possibly older Windows or network appliance (TTL ~32)" }

        return "Unknown OS (TTL=$ttl)"
    }
    catch {
        return "OS fingerprint unavailable (host may block ICMP)"
    }
}

# ================================
#   SSL / HTTP / SMB HELPERS
# ================================

function Get-SSLInfo {
    param($TargetIP, $Port)

    try {
        $tcp = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, ({ $true }))
        $ssl.AuthenticateAsClient($TargetIP)

        $cert = $ssl.RemoteCertificate
        $cert2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cert)

        return @{
            Subject = $cert2.Subject
            Issuer = $cert2.Issuer
            ValidFrom = $cert2.NotBefore
            ValidTo = $cert2.NotAfter
            SignatureAlgorithm = $cert2.SignatureAlgorithm.FriendlyName
        }
    }
    catch {
        return $null
    }
}

function Get-HTTPHeaders {
    param($TargetIP, $Port)

    try {
        $request = [System.Net.WebRequest]::Create("http://$TargetIP`:$Port/")
        $request.Method = "HEAD"
        $request.Timeout = 1500

        $response = $request.GetResponse()
        return $response.Headers
    }
    catch {
        return $null
    }
}

function Get-SMBInfo {
    param($TargetIP)

    try {
        $session = Get-SmbConnection -ServerName $TargetIP -ErrorAction Stop
        return @{
            Dialect = $session.Dialect
            Shares  = $session.ShareName
        }
    }
    catch {
        return $null
    }
}

# ================================
#   PROTOCOL-SPECIFIC PROBES
# ================================

function Probe-SSH {
    param($TargetIP, $Port)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner -match "SSH") {
            return "SSH detected: $banner"
        }
    } catch {}
    return $null
}

function Probe-Redis {
    param($TargetIP, $Port = 6379)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $resp = Send-DataAndRead -client $client -data "*1`r`n$4`r`nPING`r`n" -sleepMs 200
        $client.Close()
        if ($resp -match "\+PONG") {
            return "Redis detected: $resp"
        }
    } catch {}
    return $null
}

function Probe-MySQL {
    param($TargetIP, $Port = 3306)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner -ne $null -and $banner.Length -gt 0) {
            return "MySQL handshake/banner: $banner"
        }
    } catch {}
    return $null
}

function Probe-PostgreSQL {
    param($TargetIP, $Port = 5432)
    try {
        # minimal startup packet (not fully valid but often triggers identifiable response)
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner -ne $null -and $banner.Length -gt 0) {
            return "PostgreSQL handshake/banner: $banner"
        }
    } catch {}
    return $null
}

function Probe-RDP {
    param($TargetIP, $Port = 3389)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $stream = $client.GetStream()

        # send simple RDP negotiation packet (TPKT header for RDP)
        $data = [byte[]](0x03,0x00,0x00,0x0b,0x06,0xe0,0x00,0x00,0x00,0x00,0x00)
        $stream.Write($data, 0, $data.Length)
        $stream.Flush()

        Start-Sleep -Milliseconds 300

        $buffer = New-Object Byte[] 4096
        $bytes = $stream.Read($buffer, 0, $buffer.Length)
        $client.Close()

        if ($bytes -gt 0) {
            return "RDP likely (received response to RDP negotiation)"
        }
    } catch {}
    return $null
}

function Probe-SNMP {
    param($TargetIP, $Port = 161)
    # SNMP is usually UDP, but some servers may listen on TCP. Here: just a banner attempt.
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "Possible SNMP over TCP response: $banner"
        }
    } catch {}
    return $null
}

function Probe-LDAP {
    param($TargetIP, $Port = 389)
    try {
        # minimal LDAP rootDSE search is complex; we just try to see if LDAP responds
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "LDAP-like response: $banner"
        }
    } catch {}
    return $null
}

function Probe-DNS {
    param($TargetIP, $Port = 53)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "DNS over TCP response: $banner"
        }
    } catch {}
    return $null
}

function Probe-SMTP {
    param($TargetIP, $Port = 25)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        if ($banner -match "SMTP") {
            $resp = Send-DataAndRead -client $client -data "EHLO test.local`r`n"
            $client.Close()
            return "SMTP detected. Banner: $banner`nEHLO response: $resp"
        }
        $client.Close()
    } catch {}
    return $null
}

function Probe-POP3 {
    param($TargetIP, $Port = 110)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        if ($banner -match "\+OK") {
            $resp = Send-DataAndRead -client $client -data "QUIT`r`n"
            $client.Close()
            return "POP3 detected. Banner: $banner"
        }
        $client.Close()
    } catch {}
    return $null
}

function Probe-IMAP {
    param($TargetIP, $Port = 143)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        if ($banner -match "\* OK") {
            $resp = Send-DataAndRead -client $client -data "a001 LOGOUT`r`n"
            $client.Close()
            return "IMAP detected. Banner: $banner"
        }
        $client.Close()
    } catch {}
    return $null
}

function Probe-NTP {
    param($TargetIP, $Port = 123)
    # NTP is UDP; TCP 123 is uncommon. Here we just try banner attempt if TCP.
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "Possible NTP over TCP response: $banner"
        }
    } catch {}
    return $null
}

function Probe-VNC {
    param($TargetIP, $Port = 5900)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner -match "RFB") {
            return "VNC detected: $banner"
        }
    } catch {}
    return $null
}

function Probe-Memcached {
    param($TargetIP, $Port = 11211)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $resp = Send-DataAndRead -client $client -data "version`r`n" -sleepMs 200
        $client.Close()
        if ($resp -match "VERSION") {
            return "Memcached detected: $resp"
        }
    } catch {}
    return $null
}

function Probe-Telnet {
    param($TargetIP, $Port = 23)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "Telnet-like response: $banner"
        }
    } catch {}
    return $null
}

function Probe-SIP {
    param($TargetIP, $Port = 5060)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $resp = Send-DataAndRead -client $client -data "OPTIONS sip:$TargetIP SIP/2.0`r`nVia: SIP/2.0/TCP test;branch=z9hG4bK`r`nFrom: <sip:test@test>;tag=1234`r`nTo: <sip:test@$TargetIP>`r`nCall-ID: 1@test`r`nCSeq: 1 OPTIONS`r`nContent-Length: 0`r`n`r`n" -sleepMs 500
        $client.Close()
        if ($resp -match "SIP/2.0") {
            return "SIP detected: $resp"
        }
    } catch {}
    return $null
}

function Probe-Modbus {
    param($TargetIP, $Port = 502)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        # Simple Modbus request (transaction id=1, protocol=0, length=6, unit id=1, function=0x11)
        $data = [byte[]](0x00,0x01,0x00,0x00,0x00,0x06,0x01,0x11,0x00,0x00,0x00,0x00)
        $stream = $client.GetStream()
        $stream.Write($data,0,$data.Length)
        $stream.Flush()
        Start-Sleep -Milliseconds 200
        $buffer = New-Object Byte[] 4096
        $bytes = $stream.Read($buffer,0,$buffer.Length)
        $client.Close()
        if ($bytes -gt 0) {
            return "Modbus/TCP likely (received valid-length response)"
        }
    } catch {}
    return $null
}

function Probe-Elasticsearch {
    param($TargetIP, $Port = 9200)
    try {
        $request = [System.Net.WebRequest]::Create("http://$TargetIP`:$Port/")
        $request.Method = "GET"
        $request.Timeout = 1500
        $response = $request.GetResponse()
        $reader = New-Object IO.StreamReader($response.GetResponseStream())
        $body = $reader.ReadToEnd()
        if ($body -match "cluster_name" -and $body -match "number") {
            return "Elasticsearch detected: $body"
        }
    } catch {}
    return $null
}

function Probe-MongoDB {
    param($TargetIP, $Port = 27017)
    try {
        $client = New-Object System.Net.Sockets.TcpClient($TargetIP, $Port)
        $banner = Get-Banner -client $client
        $client.Close()
        if ($banner) {
            return "MongoDB-like response: $banner"
        }
    } catch {}
    return $null
}

# ================================
#   PERFORM OS FINGERPRINT FIRST
# ================================

$osGuess = Get-OSFingerprint -TargetIP $TargetIP
Write-Host "`nOS Guess: $osGuess" -ForegroundColor Magenta

# ================================
#   PORT SCAN LOOP
# ================================

foreach ($port in $Ports) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($TargetIP, $port, $null, $null)
        $wait = $async.AsyncWaitHandle.WaitOne(250)

        if ($wait -and $client.Connected) {
            Write-Host "Port $port open" -ForegroundColor Green

            # Banner
            $banner = Get-Banner -client $client
            if ($banner) {
                Write-Host "  Banner: $banner" -ForegroundColor Yellow
            }

            # Service fingerprint
            $service = Fingerprint-Service -port $port -banner $banner
            Write-Host "  Service guess: $service" -ForegroundColor Cyan

            # SSL info
            if ($port -eq 443 -or $port -eq 8443) {
                $ssl = Get-SSLInfo -TargetIP $TargetIP -Port $port
                if ($ssl) {
                    Write-Host "  SSL Certificate:" -ForegroundColor Magenta
                    $ssl.GetEnumerator() | ForEach-Object {
                        Write-Host "    $_"
                    }
                }
            }

            # HTTP headers
            if ($port -eq 80 -or $port -eq 8080 -or $port -eq 443 -or $port -eq 9200) {
                $headers = Get-HTTPHeaders -TargetIP $TargetIP -Port $port
                if ($headers) {
                    Write-Host "  HTTP Headers:" -ForegroundColor DarkCyan
                    foreach ($h in $headers.Keys) {
                        Write-Host "    ${h}: $($headers[$h])"
                    }
                }
            }

            # SMB info
            if ($port -eq 445) {
                $smb = Get-SMBInfo -TargetIP $TargetIP
                if ($smb) {
                    Write-Host "  SMB Info:" -ForegroundColor DarkYellow
                    $smb.GetEnumerator() | ForEach-Object {
                        Write-Host "    $_"
                    }
                }
            }

            # Protocol-specific probes by port
            $probeResult = $null
            switch ($port) {
                (22)    { $probeResult = Probe-SSH        -TargetIP $TargetIP -Port $port }
                (23)    { $probeResult = Probe-Telnet     -TargetIP $TargetIP -Port $port }
                (25)    { $probeResult = Probe-SMTP       -TargetIP $TargetIP -Port $port }
                (53)    { $probeResult = Probe-DNS        -TargetIP $TargetIP -Port $port }
                (80)    { 
					# HTTP covered above; no extra probe here 
				}
                (110)   { $probeResult = Probe-POP3       -TargetIP $TargetIP -Port $port }
                (123)   { $probeResult = Probe-NTP        -TargetIP $TargetIP -Port $port }
                (143)   { $probeResult = Probe-IMAP       -TargetIP $TargetIP -Port $port }
                (161)   { $probeResult = Probe-SNMP       -TargetIP $TargetIP -Port $port }
                (389)   { $probeResult = Probe-LDAP       -TargetIP $TargetIP -Port $port }
                (502)   { $probeResult = Probe-Modbus     -TargetIP $TargetIP -Port $port }
                (5060)  { $probeResult = Probe-SIP        -TargetIP $TargetIP -Port $port }
                (5432)  { $probeResult = Probe-PostgreSQL -TargetIP $TargetIP -Port $port }
                (5900)  { $probeResult = Probe-VNC        -TargetIP $TargetIP -Port $port }
                (6379)  { $probeResult = Probe-Redis      -TargetIP $TargetIP -Port $port }
                (11211) { $probeResult = Probe-Memcached  -TargetIP $TargetIP -Port $port }
                (27017) { $probeResult = Probe-MongoDB    -TargetIP $TargetIP -Port $port }
                (3306)  { $probeResult = Probe-MySQL      -TargetIP $TargetIP -Port $port }
                (3389)  { $probeResult = Probe-RDP        -TargetIP $TargetIP -Port $port }
                (9200)  { $probeResult = Probe-Elasticsearch -TargetIP $TargetIP -Port $port }
                default { }
            }

            if ($probeResult) {
                Write-Host "  Probe: $probeResult" -ForegroundColor DarkGreen
            }

            $client.Close()
        }
    } catch {}
}

Write-Host "`nScan complete."
