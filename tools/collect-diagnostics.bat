@echo off
setlocal
title AvtoSoft DNS Diagnostics
set "AVTOSOFT_DIAG_SELF=%~f0"
powershell.exe -NoLogo -NoProfile -Mta -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; try { $parts=([regex]::new('(?m)^# AVTOSOFT_POWERSHELL\r?$')).Split([IO.File]::ReadAllText($env:AVTOSOFT_DIAG_SELF),2); if($parts.Count -ne 2){throw 'Diagnostic payload not found'}; & ([scriptblock]::Create($parts[1])) } catch { Write-Host ('Diagnostics failed: '+$_.Exception.Message) -ForegroundColor Red; exit 1 }"
set "AVTOSOFT_DIAG_EXIT=%ERRORLEVEL%"
echo.
pause
exit /b %AVTOSOFT_DIAG_EXIT%
# AVTOSOFT_POWERSHELL
param(
    [switch]$SkipMonitoring,
    [ValidateRange(5,180)][int]$MonitorSeconds = 60
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
$scriptDirectory = [IO.Path]::GetDirectoryName($env:AVTOSOFT_DIAG_SELF)
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportName = 'AvtoSoft-Diagnostics-' + $stamp + '-' + $PID
$reportDirectory = Join-Path $scriptDirectory $reportName
try {
    New-Item -ItemType Directory -Path $reportDirectory -ErrorAction Stop | Out-Null
} catch {
    $reportDirectory = Join-Path ([IO.Path]::GetTempPath()) $reportName
    New-Item -ItemType Directory -Path $reportDirectory -ErrorAction Stop | Out-Null
}
$reportFile = Join-Path $reportDirectory 'report.txt'
$timelineFile = Join-Path $reportDirectory 'adapter-timeline.jsonl'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$startTime = Get-Date

function Add-Report([string]$Text) {
    [IO.File]::AppendAllText($reportFile, $Text + [Environment]::NewLine, $utf8)
}

function Section([string]$Name, [scriptblock]$Action) {
    Write-Host ('Collecting: ' + $Name)
    Add-Report ("`r`n===== " + $Name + ' | ' + (Get-Date -Format o) + ' =====')
    try {
        $result = & $Action | Out-String -Width 240
        if ([string]::IsNullOrWhiteSpace($result)) { $result = '(No matching entries.)' }
        Add-Report $result
    } catch {
        Add-Report ('UNAVAILABLE: ' + $_.Exception.Message)
    }
}

function Get-PortOwners {
    $endpoints = @()
    $endpoints += @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Protocol='UDP'; Address=$_.LocalAddress; Port=$_.LocalPort; State=''; PID=$_.OwningProcess }
    })
    $endpoints += @(Get-NetTCPConnection -LocalPort 53 -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Protocol='TCP'; Address=$_.LocalAddress; Port=$_.LocalPort; State=[string]$_.State; PID=$_.OwningProcess }
    })
    $owners = @{}
    foreach ($endpoint in $endpoints) {
        $processId = [int]$endpoint.PID
        if (-not $owners.ContainsKey($processId)) {
            $process = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $processId) -ErrorAction SilentlyContinue
            $services = @(Get-CimInstance Win32_Service -Filter ('ProcessId=' + $processId) -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
            $owners[$processId] = @{ Name=$process.Name; Path=$process.ExecutablePath; Services=($services -join ', ') }
        }
        [pscustomobject]@{
            Protocol=$endpoint.Protocol; Address=$endpoint.Address; Port=$endpoint.Port
            State=$endpoint.State; PID=$processId; Process=$owners[$processId].Name
            Executable=$owners[$processId].Path; Services=$owners[$processId].Services
        }
    }
}

function Get-AddressProbe([bool]$ReuseAddress) {
    $socket = $null
    try {
        $socket = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
        if ($ReuseAddress) {
            $socket.SetSocketOption([Net.Sockets.SocketOptionLevel]::Socket, [Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        }
        # Ephemeral port only: never claim port 53 or send a network packet.
        $socket.Bind((New-Object Net.IPEndPoint([Net.IPAddress]::Parse('192.168.137.1'), 0)))
        return 'OK'
    } catch {
        $cause = $_.Exception
        while ($null -ne $cause.InnerException) { $cause = $cause.InnerException }
        if ($cause -is [Net.Sockets.SocketException]) {
            return ([string]$cause.NativeErrorCode + ' ' + [string]$cause.SocketErrorCode)
        }
        return $cause.Message
    } finally {
        if ($null -ne $socket) { $socket.Dispose() }
    }
}

function Get-AdapterSample {
    $adapters = @(
        foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            try {
                $properties = $adapter.GetIPProperties()
                $addresses = @($properties.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | ForEach-Object {
                    [pscustomobject]@{ Address=$_.Address.ToString(); State=[string]$_.DuplicateAddressDetectionState }
                } | Sort-Object Address)
                [pscustomobject]@{
                    Id=$adapter.Id; Name=$adapter.Name; Description=$adapter.Description
                    Status=[string]$adapter.OperationalStatus; Type=[string]$adapter.NetworkInterfaceType
                    IPv4=$addresses
                }
            } catch {
                [pscustomobject]@{ Id=$adapter.Id; Name=$adapter.Name; Error=$_.Exception.Message }
            }
        }
    )
    [pscustomobject]@{
        BindEphemeral=Get-AddressProbe $false
        BindEphemeralReuseAddress=Get-AddressProbe $true
        UDP53Listeners=@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveUdpListeners() | Where-Object { $_.Port -eq 53 } | ForEach-Object { $_.ToString() } | Sort-Object)
        Adapters=@($adapters | Sort-Object Id)
    }
}

function Network-Snapshot([string]$Label) {
    Section ($Label + ': adapters and drivers') {
        Get-NetAdapter -IncludeHidden | Sort-Object ifIndex | Select-Object Name,InterfaceDescription,ifIndex,Status,MacAddress,LinkSpeed,DriverInformation,DriverFileName,DriverVersion,DriverDate,NdisVersion | Format-List
    }
    Section ($Label + ': IPv4 addresses') {
        Get-NetIPAddress -AddressFamily IPv4 | Sort-Object InterfaceIndex,IPAddress | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength,AddressState,PrefixOrigin,SuffixOrigin | Format-Table -AutoSize
    }
    Section ($Label + ': port 53 owners') { Get-PortOwners | Format-List }
    Section ($Label + ': hotspot state (read only)') {
        $null = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
        $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
        $internetProfile = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
        if ($null -eq $internetProfile) { 'No Internet connection profile.'; return }
        $manager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($internetProfile)
        [pscustomobject]@{
            InternetProfile=$internetProfile.ProfileName
            Connectivity=[string]$internetProfile.GetNetworkConnectivityLevel()
            Capability=[string][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($internetProfile)
            HotspotState=[string]$manager.TetheringOperationalState
            ClientCount=$manager.ClientCount
        } | Format-List
    }
    Section ($Label + ': sharing adapter mapping (read only)') {
        $sharing = New-Object -ComObject HNetCfg.HNetShare
        foreach ($connection in $sharing.EnumEveryConnection()) {
            try {
                $properties = $sharing.NetConnectionProps($connection)
                $configuration = $sharing.INetSharingConfigurationForINetConnection($connection)
                [pscustomobject]@{
                    Name=$properties.Name; Device=$properties.DeviceName; Guid=$properties.Guid
                    Status=$properties.Status; SharingEnabled=$configuration.SharingEnabled
                    SharingType=$(if ($configuration.SharingEnabled) { $configuration.SharingConnectionType } else { $null })
                } | Format-List
            } catch { 'Adapter query failed: ' + $_.Exception.Message }
        }
    }
}

Write-Host 'AvtoSoft DNS diagnostics - read-only network inspection' -ForegroundColor Cyan
Write-Host 'No processes will be stopped and no network settings will be changed.'
Write-Host 'Wi-Fi passwords are not collected. Reports stay on this computer.'
if (-not $isAdmin) {
    Write-Host 'Not running as administrator. Some sections may be unavailable.' -ForegroundColor Yellow
    Write-Host 'For a full report, right-click this BAT and choose Run as administrator.'
}
Add-Report ('AvtoSoft diagnostics v1 | ' + $startTime.ToString('o'))
Add-Report ('Administrator: ' + $isAdmin)
Add-Report 'Expected listener: UDP 192.168.137.1:53; upstream: 8.8.8.8:53'
Add-Report 'Bind probes use port 0 (ephemeral), never port 53. No packets are sent by probes.'
Add-Report 'SharingType: 0=public/upstream, 1=private/hotspot.'

Section 'Windows and PowerShell versions' {
    Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime | Format-List
    $PSVersionTable | Format-Table -AutoSize
}
Section 'Relevant Windows services' {
    Get-CimInstance Win32_Service | Where-Object { $_.Name -in @('SharedAccess','icssvc','WlanSvc','BFE','MpsSvc','Dnscache','WinNat','hns','NlaSvc','netprofm','RemoteAccess','RasMan') } | Select-Object Name,State,StartMode,ProcessId,ExitCode | Format-Table -AutoSize
}
Section 'Running AvtoSoft instances' {
    Get-CimInstance Win32_Process -Filter "Name LIKE 'avtosoft%'" | Select-Object Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath | Format-List
}
Network-Snapshot 'Before reproduction'
Section 'IPv4 interfaces' {
    Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceIndex | Select-Object InterfaceAlias,InterfaceIndex,ConnectionState,Dhcp,InterfaceMetric,NlMtu | Format-Table -AutoSize
}
Section 'IPv4 routes' {
    Get-NetRoute -AddressFamily IPv4 | Sort-Object InterfaceIndex,DestinationPrefix | Select-Object InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric | Format-Table -AutoSize
}
Section 'DNS server addresses' {
    Get-DnsClientServerAddress -AddressFamily IPv4 | Format-List InterfaceAlias,InterfaceIndex,ServerAddresses
}
Section 'Connection profiles' {
    Get-NetConnectionProfile | Select-Object Name,InterfaceAlias,InterfaceIndex,NetworkCategory,IPv4Connectivity | Format-List
}
Section 'Wi-Fi driver capabilities' { & netsh.exe wlan show drivers; 'Exit code: ' + $LASTEXITCODE }
Section 'Wi-Fi interfaces' { & netsh.exe wlan show interfaces; 'Exit code: ' + $LASTEXITCODE }
Section 'Wireless system capabilities' { & netsh.exe wlan show wirelesscapabilities; 'Exit code: ' + $LASTEXITCODE }
Section 'Excluded UDP port ranges' { & netsh.exe interface ipv4 show excludedportrange protocol=udp; 'Exit code: ' + $LASTEXITCODE }
Section 'Firewall profiles' {
    Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize
}
Section 'AvtoSoft and Internet Sharing firewall rules' {
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Name -match '^(SharedAccess|Ics|CoreNet-DNS)' -or $_.DisplayName -like '*AvtoSoft*' } | Select-Object -First 40)
    foreach ($rule in $rules) {
        $rule | Select-Object Name,DisplayName,Enabled,Direction,Action,Profile,PolicyStoreSourceType | Format-List
        $rule | Get-NetFirewallPortFilter | Select-Object Protocol,LocalPort,RemotePort | Format-List
        $rule | Get-NetFirewallAddressFilter | Select-Object LocalAddress,RemoteAddress | Format-List
        $rule | Get-NetFirewallApplicationFilter | Select-Object Program | Format-List
    }
}

if (-not $SkipMonitoring) {
    Write-Host ''
    Write-Host ('NOW switch to AvtoSoft and click DNS. Capturing adapter changes for ' + $MonitorSeconds + ' seconds.') -ForegroundColor Green
    Write-Host 'When the failure appears, return here and press Enter, or wait for capture to finish.'
    $deadline = (Get-Date).AddSeconds($MonitorSeconds)
    $lastSample = ''
    $lastWritten = [datetime]::MinValue
    while ((Get-Date) -lt $deadline) {
        try {
            $sample = Get-AdapterSample
            $serialized = $sample | ConvertTo-Json -Depth 8 -Compress
            if ($serialized -ne $lastSample -or ((Get-Date) - $lastWritten).TotalSeconds -ge 5) {
                $record = [ordered]@{ Time=(Get-Date -Format o); Sample=$sample }
                [IO.File]::AppendAllText($timelineFile, ($record | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine, $utf8)
                $lastSample = $serialized
                $lastWritten = Get-Date
            }
        } catch { Add-Report ('Monitor sample unavailable: ' + $_.Exception.Message) }
        try {
            if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq [ConsoleKey]::Enter) { break }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
}

Network-Snapshot 'After reproduction'
Section 'AvtoSoft recovery journal' {
    $journal = Join-Path $env:ProgramData 'AvtoSoftDNS/session.json'
    if (Test-Path -LiteralPath $journal) { Get-Content -LiteralPath $journal -Raw -Encoding UTF8 } else { 'No pending recovery journal.' }
}
Section 'Recent WLAN events' {
    Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; StartTime=$startTime.AddMinutes(-30)} -MaxEvents 40 -ErrorAction Stop | Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List
}
Section 'Recent network and sharing system errors' {
    Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$startTime.AddMinutes(-30); Level=@(2,3)} -MaxEvents 200 -ErrorAction Stop | Where-Object { $_.ProviderName -match 'TCPIP|SharedAccess|WinNat|HNS|WLAN|NDIS' -or ($_.ProviderName -eq 'Service Control Manager' -and $_.Message -match 'SharedAccess|icssvc|WlanSvc|WinNat|hns|Internet Connection Sharing') } | Select-Object -First 40 TimeCreated,ProviderName,Id,Message | Format-List
}
Section 'Application debug log (last 2000 lines per file)' {
    $candidates = @((Join-Path $scriptDirectory 'dns_relay.log'))
    foreach ($process in @(Get-CimInstance Win32_Process -Filter "Name LIKE 'avtosoft%'" -ErrorAction SilentlyContinue)) {
        if ($process.ExecutablePath) { $candidates += Join-Path ([IO.Path]::GetDirectoryName($process.ExecutablePath)) 'dns_relay.log' }
    }
    foreach ($path in @($candidates | Select-Object -Unique)) {
        if (Test-Path -LiteralPath $path) {
            'Log: ' + $path
            Get-Content -LiteralPath $path -Tail 2000 -Encoding UTF8
        } else { 'No debug log at: ' + $path }
    }
}
Add-Report ('Completed: ' + (Get-Date -Format o))
$zipPath = $reportDirectory + '.zip'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($reportDirectory, $zipPath)
    Write-Host ''
    Write-Host 'DONE. Send this ZIP back to AvtoSoft:' -ForegroundColor Green
    Write-Host $zipPath
} catch {
    Write-Host ('Could not create ZIP: ' + $_.Exception.Message) -ForegroundColor Yellow
    Write-Host ('Send the files from: ' + $reportDirectory)
}
