$ServerUrl = "https://192.168.50.59:8080/api/monitor"
$ApiToken = "supercooletoken"
$IntervalSeconds = 30
$LogFile = Join-Path $PSScriptRoot "windows_agent.log"

function Write-AgentLog([string]$Message) {
    $line = "$(Get-Date -Format o) $Message"
    Add-Content -Path $LogFile -Value $line
    Write-Host $line
}

function New-SignedHeaders([byte[]]$BodyBytes) {
    $timestamp = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $nonceBytes = New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($nonceBytes)
    $nonce = ([BitConverter]::ToString($nonceBytes)).Replace("-", "").ToLower()
    $prefix = [Text.Encoding]::UTF8.GetBytes("$timestamp.$nonce.")
    $message = New-Object byte[] ($prefix.Length + $BodyBytes.Length)
    [Buffer]::BlockCopy($prefix, 0, $message, 0, $prefix.Length)
    [Buffer]::BlockCopy($BodyBytes, 0, $message, $prefix.Length, $BodyBytes.Length)
    $hmac = New-Object Security.Cryptography.HMACSHA256([Text.Encoding]::UTF8.GetBytes($ApiToken))
    $signature = ([BitConverter]::ToString($hmac.ComputeHash($message))).Replace("-", "").ToLower()
    return @{
        "X-Monitor-Token" = $ApiToken
        "X-Monitor-Timestamp" = $timestamp
        "X-Monitor-Nonce" = $nonce
        "X-Monitor-Signature" = $signature
    }
}

Write-AgentLog "Windows-agent gestart; server=$ServerUrl"
while ($true) {
    try {
        $osInfo = Get-CimInstance Win32_OperatingSystem
        $cpuInfo = Get-CimInstance Win32_Processor
        $cpu = ($cpuInfo | Measure-Object -Property LoadPercentage -Average).Average
        $totalMemoryKb = [double]$osInfo.TotalVisibleMemorySize
        $freeMemoryKb = [double]$osInfo.FreePhysicalMemory
        $memoryUsedKb = $totalMemoryKb - $freeMemoryKb
        $memoryPercent = if ($totalMemoryKb -gt 0) { ($memoryUsedKb / $totalMemoryKb) * 100 } else { 0 }
        $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
        $diskPercent = if ([double]$disk.Size -gt 0) { (($disk.Size - [double]$disk.FreeSpace) / [double]$disk.Size) * 100 } else { 0 }
        $networkStats = Get-NetAdapterStatistics -ErrorAction SilentlyContinue
        $sentBytes = ($networkStats | Measure-Object -Property SentBytes -Sum).Sum
        $receivedBytes = ($networkStats | Measure-Object -Property ReceivedBytes -Sum).Sum
        $processCount = (Get-Process).Count
        $uptimeSpan = (Get-Date) - $osInfo.LastBootUpTime
        $payload = @{
            hostname = $env:COMPUTERNAME; os = "Windows $($osInfo.Caption)"
            cpu_percent = [math]::Round([double]$cpu, 2); cpu_count = [int]$env:NUMBER_OF_PROCESSORS
            memory_percent = [math]::Round($memoryPercent, 2); memory_total_mb = [math]::Round($totalMemoryKb / 1024, 2)
            memory_used_mb = [math]::Round($memoryUsedKb / 1024, 2); disk_percent = [math]::Round($diskPercent, 2)
            disk_total_gb = [math]::Round([double]$disk.Size / 1GB, 2)
            disk_used_gb = [math]::Round(([double]$disk.Size - [double]$disk.FreeSpace) / 1GB, 2)
            disk_free_gb = [math]::Round([double]$disk.FreeSpace / 1GB, 2)
            network_sent_mb = [math]::Round([double]$sentBytes / 1MB, 2)
            network_received_mb = [math]::Round([double]$receivedBytes / 1MB, 2)
            process_count = $processCount
            uptime = "$([int]$uptimeSpan.TotalDays)d $($uptimeSpan.Hours)u $($uptimeSpan.Minutes)m"
            timestamp = [DateTime]::UtcNow.ToString("o")
        }
        $json = $payload | ConvertTo-Json -Compress
        $bodyBytes = [Text.Encoding]::UTF8.GetBytes($json)
        $headers = New-SignedHeaders $bodyBytes
        Invoke-RestMethod -Uri $ServerUrl -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes -TimeoutSec 15 | Out-Null
        Write-AgentLog "Meting verzonden: CPU=$cpu% geheugen=$memoryPercent% schijf=$diskPercent%"
    }
    catch {
        Write-AgentLog "FOUT: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $IntervalSeconds
}
