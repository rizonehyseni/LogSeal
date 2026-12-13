[CmdletBinding()]
param(
  [string]$Endpoint = "http://127.0.0.1:3000/api/ingest?source=windows-security",
  [string]$Token = $env:INGEST_TOKEN,
  [string]$SpoolDirectory = (Join-Path $env:ProgramData "LogSeal\forwarder"),
  [ValidateRange(1, 500)][int]$BatchSize = 100,
  [ValidateRange(1, 60)][int]$PollSeconds = 3,
  [ValidateRange(1, 1440)][int]$LookbackMinutes = 10
)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this forwarder from PowerShell opened with 'Run as administrator' to read the Security log."
}

$null = New-Item -ItemType Directory -Path $SpoolDirectory -Force
$queuePath = Join-Path $SpoolDirectory "pending.jsonl"
$cursorPath = Join-Path $SpoolDirectory "cursor.txt"
$rejectedPath = Join-Path $SpoolDirectory "rejected.jsonl"
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Add-DurableJsonLine([string]$Path, [object]$Value) {
  $json = ConvertTo-Json -InputObject $Value -Depth 8 -Compress
  $bytes = $utf8.GetBytes($json + "`n")
  $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
  try {
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
  } finally {
    $stream.Dispose()
  }
}

function Write-Queue([object[]]$Items) {
  $tempPath = "$queuePath.tmp"
  $stream = [System.IO.File]::Open($tempPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  try {
    foreach ($item in $Items) {
      $json = ConvertTo-Json -InputObject $item -Depth 8 -Compress
      $bytes = $utf8.GetBytes($json + "`n")
      $stream.Write($bytes, 0, $bytes.Length)
    }
    $stream.Flush($true)
  } finally {
    $stream.Dispose()
  }
  if ([System.IO.File]::Exists($queuePath)) {
    $backupPath = "$queuePath.bak"
    if ([System.IO.File]::Exists($backupPath)) { [System.IO.File]::Delete($backupPath) }
    [System.IO.File]::Replace($tempPath, $queuePath, $backupPath)
    if ([System.IO.File]::Exists($backupPath)) { [System.IO.File]::Delete($backupPath) }
  } else {
    [System.IO.File]::Move($tempPath, $queuePath)
  }
}

function Read-Queue {
  $items = New-Object 'System.Collections.Generic.List[object]'
  if (-not [System.IO.File]::Exists($queuePath)) { return $items.ToArray() }
  foreach ($line in [System.IO.File]::ReadAllLines($queuePath, $utf8)) {
    if (-not [string]::IsNullOrWhiteSpace($line)) {
      $items.Add((ConvertFrom-Json -InputObject $line))
    }
  }
  return $items.ToArray()
}

function Read-EventFields($EventRecord) {
  [xml]$xml = $EventRecord.ToXml()
  $fields = @{}
  foreach ($item in $xml.Event.EventData.Data) {
    if ($item.Name) { $fields[[string]$item.Name] = [string]$item.InnerText }
  }
  return $fields
}

function Get-HostIPv4 {
  try {
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred -ErrorAction Stop |
      Where-Object { $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*" } |
      Sort-Object InterfaceIndex)
    if ($addresses.Count) { return [string]$addresses[0].IPAddress }
  } catch {
    Write-Warning "Could not read a local IPv4 address; using loopback for local Windows events. $($_.Exception.Message)"
  }
  return "127.0.0.1"
}

function Get-CurrentQueueLength {
  if (-not [System.IO.File]::Exists($queuePath)) { return 0 }
  return @([System.IO.File]::ReadAllLines($queuePath, $utf8) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count
}

if (-not [System.IO.File]::Exists($cursorPath)) {
  $start = (Get-Date).AddMinutes(-$LookbackMinutes)
  $seed = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624, 4625; StartTime = $start } -ErrorAction SilentlyContinue)
  if ($seed.Count) {
    $cursor = [long](($seed | Measure-Object -Property RecordId -Minimum).Minimum) - 1
    Write-Host "Starting with login events from the last $LookbackMinutes minutes. Older events are not replayed."
  } else {
    $latest = Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction Stop
    $cursor = [long]$latest.RecordId
    Write-Host "No recent 4624/4625 events found. Waiting for new login events."
  }
  [System.IO.File]::WriteAllText($cursorPath, [string]$cursor, $utf8)
} else {
  $cursor = [long][System.IO.File]::ReadAllText($cursorPath, $utf8).Trim()
}

$headers = @{}
if (-not [string]::IsNullOrWhiteSpace($Token)) { $headers.Authorization = "Bearer $Token" }
$parsedEndpoint = [Uri]$Endpoint
if (-not $parsedEndpoint.IsAbsoluteUri -or @("http", "https") -notcontains $parsedEndpoint.Scheme) {
  throw "Invalid endpoint '$Endpoint'. Use a URL beginning with http:// or https:// (no backslash before ://)."
}
$origin = "{0}://{1}:{2}" -f $parsedEndpoint.Scheme, $parsedEndpoint.Host, $parsedEndpoint.Port
try {
  $sourceHealth = Invoke-RestMethod -Uri "$origin/api/sources" -Method Get -ErrorAction Stop
  if ($null -eq $sourceHealth.PSObject.Properties["sources"]) {
    Write-Warning "The server at $origin responded, but does not look like a LogSeal server. Events will remain queued."
  } else {
    Write-Host "Connected to LogSeal at $origin."
  }
} catch {
  Write-Warning "Cannot check LogSeal at $origin yet. Events will be queued and delivery will retry. $($_.Exception.Message)"
}
$retryDelay = 1
$nextRetry = [DateTime]::MinValue
$hostIPv4 = Get-HostIPv4
Write-Host "Forwarding Windows Security login events to $Endpoint. Spool: $SpoolDirectory. Press Ctrl+C to stop."

while ($true) {
  try {
    $latest = Get-WinEvent -LogName "Security" -MaxEvents 1 -ErrorAction Stop
    if ([long]$latest.RecordId -lt $cursor) {
      Write-Warning "The Security log was cleared or reset. Resuming from its current beginning; events cleared from Windows cannot be recovered."
      $cursor = 0
      [System.IO.File]::WriteAllText($cursorPath, "0", $utf8)
    }

    $query = "*[System[(EventID=4624 or EventID=4625) and EventRecordID > $cursor]]"
    $newEvents = @(Get-WinEvent -LogName "Security" -FilterXPath $query -ErrorAction SilentlyContinue | Sort-Object RecordId)
    if ($newEvents.Count) {
      foreach ($eventRecord in $newEvents) {
        $fields = Read-EventFields $eventRecord
        $username = $fields["TargetUserName"]
        $ip = $null
        foreach ($ipField in @("IpAddress", "SourceNetworkAddress", "ClientAddress", "CallerIpAddress")) {
          if ($fields[$ipField] -and $fields[$ipField] -ne "-") { $ip = $fields[$ipField]; break }
        }
        $ipSource = "event"
        if (-not $ip) { $ip = $hostIPv4; $ipSource = "host" }
        $payload = @{
          event_type = [string]$eventRecord.Id
          username   = $username
          source_ip  = $ip
          ip_source  = $ipSource
          timestamp  = $eventRecord.TimeCreated.ToUniversalTime().ToString("o")
          event_id   = [string]$eventRecord.RecordId
          detail     = if ($ipSource -eq "host") { "Windows Security event $($eventRecord.Id); remote IP unavailable, host IP used" } else { "Windows Security event $($eventRecord.Id)" }
        }
        Add-DurableJsonLine -Path $queuePath -Value $payload
        $cursor = [long]$eventRecord.RecordId
      }
      [System.IO.File]::WriteAllText($cursorPath, [string]$cursor, $utf8)
      Write-Host "Queued $($newEvents.Count) new login event(s); $((Get-CurrentQueueLength)) waiting for delivery."
    }
  } catch {
    Write-Warning "Could not read or queue Windows Security events: $($_.Exception.Message)"
  }

  $queue = @(Read-Queue)
  if ($queue.Count -and [DateTime]::UtcNow -ge $nextRetry) {
    $batch = @($queue | Select-Object -First $BatchSize)
    $body = ConvertTo-Json -InputObject @{ events = $batch } -Depth 8 -Compress
    $response = $null
    $httpBody = ""
    try {
      $request = @{ Uri = $Endpoint; Method = "Post"; ContentType = "application/json"; Headers = $headers; Body = $body; ErrorAction = "Stop" }
      $response = Invoke-RestMethod @request
    } catch {
      $httpResponse = $_.Exception.Response
      if ($httpResponse -and $httpResponse.GetResponseStream()) {
        $reader = New-Object System.IO.StreamReader($httpResponse.GetResponseStream())
        try {
          $httpBody = $reader.ReadToEnd()
          try { $response = ConvertFrom-Json -InputObject $httpBody -ErrorAction Stop } catch { $response = $null }
        } finally { $reader.Dispose() }
      }
      if (-not $response -or $null -eq $response.rejected) {
        $serverDetail = if ($httpBody) { " Server response: $($httpBody.Substring(0, [Math]::Min(400, $httpBody.Length)))" } else { "" }
        Write-Warning "LogSeal delivery failed; keeping the queue and retrying in $retryDelay s. $($_.Exception.Message)$serverDetail"
        $nextRetry = [DateTime]::UtcNow.AddSeconds($retryDelay)
        $retryDelay = [Math]::Min(60, $retryDelay * 2)
        Start-Sleep -Seconds $PollSeconds
        continue
      }
    }

    foreach ($rejection in @($response.rejected)) {
      if ($null -ne $rejection.index -and $rejection.index -lt $batch.Count) {
        Add-DurableJsonLine -Path $rejectedPath -Value @{ rejectedAt = [DateTime]::UtcNow.ToString("o"); reason = $rejection.error; event = $batch[$rejection.index] }
      }
    }
    $remaining = @($queue | Select-Object -Skip $batch.Count)
    try {
      Write-Queue -Items $remaining
    } catch {
      Write-Warning "LogSeal responded, but the local queue could not be updated. The events remain queued and safe to retry: $($_.Exception.Message)"
      Start-Sleep -Seconds $PollSeconds
      continue
    }
    $retryDelay = 1
    $nextRetry = [DateTime]::MinValue
    Write-Host "Delivered $($batch.Count - $(@($response.rejected).Count)) event(s); $($remaining.Count) remain queued."
  }

  Start-Sleep -Seconds $PollSeconds
}
