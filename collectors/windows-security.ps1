<# Continuous, local-only Security log forwarder. Run on an authorized lab host.
   Requires permission to read Security, and a CyberSentinel SOC analyst account.
   Credentials/tokens stay in this process; the checkpoint contains no secrets. #>
[CmdletBinding()]
param(
    [uri]$ApiUrl = 'http://127.0.0.1:8000',
    [string]$StatePath = (Join-Path $PSScriptRoot '../data/windows-collector.json'),
    [ValidateRange(1, 60)][int]$PollSeconds = 5,
    [ValidateRange(1, 100)][int]$BatchSize = 100,
    [ValidateRange(0, 1440)][int]$LookbackMinutes = 0,
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
if ($ApiUrl.Scheme -ne 'https' -and -not $ApiUrl.IsLoopback) {
    throw 'Use HTTPS for a remote API. HTTP is permitted only on loopback.'
}
$endpoint = $ApiUrl.AbsoluteUri.TrimEnd('/')
$stateFile = [IO.Path]::GetFullPath($StatePath)
$stateDirectory = Split-Path $stateFile -Parent
[IO.Directory]::CreateDirectory($stateDirectory) | Out-Null
# Prevent two local processes from sharing a checkpoint.
$lock = [IO.File]::Open("$stateFile.lock", 'OpenOrCreate', 'ReadWrite', 'None')
$credential = $null
$sessionToken = $null
$sessionUntil = [datetime]::MinValue

function Save-Checkpoint($checkpoint) {
    $temporary = "$stateFile.tmp"
    [IO.File]::WriteAllText($temporary, ($checkpoint | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $stateFile -Force
}

function Send-Batch($payload) {
    if (-not $script:credential) { $script:credential = Get-Credential -Message 'CyberSentinel SOC analyst account' }
    if (-not $script:sessionToken -or [datetime]::UtcNow -ge $script:sessionUntil) {
        $login = @{username=$script:credential.UserName; password=$script:credential.GetNetworkCredential().Password} | ConvertTo-Json -Compress
        try {
            $auth = Invoke-RestMethod -Uri "$endpoint/api/auth/login" -Method Post -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($login)) -TimeoutSec 30
            $script:sessionToken = $auth.access_token
            $script:sessionUntil = [datetime]::UtcNow.AddSeconds($auth.expires_in - 60)
        } finally { $login = $null }
    }
    try {
        Invoke-RestMethod -Uri "$endpoint/api/collection/windows" -Method Post -Headers @{Authorization="Bearer $script:sessionToken"} -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($payload)) -TimeoutSec 30
    } catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 401) {
            $script:sessionToken = $null
        }
        throw
    }
}

try {
    $latest = Get-WinEvent -LogName Security -MaxEvents 1
    $identity = "$env:COMPUTERNAME/Security"
    if (Test-Path -LiteralPath $stateFile) {
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        if ($state.source -ne $identity) { throw 'Checkpoint belongs to another host/channel. Choose a separate StatePath.' }
    } else {
        $cursor = [long]$latest.RecordId
        if ($LookbackMinutes -gt 0) { $cursor = 0 }
        $state = [pscustomobject]@{source=$identity; stream_id=[guid]::NewGuid().ToString(); record_id=$cursor; start_utc=[datetime]::UtcNow.AddMinutes(-$LookbackMinutes).ToString('o')}
        Save-Checkpoint $state
    }
    do {
        try {
            $latest = Get-WinEvent -LogName Security -MaxEvents 1
            if ([long]$latest.RecordId -lt [long]$state.record_id) {
                Write-Warning 'Security record IDs reset. Starting a new stream; retained records will be read.'
                $state.stream_id = [guid]::NewGuid().ToString()
                $state.record_id = 0
                $state.start_utc = '1970-01-01T00:00:00.0000000Z'
                Save-Checkpoint $state
            }
            $cursor = [long]$state.record_id
            $since = [datetime]::Parse($state.start_utc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            $query = "*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=4720 or EventID=4698 or EventID=1102) and EventRecordID > $cursor and TimeCreated[@SystemTime >= '$since']]]"
            $queryErrors = @()
            $records = @(Get-WinEvent -LogName Security -FilterXPath $query -Oldest -MaxEvents $BatchSize -ErrorAction SilentlyContinue -ErrorVariable queryErrors)
            foreach ($queryError in $queryErrors) {
                if ($queryError.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw $queryError }
            }
            if ($records.Count -gt 0) {
                $events = @($records | ForEach-Object {
                    [xml]$xml = $_.ToXml()
                    $fields = @{}
                    foreach ($item in $xml.Event.EventData.Data) {
                        if ($item.Name) { $fields[[string]$item.Name] = [string]$item.'#text' }
                    }
                    # 1102 uses UserData instead of EventData on some Windows versions.
                    if ($xml.Event.UserData) {
                        foreach ($item in $xml.Event.UserData.ChildNodes.ChildNodes) {
                            if ($item.LocalName) { $fields[[string]$item.LocalName] = [string]$item.InnerText }
                        }
                    }
                    @{event_id=[int]$_.Id; record_id=[long]$_.RecordId; timestamp=$_.TimeCreated.ToUniversalTime().ToString('o'); host=$_.MachineName; data=$fields}
                })
                $payload = @{stream_id=$state.stream_id; events=$events} | ConvertTo-Json -Depth 8 -Compress
                $result = Send-Batch $payload
                if (($result.accepted + $result.duplicates) -ne $events.Count) { throw 'Unexpected acknowledgement; checkpoint retained.' }
                $state.record_id = [long]$records[-1].RecordId
                Save-Checkpoint $state
                Write-Host ("Acknowledged {0} events ({1} new); cursor {2}" -f $events.Count, $result.accepted, $state.record_id)
            }
        } catch {
            # Keep cursor unchanged: a network timeout can safely replay the same records.
            Write-Warning ('Collection failed; checkpoint retained. ' + $_.Exception.Message)
            if ($Once) { throw }
        }
        if (-not $Once) { Start-Sleep -Seconds $PollSeconds }
    } while (-not $Once)
} finally {
    $sessionToken = $null
    $credential = $null
    $lock.Dispose()
}
