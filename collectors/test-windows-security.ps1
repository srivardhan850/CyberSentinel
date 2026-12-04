<# Deterministic collector checks using mocked event and HTTP sources. No live log access. #>
$ErrorActionPreference = 'Stop'
$testDirectory = Join-Path $PSScriptRoot ("../data/collector-test-" + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($testDirectory) | Out-Null
$testState = Join-Path $testDirectory 'checkpoint.json'
$global:CyberSentinelTestFailTransport = $true
$global:CyberSentinelTestSentEvents = @()
$global:CyberSentinelTestReadBatch = $true

function Get-Credential {
    param($Message)
    [pscredential]::new('lab-analyst', (ConvertTo-SecureString 'test-only-password' -AsPlainText -Force))
}
function Get-WinEvent {
    [CmdletBinding()]
    param($LogName, $MaxEvents, $FilterXPath, [switch]$Oldest)
    if (-not $FilterXPath) { return [pscustomobject]@{RecordId=10; TimeCreated=[datetime]'2026-01-01T10:00:00Z'} }
    if (-not $global:CyberSentinelTestReadBatch) { return }
    $entry = [pscustomobject]@{Id=4625; RecordId=11; TimeCreated=[datetime]'2026-01-01T10:00:01Z'; MachineName='lab-host'}
    $entry | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData><Data Name="IpAddress">192.0.2.1</Data><Data Name="TargetUserName">student</Data></EventData></Event>'
    }
    $clear = [pscustomobject]@{Id=1102; RecordId=12; TimeCreated=[datetime]'2026-01-01T10:00:02Z'; MachineName='lab-host'}
    $clear | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>student</SubjectUserName></LogFileCleared></UserData></Event>'
    }
    return $entry, $clear
}
function Invoke-RestMethod {
    param($Uri,$Method,$ContentType,$Body,$Headers,$TimeoutSec)
    if ($Uri -like '*/auth/login') { return @{access_token='test-token';expires_in=28800} }
    if ($global:CyberSentinelTestFailTransport) { throw 'simulated network interruption' }
    $payload = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
    $global:CyberSentinelTestSentEvents = @($payload.events)
    return @{accepted=$global:CyberSentinelTestSentEvents.Count;duplicates=0}
}
try {
    $failed = $false
    try { & (Join-Path $PSScriptRoot 'windows-security.ps1') -StatePath $testState -Once } catch { $failed = $true }
    if (-not $failed) { throw 'Expected transport failure.' }
    $checkpoint = Get-Content -LiteralPath $testState -Raw | ConvertFrom-Json
    if ($checkpoint.record_id -ne 10) { throw 'Checkpoint advanced before acknowledgement.' }
    $originalStream = $checkpoint.stream_id
    $global:CyberSentinelTestFailTransport = $false
    & (Join-Path $PSScriptRoot 'windows-security.ps1') -StatePath $testState -Once
    $checkpoint = Get-Content -LiteralPath $testState -Raw | ConvertFrom-Json
    if ($checkpoint.record_id -ne 12 -or $checkpoint.stream_id -ne $originalStream) { throw 'Retry did not preserve stream and acknowledge cursor.' }
    if ($global:CyberSentinelTestSentEvents.Count -ne 2 -or $global:CyberSentinelTestSentEvents[0].data.IpAddress -ne '192.0.2.1') { throw 'EventData normalization failed.' }
    if ($global:CyberSentinelTestSentEvents[1].data.SubjectUserName -ne 'student') { throw 'UserData normalization failed.' }
    $global:CyberSentinelTestReadBatch = $false
    & (Join-Path $PSScriptRoot 'windows-security.ps1') -StatePath $testState -Once
    if ((Get-Content -LiteralPath $testState -Raw | ConvertFrom-Json).record_id -ne 0) { throw 'Record ID reset was not handled.' }
    Write-Host 'PASS: failed-send checkpoint, replay acknowledgement, EventData, UserData, record reset.'
} finally {
    # Remove only the explicitly named files in this test's generated directory.
    foreach ($filename in @('checkpoint.json','checkpoint.json.lock','checkpoint.json.tmp')) {
        $file = Join-Path $testDirectory $filename
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    Remove-Item -LiteralPath $testDirectory
}
