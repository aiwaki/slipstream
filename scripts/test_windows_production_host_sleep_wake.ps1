# Exercise the actual validators with synthetic System records. Never execute
# the elevated entry point, read the host's event log or control any service.
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$path = Join-Path $PSScriptRoot "qualify_windows_production_host_reboot.ps1"
$contract = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../contracts/windows-production-host-sleep-wake-v1.json") -Raw | ConvertFrom-Json
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw $parseErrors[0] }
foreach ($name in @("Get-SystemLogWatermark", "Get-SleepWakeEvidence", "Read-PreparedTransaction", "Assert-Equal", "Assert-PathEqual")) {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    Set-Item -Path "function:$name" -Value $definition.Body.GetScriptBlock()
}

function Get-WinEvent {
    param([string]$LogName, [string]$FilterXPath, [switch]$Oldest, [int]$MaxEvents)
    if ($LogName -ne "System") { throw "Unexpected event log." }
    if ($MaxEvents -eq 1) { return $sample.records[0] }
    if ($MaxEvents -ne 4 -or -not $Oldest -or $FilterXPath -notlike "*EventRecordID > 100*") {
        throw "Expected a bounded, ordered query after the watermark."
    }
    return $sample.records
}

function New-Sample {
    $start = [datetime]::UtcNow.AddHours(-1)
    $records = @(foreach ($offset in 0..2) {
        [pscustomobject]@{
            RecordId = 100 + $offset * 10
            TimeCreated = $start.AddMinutes($offset + 3)
            ProviderName = "Microsoft-Windows-Kernel-Power"
            Id = @(1, 42, 107)[$offset]
            EffectiveState = 4
        }
    })
    $records[1] | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
        return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='EffectiveState'>$($this.EffectiveState)</Data></EventData></Event>"
    }
    $sample = @{
        records = $records
        arguments = @{
            CurrentBootIdentity = $start.ToString("o")
            ProcessId = 78
            ProcessCreatedAt = $start.AddMinutes(1).ToString("o")
        }
    }
    $sample.arguments.Transaction = @{
        before_boot_identity = $sample.arguments.CurrentBootIdentity
        before_process_id = 78
        before_process_created_at = $sample.arguments.ProcessCreatedAt
        prepared_at = $start.AddSeconds(210).ToString("o")
        system_log_watermark = Get-SystemLogWatermark
    } | ConvertTo-Json -Depth 4 | ConvertFrom-Json
    return $sample
}

function Assert-Rejected([string]$Label, [scriptblock]$Change) {
    $sample = New-Sample
    & $Change $sample
    $arguments = $sample.arguments
    try { Get-SleepWakeEvidence @arguments | Out-Null }
    catch { return }
    throw "Unexpectedly accepted $Label."
}

$sample = New-Sample
$arguments = $sample.arguments
$proof = Get-SleepWakeEvidence @arguments
if ($proof.mode -ne "S3" -or $proof.entry.record_id -ne 110 -or $proof.resume.record_id -ne 120 -or
    $proof.provider -ne $contract.evidence.provider -or $proof.entry.id -ne $contract.evidence.classic.entry -or
    $proof.resume.id -ne $contract.evidence.classic.resume) {
    throw "Failed S3 evidence."
}
foreach ($state in $contract.evidence.classic.effective_states) {
    $sample.records[1].EffectiveState = $state
    if ((Get-SleepWakeEvidence @arguments).mode -ne "S$($state - 1)") {
        throw "Incorrect power state projection."
    }
}
$sample.records[1].Id = $contract.evidence.modern_standby.entry
$sample.records[2].Id = $contract.evidence.modern_standby.resume
if ((Get-SleepWakeEvidence @arguments).mode -ne "modern_standby") { throw "Failed Modern Standby evidence." }

Assert-Rejected "reboot" { $args[0].arguments.CurrentBootIdentity = [datetime]::UtcNow.ToString("o") }
Assert-Rejected "service restart" { $args[0].arguments.ProcessId = 79 }
Assert-Rejected "PID reuse" { $args[0].arguments.ProcessCreatedAt = [datetime]::UtcNow.ToString("o") }
Assert-Rejected "VM pause" { $args[0].records = @($args[0].records[0]) }
Assert-Rejected "missing resume" { $args[0].records = $args[0].records[0..1] }
Assert-Rejected "extra transition" { $args[0].records += $args[0].records[1] }
Assert-Rejected "replaced log" { $args[0].records[0].TimeCreated = [datetime]::UtcNow }
Assert-Rejected "expired watermark" { $args[0].records[0].RecordId = 99 }
Assert-Rejected "wrong provider" { $args[0].records[1].ProviderName = "Other" }
Assert-Rejected "replayed sleep" { $args[0].records[1].RecordId = 100 }
Assert-Rejected "early sleep" { $args[0].records[1].TimeCreated = $args[0].records[0].TimeCreated }
Assert-Rejected "reversed order" { $args[0].records[2].RecordId = 109 }
Assert-Rejected "future wake" { $args[0].records[2].TimeCreated = [datetime]::UtcNow.AddHours(1) }
Assert-Rejected "hibernate" { $args[0].records[1].EffectiveState = 5 }
Assert-Rejected "mismatched event types" { $args[0].records[2].Id = 507 }

# Scenario binding must precede rollback even if a stale transaction appears
# inside a legitimate state directory.
$ContractName = $contract.contract
$ServiceName = $contract.service_name
$SentinelPath = Join-Path $PSScriptRoot "test.sentinel"
$TransactionPath = Join-Path $PSScriptRoot "test.transaction"
$fixture = @{
    schema_version = 1
    contract = $ContractName
    phase = "prepared"
    identity = @{ service_name = $ServiceName }
    independent_sentinel = @{ path = $SentinelPath }
}
function Read-BoundedJson([string]$Path) {
    if ($Path -ne $TransactionPath) { throw "Unexpected transaction path." }
    return $fixture
}
Read-PreparedTransaction | Out-Null
$fixture.contract = "slipstream.windows_production_host_physical_reboot"
$rejected = $false
try { Read-PreparedTransaction | Out-Null }
catch { $rejected = $_.Exception.Message -eq "transaction contract mismatch." }
if (-not $rejected) { throw "Accepted another scenario's transaction." }
Write-Output "Sleep/wake evidence tests passed (synthetic records only)."
