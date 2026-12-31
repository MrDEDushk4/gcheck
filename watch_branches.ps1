param(
    [string]$CheckerExe = (Join-Path $PSScriptRoot "build\Release\gmod_dll_checker.exe"),
    [string]$ManifestPath = "",
    [string]$BaselinesDir = "",
    [int]$PollSeconds = 2,
    [int]$SettleSeconds = 6,
    [switch]$StopAfterCapture
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if (-not (Test-Path $CheckerExe)) {
    Write-Error "Checker executable not found: $CheckerExe"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($BaselinesDir)) {
    $BaselinesDir = Join-Path (Split-Path -Parent $CheckerExe) "baselines"
}

function Find-GmodManifest {
    $candidates = New-Object System.Collections.Generic.List[string]
    $steamReg = Get-ItemProperty -Path "HKCU:\Software\Valve\Steam" -Name "SteamPath" -ErrorAction SilentlyContinue
    if ($steamReg -and $steamReg.SteamPath) {
        $steamRoot = ($steamReg.SteamPath -replace '/', '\').TrimEnd('\')
        $candidates.Add($steamRoot)
        $vdf = Join-Path $steamRoot "steamapps\libraryfolders.vdf"
        if (Test-Path $vdf) {
            foreach ($line in (Get-Content -Path $vdf -Encoding UTF8 -ErrorAction SilentlyContinue)) {
                if ($line -match '"path"\s+"([^"]+)"') {
                    $lib = $matches[1] -replace '\\\\', '\'
                    if (-not [string]::IsNullOrWhiteSpace($lib)) {
                        $candidates.Add($lib.TrimEnd('\'))
                    }
                }
            }
        }
    }
    foreach ($lib in $candidates) {
        $acf = Join-Path $lib "steamapps\appmanifest_4000.acf"
        if (Test-Path $acf) {
            return $acf
        }
    }
    return ""
}

function Normalize-Branch([string]$raw) {
    if ([string]::IsNullOrWhiteSpace($raw)) { return "public" }
    $b = $raw.Trim().ToLowerInvariant()
    if ($b -eq "" -or $b -eq "none" -or $b -eq "default") { return "public" }
    if ($b -eq "chromium" -or $b -eq "x64") { return "x86-64" }
    return $b
}

function Read-ManifestState([string]$path) {
    if (-not (Test-Path $path)) { return $null }
    try {
        $lines = Get-Content -Path $path -Encoding UTF8 -ErrorAction Stop
    } catch {
        return $null
    }

    $state = [ordered]@{
        StateFlags    = ""
        BuildId       = ""
        TargetBuildID = ""
        StagingSize   = ""
        UpdateResult  = ""
        UserBetaKey   = ""
        MountedBetaKey = ""
    }

    $depth = 0
    $section = ""
    $prev = ""

    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ($line -eq "{") {
            $depth++
            if ($depth -eq 2) {
                if ($prev -eq '"UserConfig"') { $section = "UserConfig" }
                elseif ($prev -eq '"MountedConfig"') { $section = "MountedConfig" }
                else { $section = "" }
            }
            $prev = $line
            continue
        }
        if ($line -eq "}") {
            if ($depth -eq 2) { $section = "" }
            if ($depth -gt 0) { $depth-- }
            $prev = $line
            continue
        }

        if ($line -match '^"([^"]+)"\s+"([^"]*)"$') {
            $k = $matches[1]
            $v = $matches[2]
            if ($depth -eq 1) {
                switch ($k) {
                    "StateFlags"    { $state.StateFlags = $v }
                    "buildid"       { $state.BuildId = $v }
                    "TargetBuildID" { $state.TargetBuildID = $v }
                    "StagingSize"   { $state.StagingSize = $v }
                    "UpdateResult"  { $state.UpdateResult = $v }
                }
            } elseif ($section -eq "UserConfig" -and $k -eq "BetaKey") {
                $state.UserBetaKey = $v
            } elseif ($section -eq "MountedConfig" -and $k -eq "BetaKey") {
                $state.MountedBetaKey = $v
            }
        }
        $prev = $line
    }

    $state.UserBranch = Normalize-Branch $state.UserBetaKey
    $state.MountedBranch = Normalize-Branch $state.MountedBetaKey
    return [pscustomobject]$state
}

function Get-BaselineMeta([string]$branch) {
    $file = Join-Path $BaselinesDir "$branch.txt"
    if (-not (Test-Path $file)) {
        return [pscustomobject]@{ Exists = $false; BuildId = ""; Count = 0; Path = $file }
    }
    $buildId = ""
    $count = 0
    foreach ($line in (Get-Content -Path $file -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ($line -match '^#\s*buildid=(.+)$') {
            $buildId = $matches[1].Trim()
        } elseif ($line -match '^[0-9a-fA-F]{64}\s+') {
            $count++
        }
    }
    return [pscustomobject]@{ Exists = $true; BuildId = $buildId; Count = $count; Path = $file }
}

function Print-Checklist([string[]]$branches) {
    Write-Host "Статус баз веток Garry's Mod:"
    foreach ($b in $branches) {
        $meta = Get-BaselineMeta $b
        if ($meta.Exists) {
            Write-Host ("  [OK]   {0,-12} файлов: {1,-4} buildid: {2}" -f $b, $meta.Count, $meta.BuildId)
        } else {
            Write-Host ("  [WAIT] {0,-12} база ещё не создана" -f $b)
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Find-GmodManifest
}
if ([string]::IsNullOrWhiteSpace($ManifestPath) -or -not (Test-Path $ManifestPath)) {
    Write-Error "appmanifest_4000.acf not found."
    exit 1
}

$targetBranches = @("x86-64", "prerelease", "dev", "public")
$gameRoot = Join-Path (Split-Path -Parent $ManifestPath) "common\GarrysMod"

Write-Host "Отслеживание: $ManifestPath"
Write-Host "Папка игры:   $gameRoot"
Write-Host "Папка баз:    $BaselinesDir"
Print-Checklist $targetBranches
Write-Host "Ожидание переключения/обновления ветки в Steam..."

$lastSignature = ""
$stableSince = $null

while ($true) {
    $st = Read-ManifestState $ManifestPath
    if ($null -eq $st) {
        $stableSince = $null
        $lastSignature = ""
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $isSettled = ($st.StateFlags -eq "4") -and
                 ($st.TargetBuildID -eq "0" -or $st.TargetBuildID -eq "" -or $st.TargetBuildID -eq $st.BuildId) -and
                 ($st.StagingSize -eq "0" -or $st.StagingSize -eq "") -and
                 ($st.UpdateResult -eq "0" -or $st.UpdateResult -eq "") -and
                 ($st.UserBranch -eq $st.MountedBranch) -and
                 (-not [string]::IsNullOrWhiteSpace($st.BuildId))

    if (-not $isSettled) {
        $stableSince = $null
        $lastSignature = "BUSY|$($st.UserBranch)|$($st.MountedBranch)|$($st.StateFlags)|$($st.TargetBuildID)|$($st.BuildId)"
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $branch = $st.MountedBranch
    $meta = Get-BaselineMeta $branch
    $needsCapture = (-not $meta.Exists) -or ($meta.BuildId -ne $st.BuildId)

    if (-not $needsCapture) {
        $stableSince = $null
        $lastSignature = "DONE|$branch|$($st.BuildId)"

        # Проверяем, все ли 4 ветки уже собраны (если работаем не в StopAfterCapture, просто ждём обновлений)
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $sig = "READY|$branch|$($st.BuildId)|$($st.StateFlags)"
    if ($sig -ne $lastSignature) {
        $lastSignature = $sig
        $stableSince = Get-Date
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $elapsed = ((Get-Date) - $stableSince).TotalSeconds
    if ($elapsed -lt $SettleSeconds) {
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    Write-Host ""
    Write-Host "=== ОБНАРУЖЕНА ГОТОВАЯ ВЕТКА: $branch (buildid: $($st.BuildId)) ==="
    & $CheckerExe --gen-baseline --path $gameRoot --branch $branch
    $genExit = $LASTEXITCODE
    if ($genExit -ne 0) {
        Write-Host "Ошибка генерации базы (код $genExit). Повторю попытку позже."
        $stableSince = $null
        $lastSignature = ""
        Start-Sleep -Seconds 5
        continue
    }

    Write-Host ""
    Write-Host "=== ПРОВЕРКА НОВОЙ БАЗЫ ($branch) ==="
    & $CheckerExe --no-mem --path $gameRoot --branch $branch

    Write-Host ""
    Print-Checklist $targetBranches

    $allDone = $true
    foreach ($b in $targetBranches) {
        if (-not (Get-BaselineMeta $b).Exists) { $allDone = $false; break }
    }

    if ($StopAfterCapture -or $allDone) {
        if ($allDone) {
            Write-Host "Все 4 ветки собраны!"
        }
        exit 0
    }

    $stableSince = $null
    $lastSignature = ""
    Start-Sleep -Seconds $PollSeconds
}
