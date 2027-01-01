param(
    [string]$CheckerExe = (Join-Path $PSScriptRoot "build\Release\gmod_dll_checker.exe"),
    [string]$ManifestPath = "",
    [string]$BaselinesDir = "",
    [ValidateRange(1, 86400)]
    [int]$PollSeconds = 2,
    [ValidateRange(1, 86400)]
    [int]$SettleSeconds = 6,
    [switch]$StopAfterCapture
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$targetBranches = @("x86-64", "prerelease", "dev", "public")

if (-not (Test-Path -LiteralPath $CheckerExe -PathType Leaf)) {
    Write-Error "Checker executable not found: $CheckerExe"
    exit 1
}

try {
    $exeHash = (Get-FileHash -LiteralPath $CheckerExe -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    Write-Host "SHA-256 бинарника: $exeHash"
} catch {
    Write-Error "Failed to compute SHA-256 for checker executable: $($_.Exception.Message)"
    exit 1
}

try {
    $authSig = Get-AuthenticodeSignature -LiteralPath $CheckerExe -ErrorAction Stop
    if ($authSig.Status -eq "Valid" -and $null -ne $authSig.SignerCertificate) {
        Write-Host "Подпись Authenticode: Valid ($($authSig.SignerCertificate.Subject))"
    } else {
        Write-Warning "Бинарник не имеет доверенной Authenticode-подписи (статус: $($authSig.Status)). Убедитесь, что SHA-256 совпадает с ожидаемой сборкой."
    }
} catch {
    Write-Warning "Не удалось проверить Authenticode-подпись бинарника: $($_.Exception.Message)"
}

if ([string]::IsNullOrWhiteSpace($BaselinesDir)) {
    $repoBaselines = Join-Path $PSScriptRoot "baselines"
    if (Test-Path -LiteralPath $repoBaselines -PathType Container) {
        $BaselinesDir = $repoBaselines
    } else {
        $BaselinesDir = Join-Path (Split-Path -Parent $CheckerExe) "baselines"
    }
}

$baselinesFullRoot = [System.IO.Path]::GetFullPath($BaselinesDir).TrimEnd('\')

function New-CiDict {
    return New-Object 'System.Collections.Hashtable' ([System.StringComparer]::OrdinalIgnoreCase)
}

function Parse-VdfText([string]$text) {
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }

    $tokens = New-Object System.Collections.Generic.List[object]
    $len = $text.Length
    $i = 0

    while ($i -lt $len) {
        $ch = $text[$i]

        if ([char]::IsWhiteSpace($ch)) {
            $i++
            continue
        }

        # Однострочные комментарии // ...
        if ($ch -eq '/' -and ($i + 1) -lt $len -and $text[$i + 1] -eq '/') {
            $i += 2
            while ($i -lt $len -and $text[$i] -ne "`n") { $i++ }
            continue
        }

        if ($ch -eq '{' -or $ch -eq '}') {
            $tokens.Add([pscustomobject]@{ Kind = "Brace"; Value = [string]$ch })
            $i++
            continue
        }

        if ($ch -eq '"') {
            $i++
            $sb = New-Object System.Text.StringBuilder
            $closed = $false
            while ($i -lt $len) {
                $c = $text[$i]
                if ($c -eq '\' -and ($i + 1) -lt $len) {
                    $esc = $text[$i + 1]
                    switch ($esc) {
                        '\\' { [void]$sb.Append('\') }
                        '"'  { [void]$sb.Append('"') }
                        'n'  { [void]$sb.Append("`n") }
                        't'  { [void]$sb.Append("`t") }
                        'r'  { [void]$sb.Append("`r") }
                        default { [void]$sb.Append($esc) }
                    }
                    $i += 2
                    continue
                }
                if ($c -eq '"') {
                    $closed = $true
                    $i++
                    break
                }
                [void]$sb.Append($c)
                $i++
            }
            if (-not $closed) { return $null }
            $tokens.Add([pscustomobject]@{ Kind = "Str"; Value = $sb.ToString() })
            continue
        }

        # Незакавыченный токен
        $start = $i
        while ($i -lt $len) {
            $c = $text[$i]
            if ([char]::IsWhiteSpace($c) -or $c -eq '{' -or $c -eq '}' -or $c -eq '"') { break }
            if ($c -eq '/' -and ($i + 1) -lt $len -and $text[$i + 1] -eq '/') { break }
            $i++
        }
        $tokens.Add([pscustomobject]@{ Kind = "Str"; Value = $text.Substring($start, $i - $start) })
    }

    $root = New-CiDict
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push($root)

    $idx = 0
    while ($idx -lt $tokens.Count) {
        $tok = $tokens[$idx]
        if ($tok.Kind -eq "Brace") {
            if ($tok.Value -eq "}") {
                if ($stack.Count -le 1) { return $null }
                [void]$stack.Pop()
                $idx++
                continue
            }
            # Неожиданная '{' без ключа
            return $null
        }

        $key = $tok.Value
        $idx++
        if ($idx -ge $tokens.Count) { return $null }

        $valTok = $tokens[$idx]
        $idx++
        $cur = $stack.Peek()

        if ($valTok.Kind -eq "Brace") {
            if ($valTok.Value -eq "{") {
                $child = New-CiDict
                $cur[$key] = $child
                $stack.Push($child)
            } else {
                return $null
            }
        } else {
            $cur[$key] = $valTok.Value
        }
    }

    if ($stack.Count -ne 1) { return $null }
    return $root
}

function Find-GmodManifest {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $candidates = New-Object System.Collections.Generic.List[string]

    function Add-Candidate([string]$p) {
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        $norm = ($p -replace '/', '\').TrimEnd('\')
        if ([string]::IsNullOrWhiteSpace($norm)) { return }
        if ($seen.Add($norm)) {
            $candidates.Add($norm)
        }
    }

    $regSources = @(
        @{ Path = "HKCU:\Software\Valve\Steam"; Name = "SteamPath" },
        @{ Path = "HKLM:\SOFTWARE\WOW6432Node\Valve\Steam"; Name = "InstallPath" },
        @{ Path = "HKLM:\SOFTWARE\Valve\Steam"; Name = "InstallPath" }
    )

    $steamRoots = New-Object System.Collections.Generic.List[string]
    foreach ($src in $regSources) {
        $reg = Get-ItemProperty -LiteralPath $src.Path -Name $src.Name -ErrorAction SilentlyContinue
        if ($reg) {
            $val = $reg.($src.Name)
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                $normRoot = ($val -replace '/', '\').TrimEnd('\')
                Add-Candidate $normRoot
                $steamRoots.Add($normRoot)
            }
        }
    }

    foreach ($steamRoot in $steamRoots) {
        $vdfPath = Join-Path $steamRoot "steamapps\libraryfolders.vdf"
        if (-not (Test-Path -LiteralPath $vdfPath -PathType Leaf)) { continue }
        $raw = $null
        try {
            $raw = Get-Content -LiteralPath $vdfPath -Raw -Encoding UTF8 -ErrorAction Stop
        } catch {
            continue
        }
        $parsed = Parse-VdfText $raw
        if ($null -eq $parsed -or -not $parsed.ContainsKey("libraryfolders")) { continue }
        $libs = $parsed["libraryfolders"]
        if ($libs -isnot [System.Collections.IDictionary]) { continue }

        foreach ($entryKey in $libs.Keys) {
            $entryVal = $libs[$entryKey]
            if ($entryVal -is [System.Collections.IDictionary]) {
                if ($entryVal.ContainsKey("path") -and $entryVal["path"] -is [string]) {
                    Add-Candidate $entryVal["path"]
                }
            } elseif ($entryVal -is [string] -and $entryKey -match '^\d+$') {
                # Устаревший числовой формат libraryfolders.vdf
                Add-Candidate $entryVal
            }
        }
    }

    foreach ($lib in $candidates) {
        $acf = Join-Path $lib "steamapps\appmanifest_4000.acf"
        if (Test-Path -LiteralPath $acf -PathType Leaf) {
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
    if ($targetBranches -contains $b) { return $b }
    return ""
}

function Resolve-BaselinePath([string]$branch) {
    if ([string]::IsNullOrWhiteSpace($branch) -or ($targetBranches -notcontains $branch)) {
        return ""
    }
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $baselinesFullRoot "$branch.txt"))
    $prefix = $baselinesFullRoot + "\"
    if (-not $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ""
    }
    return $candidate
}

function Resolve-GameRoot([string]$manifestPath, [string]$installDir) {
    $dirName = if ([string]::IsNullOrWhiteSpace($installDir)) { "GarrysMod" } else { $installDir.Trim() }
    if ($dirName -eq "." -or $dirName -eq ".." -or $dirName.Contains("..") -or
        $dirName.Contains("\") -or $dirName.Contains("/") -or $dirName.Contains(":") -or
        $dirName.IndexOfAny([System.IO.Path]::GetInvalidFileNameChars()) -ge 0) {
        return ""
    }
    $commonDir = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $manifestPath) "common")).TrimEnd('\')
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $commonDir $dirName))
    $prefix = $commonDir + "\"
    if (-not $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ""
    }
    return $candidate
}

function Read-ManifestState([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
    } catch {
        return $null
    }

    $parsed = Parse-VdfText $raw
    if ($null -eq $parsed -or -not $parsed.ContainsKey("AppState")) { return $null }
    $app = $parsed["AppState"]
    if ($app -isnot [System.Collections.IDictionary]) { return $null }

    $getStr = {
        param([System.Collections.IDictionary]$dict, [string]$key)
        if ($null -ne $dict -and $dict.ContainsKey($key) -and $dict[$key] -is [string]) {
            return $dict[$key]
        }
        return ""
    }

    $userCfg = if ($app.ContainsKey("UserConfig") -and $app["UserConfig"] -is [System.Collections.IDictionary]) { $app["UserConfig"] } else { $null }
    $mntCfg = if ($app.ContainsKey("MountedConfig") -and $app["MountedConfig"] -is [System.Collections.IDictionary]) { $app["MountedConfig"] } else { $null }

    $userBetaKey = & $getStr $userCfg "BetaKey"
    $mntBetaKey = & $getStr $mntCfg "BetaKey"

    $state = [ordered]@{
        StateFlags     = & $getStr $app "StateFlags"
        BuildId        = & $getStr $app "buildid"
        TargetBuildID  = & $getStr $app "TargetBuildID"
        StagingSize    = & $getStr $app "StagingSize"
        UpdateResult   = & $getStr $app "UpdateResult"
        InstallDir     = & $getStr $app "installdir"
        UserBetaKey    = $userBetaKey
        MountedBetaKey = $mntBetaKey
        UserBranch     = Normalize-Branch $userBetaKey
        MountedBranch  = Normalize-Branch $mntBetaKey
    }
    return [pscustomobject]$state
}

function Get-BaselineMeta([string]$branch) {
    $file = Resolve-BaselinePath $branch
    if ([string]::IsNullOrWhiteSpace($file) -or -not (Test-Path -LiteralPath $file -PathType Leaf)) {
        return [pscustomobject]@{ Exists = $false; Valid = $false; BuildId = ""; Count = 0; Path = $file }
    }
    $buildId = ""
    $count = 0
    foreach ($line in (Get-Content -LiteralPath $file -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ($line -match '^#\s*buildid=(.+)$') {
            $buildId = $matches[1].Trim()
        } elseif ($line -match '^[0-9a-fA-F]{64}\s+') {
            $count++
        }
    }
    $valid = ($count -gt 0) -and (-not [string]::IsNullOrWhiteSpace($buildId))
    return [pscustomobject]@{ Exists = $true; Valid = $valid; BuildId = $buildId; Count = $count; Path = $file }
}

function Print-Checklist([string[]]$branches, [string]$currentBranch = "", [string]$currentBuildId = "") {
    Write-Host "Статус баз веток Garry's Mod:"
    foreach ($b in $branches) {
        $meta = Get-BaselineMeta $b
        if (-not $meta.Exists) {
            Write-Host ("  [WAIT]  {0,-12} база ещё не создана" -f $b)
        } elseif ($meta.Count -le 0) {
            Write-Host ("  [WARN]  {0,-12} база пуста (0 записей), buildid: {1}" -f $b, $meta.BuildId)
        } elseif ([string]::IsNullOrWhiteSpace($meta.BuildId)) {
            Write-Host ("  [WARN]  {0,-12} файлов: {1,-4} buildid: ОТСУТСТВУЕТ" -f $b, $meta.Count)
        } elseif ($currentBranch -eq $b -and -not [string]::IsNullOrWhiteSpace($currentBuildId) -and $meta.BuildId -ne $currentBuildId) {
            Write-Host ("  [STALE] {0,-12} файлов: {1,-4} buildid: {2} (в Steam: {3})" -f $b, $meta.Count, $meta.BuildId, $currentBuildId)
        } else {
            Write-Host ("  [OK]    {0,-12} файлов: {1,-4} buildid: {2}" -f $b, $meta.Count, $meta.BuildId)
        }
    }
}

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Find-GmodManifest
}
if ([string]::IsNullOrWhiteSpace($ManifestPath) -or -not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    Write-Error "appmanifest_4000.acf not found."
    exit 1
}

$initialState = Read-ManifestState $ManifestPath
$initialInstallDir = if ($null -ne $initialState) { $initialState.InstallDir } else { "GarrysMod" }
$gameRoot = Resolve-GameRoot $ManifestPath $initialInstallDir
if ([string]::IsNullOrWhiteSpace($gameRoot)) {
    Write-Error "Некорректный installdir в appmanifest_4000.acf: $initialInstallDir"
    exit 1
}

Write-Host "Отслеживание: $ManifestPath"
Write-Host "Папка игры:   $gameRoot"
Write-Host "Папка баз:    $baselinesFullRoot"
if ($null -ne $initialState) {
    Print-Checklist $targetBranches $initialState.MountedBranch $initialState.BuildId
} else {
    Print-Checklist $targetBranches
}
Write-Host "Ожидание переключения/обновления ветки в Steam..."

$lastSignature = ""
$stableWatch = New-Object System.Diagnostics.Stopwatch

while ($true) {
    $st = Read-ManifestState $ManifestPath
    if ($null -eq $st) {
        $stableWatch.Reset()
        $lastSignature = ""
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    if ([string]::IsNullOrWhiteSpace($st.MountedBranch) -or ($targetBranches -notcontains $st.MountedBranch)) {
        $stableWatch.Reset()
        $sigUnknown = "UNKNOWN|$($st.UserBetaKey)|$($st.MountedBetaKey)"
        if ($sigUnknown -ne $lastSignature) {
            Write-Warning "Обнаружена неподдерживаемая ветка Steam ('$($st.MountedBetaKey)'). Ожидаются: $($targetBranches -join ', ')."
            $lastSignature = $sigUnknown
        }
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
        $stableWatch.Reset()
        $lastSignature = "BUSY|$($st.UserBranch)|$($st.MountedBranch)|$($st.StateFlags)|$($st.TargetBuildID)|$($st.BuildId)"
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $resolvedGameRoot = Resolve-GameRoot $ManifestPath $st.InstallDir
    if ([string]::IsNullOrWhiteSpace($resolvedGameRoot)) {
        $stableWatch.Reset()
        Write-Warning "Некорректный installdir в манифесте: $($st.InstallDir). Пропуск."
        Start-Sleep -Seconds $PollSeconds
        continue
    }
    $gameRoot = $resolvedGameRoot

    $branch = $st.MountedBranch
    $baselineFile = Resolve-BaselinePath $branch
    if ([string]::IsNullOrWhiteSpace($baselineFile)) {
        $stableWatch.Reset()
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $meta = Get-BaselineMeta $branch
    $needsCapture = (-not $meta.Exists) -or ($meta.Count -le 0) -or ($meta.BuildId -ne $st.BuildId)

    if (-not $needsCapture) {
        $stableWatch.Reset()
        $lastSignature = "DONE|$branch|$($st.BuildId)"
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $sig = "READY|$branch|$($st.BuildId)|$($st.StateFlags)"
    if ($sig -ne $lastSignature) {
        $lastSignature = $sig
        $stableWatch.Restart()
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    if (-not $stableWatch.IsRunning -or $stableWatch.Elapsed.TotalSeconds -lt $SettleSeconds) {
        Start-Sleep -Seconds $PollSeconds
        continue
    }

    $targetPath = Resolve-BaselinePath $branch
    if ([string]::IsNullOrWhiteSpace($targetPath)) {
        Write-Warning "Недопустимый путь сохранения базы для ветки: $branch"
        $stableWatch.Reset()
        $lastSignature = ""
        Start-Sleep -Seconds 5
        continue
    }

    Write-Host ""
    Write-Host "=== ОБНАРУЖЕНА ГОТОВАЯ ВЕТКА: $branch (buildid: $($st.BuildId)) ==="
    & $CheckerExe --gen-baseline --path $gameRoot --branch $branch --baseline $targetPath
    $genExit = $LASTEXITCODE
    if ($genExit -ne 0) {
        Write-Host "Ошибка генерации базы (код $genExit). Повторю попытку позже."
        $stableWatch.Reset()
        $lastSignature = ""
        Start-Sleep -Seconds 5
        continue
    }

    $postMeta = Get-BaselineMeta $branch
    if (-not $postMeta.Exists -or $postMeta.Count -le 0) {
        Write-Warning "База для ветки $branch не найдена или пуста ($($postMeta.Path)). Повторю попытку позже."
        $stableWatch.Reset()
        $lastSignature = ""
        Start-Sleep -Seconds 5
        continue
    }
    if ($postMeta.BuildId -ne $st.BuildId) {
        Write-Warning "buildid в созданной базе ($($postMeta.BuildId)) не совпадает с манифестом Steam ($($st.BuildId))."
    }

    Write-Host ""
    Write-Host "=== ПРОВЕРКА НОВОЙ БАЗЫ ($branch) ==="
    & $CheckerExe --no-mem --path $gameRoot --branch $branch
    $verifyExit = $LASTEXITCODE
    # Код 0 = чисто, код 3 = INCOMPLETE (ожидаемо из-за флага --no-mem); коды 1 (HIGH) и 2 (WARN) — сбой проверки
    if ($verifyExit -ne 0 -and $verifyExit -ne 3) {
        Write-Warning "Проверка новой базы ($branch) завершилась с кодом $verifyExit. Повторю попытку позже."
        $stableWatch.Reset()
        $lastSignature = ""
        Start-Sleep -Seconds 5
        continue
    }

    Write-Host ""
    Print-Checklist $targetBranches $branch $st.BuildId

    $allDone = $true
    foreach ($b in $targetBranches) {
        $bm = Get-BaselineMeta $b
        if (-not $bm.Exists -or $bm.Count -le 0 -or [string]::IsNullOrWhiteSpace($bm.BuildId)) {
            $allDone = $false
            break
        }
    }

    if ($StopAfterCapture -or $allDone) {
        if ($allDone) {
            Write-Host "Все 4 ветки собраны (непустые базы с buildid)!"
        }
        exit 0
    }

    $stableWatch.Reset()
    $lastSignature = ""
    Start-Sleep -Seconds $PollSeconds
}
