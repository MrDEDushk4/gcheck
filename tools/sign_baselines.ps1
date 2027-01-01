<#
.SYNOPSIS
  Offline ECDSA P-256 signing & verification tool for gcheck baseline files (baselines/*.txt -> *.txt.sig).
  Uses native Windows CNG (.NET ECDsaCng) — zero external dependencies.
  Signature format: 128 lowercase hex chars representing 64-byte IEEE P1363 raw (r || s) over SHA-256(raw file bytes).
#>
param(
    [switch]$GenerateKey,
    [switch]$Sign,
    [switch]$Verify,
    [string]$PrivateKeyOut = "",
    [string]$PrivateKeyPath = "",
    [string]$PublicKeyHeaderOut = "",
    [string]$PublicKeyHeader = "",
    [string]$BaselinesDir = "",
    [string]$KeyId = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
if ([string]::IsNullOrWhiteSpace($BaselinesDir)) {
    $BaselinesDir = Join-Path $repoRoot "baselines"
}
if ([string]::IsNullOrWhiteSpace($PublicKeyHeader)) {
    $PublicKeyHeader = Join-Path $repoRoot "src\baseline_pubkey.hpp"
}
if ([string]::IsNullOrWhiteSpace($PublicKeyHeaderOut)) {
    $PublicKeyHeaderOut = $PublicKeyHeader
}

function ConvertTo-HexLower([byte[]]$bytes) {
    $sb = New-Object System.Text.StringBuilder ($bytes.Length * 2)
    foreach ($b in $bytes) {
        [void]$sb.Append($b.ToString("x2"))
    }
    return $sb.ToString()
}

function ConvertFrom-Hex([string]$hex) {
    $clean = $hex.Trim()
    if ($clean.Length -eq 0 -or ($clean.Length % 2) -ne 0 -or $clean -notmatch '^[0-9a-fA-F]+$') {
        throw "Invalid hex string length or characters."
    }
    $bytes = New-Object byte[] ($clean.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
    }
    return $bytes
}

function Read-EccPublicBlobFromHeader([string]$headerPath) {
    if (-not (Test-Path -LiteralPath $headerPath -PathType Leaf)) {
        throw "Public key header not found: $headerPath"
    }
    $text = [System.IO.File]::ReadAllText($headerPath, [System.Text.Encoding]::UTF8)
    $enabledMatch = [regex]::Match($text, 'kBaselineSigningPubKeyEnabled\s*=\s*(true|false)')
    if (-not $enabledMatch.Success -or $enabledMatch.Groups[1].Value -ne "true") {
        return $null
    }
    $arrMatch = [regex]::Match($text, '(?s)kBaselineSigningPubKeyXY\s*=\s*\{(.*?)\};')
    if (-not $arrMatch.Success) {
        throw "Could not parse kBaselineSigningPubKeyXY from $headerPath"
    }
    $hexMatches = [regex]::Matches($arrMatch.Groups[1].Value, '0x([0-9a-fA-F]{2})')
    if ($hexMatches.Count -ne 64) {
        throw "Expected 64 bytes in kBaselineSigningPubKeyXY, found $($hexMatches.Count)"
    }
    # BCRYPT_ECCPUBLIC_BLOB header for ECDSA P-256: magic "ECS1" (0x31534345 LE) + cbKey (32 LE)
    $blob = New-Object byte[] 72
    $blob[0] = 0x45; $blob[1] = 0x43; $blob[2] = 0x53; $blob[3] = 0x31
    $blob[4] = 0x20; $blob[5] = 0x00; $blob[6] = 0x00; $blob[7] = 0x00
    for ($i = 0; $i -lt 64; $i++) {
        $blob[8 + $i] = [Convert]::ToByte($hexMatches[$i].Groups[1].Value, 16)
    }
    return $blob
}

function Format-HeaderBytes([byte[]]$xy) {
    if ($xy.Length -ne 64) { throw "Expected 64-byte X||Y public key." }
    $lines = New-Object System.Collections.Generic.List[string]
    for ($row = 0; $row -lt 8; $row++) {
        $parts = @()
        for ($col = 0; $col -lt 8; $col++) {
            $b = $xy[$row * 8 + $col]
            $parts += ("0x{0:x2}" -f $b)
        }
        $comma = if ($row -lt 7) { "," } else { "" }
        $lines.Add("    " + ($parts -join ", ") + $comma)
    }
    return ($lines -join "`r`n")
}

function Write-Utf8NoBom([string]$path, [string]$content) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($path, $content, $enc)
}

function Test-PathInsideDir([string]$candidatePath, [string]$dirPath) {
    $fullCand = [System.IO.Path]::GetFullPath($candidatePath)
    $fullDir = [System.IO.Path]::GetFullPath($dirPath).TrimEnd('\') + '\'
    return $fullCand.StartsWith($fullDir, [System.StringComparison]::OrdinalIgnoreCase)
}

$modes = @(@($GenerateKey.IsPresent, $Sign.IsPresent, $Verify.IsPresent) | Where-Object { $_ })
if ($modes.Count -ne 1) {
    throw "Specify exactly one mode: -GenerateKey, -Sign, or -Verify."
}

if ($GenerateKey) {
    if ([string]::IsNullOrWhiteSpace($PrivateKeyOut)) {
        throw "-PrivateKeyOut is required with -GenerateKey (keep it OUTSIDE the git repository!)."
    }
    $fullPriv = [System.IO.Path]::GetFullPath($PrivateKeyOut)
    if (Test-PathInsideDir $fullPriv $repoRoot) {
        throw "Refusing to write private key inside the repository directory: $fullPriv"
    }
    if (Test-Path -LiteralPath $fullPriv) {
        throw "Private key file already exists (refusing to overwrite): $fullPriv"
    }

    $privDir = Split-Path -Parent $fullPriv
    if (-not [string]::IsNullOrWhiteSpace($privDir) -and -not (Test-Path -LiteralPath $privDir)) {
        New-Item -ItemType Directory -Path $privDir -Force | Out-Null
    }

    $cngParams = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $cngParams.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $cngParams)
    try {
        $privBlob = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        $pubBlob = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        if ($pubBlob.Length -ne 72) {
            throw "Unexpected EccPublicBlob length: $($pubBlob.Length)"
        }
        $xy = New-Object byte[] 64
        [Array]::Copy($pubBlob, 8, $xy, 0, 64)

        $privB64 = [Convert]::ToBase64String($privBlob)
        Write-Utf8NoBom $fullPriv ($privB64 + "`r`n")

        $kid = if ([string]::IsNullOrWhiteSpace($KeyId)) {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $digest = $sha.ComputeHash($xy)
                (ConvertTo-HexLower $digest).Substring(0, 12)
            } finally {
                $sha.Dispose()
            }
        } else {
            if ($KeyId -notmatch '^[A-Za-z0-9._-]{1,32}$') {
                throw "Invalid -KeyId (allowed: A-Z a-z 0-9 . _ -)"
            }
            $KeyId
        }

        $headerContent = @"
#pragma once

#include <array>
#include <cstdint>

namespace gmc {

// Сгенерировано tools/sign_baselines.ps1 (ECDSA P-256, IEEE P1363 raw 64-byte X || Y).
// Приватный ключ хранится ВНЕ репозитория (и/или в GitHub Actions Secrets).
inline constexpr bool kBaselineSigningPubKeyEnabled = true;
inline constexpr const char* kBaselineSigningKeyId = "$kid";

inline constexpr std::array<uint8_t, 64> kBaselineSigningPubKeyXY = {
$(Format-HeaderBytes $xy)
};

} // namespace gmc
"@
        Write-Utf8NoBom $PublicKeyHeaderOut ($headerContent + "`r`n")
        Write-Host "[OK] Private key saved OUTSIDE repo: $fullPriv"
        Write-Host "[OK] Public key header updated: $PublicKeyHeaderOut (keyId=$kid)"
        Write-Host "Keep the private key secret and backed up safely (never commit it)."
    } finally {
        $key.Dispose()
    }
    exit 0
}

if ($Sign) {
    if ([string]::IsNullOrWhiteSpace($PrivateKeyPath) -or -not (Test-Path -LiteralPath $PrivateKeyPath -PathType Leaf)) {
        throw "Private key file not found: $PrivateKeyPath"
    }
    if (-not (Test-Path -LiteralPath $BaselinesDir -PathType Container)) {
        throw "Baselines directory not found: $BaselinesDir"
    }
    $privB64 = ([System.IO.File]::ReadAllText($PrivateKeyPath, [System.Text.Encoding]::ASCII)).Trim()
    $privBlob = [Convert]::FromBase64String($privB64)
    $cngKey = [System.Security.Cryptography.CngKey]::Import($privBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
    try {
        $files = @(Get-ChildItem -LiteralPath $BaselinesDir -Filter "*.txt" -File | Sort-Object Name)
        if ($files.Count -eq 0) {
            throw "No *.txt baseline files found in $BaselinesDir"
        }
        foreach ($f in $files) {
            $data = [System.IO.File]::ReadAllBytes($f.FullName)
            $sig = $ecdsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
            if ($sig.Length -ne 64) {
                throw "Expected 64-byte IEEE P1363 signature, got $($sig.Length) bytes for $($f.Name)"
            }
            $sigHex = ConvertTo-HexLower $sig
            $sigPath = $f.FullName + ".sig"
            Write-Utf8NoBom $sigPath ($sigHex + "`n")
            Write-Host "[SIGNED] $($f.Name) -> $($f.Name).sig"
        }
    } finally {
        $ecdsa.Dispose()
        $cngKey.Dispose()
    }
    exit 0
}

if ($Verify) {
    if (-not (Test-Path -LiteralPath $BaselinesDir -PathType Container)) {
        throw "Baselines directory not found: $BaselinesDir"
    }
    $pubBlob = Read-EccPublicBlobFromHeader $PublicKeyHeader
    if ($null -eq $pubBlob) {
        Write-Host "[SKIP] kBaselineSigningPubKeyEnabled is false in $PublicKeyHeader (signing not yet configured)."
        exit 0
    }
    $cngKey = [System.Security.Cryptography.CngKey]::Import($pubBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
    try {
        $files = @(Get-ChildItem -LiteralPath $BaselinesDir -Filter "*.txt" -File | Sort-Object Name)
        if ($files.Count -eq 0) {
            throw "No *.txt baseline files found in $BaselinesDir"
        }
        $failed = 0
        foreach ($f in $files) {
            $sigPath = $f.FullName + ".sig"
            if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
                Write-Error "Missing signature file: $sigPath"
                $failed++
                continue
            }
            $data = [System.IO.File]::ReadAllBytes($f.FullName)
            $sigHex = ([System.IO.File]::ReadAllText($sigPath, [System.Text.Encoding]::ASCII)).Trim()
            $sig = ConvertFrom-Hex $sigHex
            if ($sig.Length -ne 64) {
                Write-Error "Invalid signature length ($($sig.Length) bytes) for $($f.Name)"
                $failed++
                continue
            }
            if ($ecdsa.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256)) {
                Write-Host "[OK] $($f.Name) signature verified."
            } else {
                Write-Error "Signature INVALID for $($f.Name)!"
                $failed++
            }
        }
        if ($failed -gt 0) { exit 1 }
    } finally {
        $ecdsa.Dispose()
        $cngKey.Dispose()
    }
    exit 0
}
