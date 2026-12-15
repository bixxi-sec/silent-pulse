<#
.SYNOPSIS
  Silent-Pulse short command launcher for Windows PowerShell.
.EXAMPLE
  .\sp.ps1 build
  .\sp.ps1 test
  .\sp.ps1 demo
  .\sp.ps1 listen
  .\sp.ps1 chat 192.168.1.142
  .\sp.ps1 send 192.168.1.142 README.md
#>
param(
    [Parameter(Position = 0)] [string]$Command = "help",
    [Parameter(Position = 1)] [string]$Arg1 = "",
    [Parameter(Position = 2)] [string]$Arg2 = "",
    [int]$Port = 4443,
    [string]$Encap = "tls",
    [int]$RotateEvery = 5
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$ReconExe = Join-Path $Root "core-cpp\build\sp_recon.exe"
$ChanExe  = Join-Path $Root "core-rust\target\release\sp-channel.exe"

function Resolve-Dna {
    $real = Join-Path $Root "real_dna.json"
    if (Test-Path $real) { return $real }
    $sample = Join-Path $Root "core-cpp\build\sample_dna.json"
    if (-not (Test-Path $sample)) {
        & $ReconExe --export-dna $sample | Out-Null
    }
    return $sample
}

switch ($Command.ToLower()) {
    "build" {
        if (-not (Test-Path (Join-Path $Root "core-cpp\build"))) {
            cmake -S (Join-Path $Root "core-cpp") -B (Join-Path $Root "core-cpp\build") -G Ninja
        }
        cmake --build (Join-Path $Root "core-cpp\build")
        & $ReconExe --export-dna (Join-Path $Root "core-cpp\build\sample_dna.json")
        cargo build --release --manifest-path (Join-Path $Root "core-rust\Cargo.toml") --bin sp-channel
        Write-Host "[OK] Build complete." -ForegroundColor Green
    }
    "test" {
        ctest --test-dir (Join-Path $Root "core-cpp\build") --output-on-failure
        cargo test --manifest-path (Join-Path $Root "core-rust\Cargo.toml") --workspace
    }
    "demo" {
        & (Join-Path $Root "run_demo.ps1")
    }
    "listen" {
        $dna = Resolve-Dna
        & $ChanExe --mode listen --bind "0.0.0.0:$Port" --dna $dna --encap $Encap --out-dir (Join-Path $Root "received")
    }
    "chat" {
        if (-not $Arg1) { Write-Error "Usage: .\sp.ps1 chat <TARGET_IP>"; exit 1 }
        $dna = Resolve-Dna
        & $ChanExe --mode send --target "${Arg1}:${Port}" --dna $dna --encap $Encap --rotate-every $RotateEvery
    }
    "send" {
        if (-not $Arg1 -or -not $Arg2) { Write-Error "Usage: .\sp.ps1 send <TARGET_IP> <FILE_PATH>"; exit 1 }
        $dna = Resolve-Dna
        & $ChanExe --mode send --target "${Arg1}:${Port}" --dna $dna --encap $Encap --file $Arg2
    }
    "dna" {
        if (-not $Arg1) { Write-Error "Usage: .\sp.ps1 dna <capture.pcap>"; exit 1 }
        & $ReconExe --pcap $Arg1 --out (Join-Path $Root "real_dna.json")
    }
    default {
        Write-Host "Silent-Pulse Launcher (Windows)" -ForegroundColor Cyan
        Write-Host "  .\sp.ps1 build                   Build C++ & Rust release binaries"
        Write-Host "  .\sp.ps1 test                    Run all C++ & Rust unit tests"
        Write-Host "  .\sp.ps1 demo                    Run full C++ -> Rust -> Python ML benchmark"
        Write-Host "  .\sp.ps1 listen                  Listen on UDP :4443 (TLS encap)"
        Write-Host "  .\sp.ps1 chat <IP>               Live encrypted chat with auto flow rotation"
        Write-Host "  .\sp.ps1 send <IP> <file>        Send SHA-256 verified encrypted file"
        Write-Host "  .\sp.ps1 dna <file.pcap>         Extract real_dna.json from a .pcap capture"
    }
}
