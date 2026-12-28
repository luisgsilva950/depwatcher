param(
    [Parameter(Mandatory = $true)][string]$Dist,
    [Parameter(Mandatory = $true)][string]$Version
)

$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This check requires native Windows PowerShell.' }
if (-not [IO.Path]::IsPathFullyQualified($Dist)) { throw 'Dist must be an absolute directory.' }
if (-not (Test-Path -LiteralPath $Dist -PathType Container)) { throw "Missing distribution directory: $Dist" }
$wheels = @(Get-ChildItem -LiteralPath $Dist -Filter "depwatcher-$Version-*.whl" -File)
if ($wheels.Count -ne 1) { throw "Expected exactly one depwatcher $Version wheel; found $($wheels.Count)." }
$wheel = $wheels[0]
$sums = Join-Path $Dist 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $sums -PathType Leaf)) { throw 'Missing SHA256SUMS.' }
$checksums = @(Get-Content -LiteralPath $sums | Where-Object { $_ -match ('^[0-9a-fA-F]{64}\s+\*?' + [regex]::Escape($wheel.Name) + '$') })
if ($checksums.Count -ne 1) { throw 'SHA256SUMS must contain exactly one entry for the wheel.' }
$expected = ($checksums[0] -split '\s+')[0]
if ((Get-FileHash -LiteralPath $wheel.FullName -Algorithm SHA256).Hash -ne $expected) { throw 'Wheel SHA256 mismatch.' }

$work = Join-Path ([IO.Path]::GetTempPath()) ('depwatcher-windows-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $venv = Join-Path $work 'venv'
    & uv venv --python 3.14 $venv
    if ($LASTEXITCODE -ne 0) { throw 'uv venv failed.' }
    $python = Join-Path $venv 'Scripts\python.exe'
    $exe = Join-Path $venv 'Scripts\depwatcher.exe'
    $deps = Join-Path $work 'requirements.txt'
    & uv export --locked --no-dev --no-emit-project --format requirements.txt --output-file $deps --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Locked dependency export failed.' }
    & uv pip install --python $python --require-hashes -r $deps
    if ($LASTEXITCODE -ne 0) { throw 'Locked dependency installation failed.' }
    & uv pip install --python $python --no-deps $wheel.FullName
    if ($LASTEXITCODE -ne 0) { throw 'Wheel installation failed.' }
    Push-Location $work
    try {
        & $python -I -c "import depwatcher.core, importlib.metadata; import sys; assert sys.version_info[:2] == (3, 14); assert importlib.metadata.version('depwatcher') == sys.argv[1]; print(sys.version, sys.platform, depwatcher.core.__file__)" $Version
        if ($LASTEXITCODE -ne 0) { throw 'Installed scanner import or version check failed.' }
        # Exercise native PowerShell output too, before adding any test doubles.
        $empty = Join-Path $work 'package-lock.json'
        Set-Content -LiteralPath $empty -Encoding utf8NoBOM -Value '{"lockfileVersion":3,"packages":{"":{}}}'
        $summary = & $exe scan $empty
        if ($LASTEXITCODE -ne 0 -or -not ($summary -match 'Scan complete') -or
                -not ($summary -match 'No package coordinates')) {
            throw "Unexpected PowerShell scan result: $summary"
        }
        $summary
        & $python -I (Join-Path $PSScriptRoot 'check-windows.py') $exe $work (Join-Path $PSScriptRoot 'windows-double') $Version
        if ($LASTEXITCODE -ne 0) { throw 'Installed command checks failed.' }
    } finally { Pop-Location }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
