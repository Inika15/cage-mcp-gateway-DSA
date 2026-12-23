param(
    [string[]] $Shell = @('/bin/bash', '/bin/dash'),
    [string] $Output = 'publication/results/pilot.json'
)

# This wrapper is for the publication harness. It does not build or modify the
# C presentation project. Run it from Linux, WSL, or another POSIX environment.
$arguments = @('publication/pilot.py', '--out', $Output)
foreach ($item in $Shell) {
    $arguments += @('--shell', $item)
}
python3 @arguments
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Wrote $Output"
