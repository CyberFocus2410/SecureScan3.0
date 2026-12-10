$ErrorActionPreference = "Continue"

function Show-Disk {
    $freeGB = [math]::Round((Get-PSDrive C).Free / 1GB, 2)
    Write-Host "[DISK] Free C: space = ${freeGB} GB"
    return $freeGB
}

docker builder prune -af | Out-Null
Show-Disk | Out-Null

docker image inspect securescan-iac-heavy:local >$null 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "=== [1/6] Building sidecar-ops ==="
    docker build -f infrastructure/docker/sidecar-ops.Dockerfile `
        -t securescan-iac-heavy:local `
        -t securescan-image:local `
        -t securescan-dast-heavy:local .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker builder prune -af | Out-Null
}

docker image inspect securescan-lang:local >$null 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "=== [2/6] Building sidecar-lang (brakeman, bundler-audit, psalm, cinc-auditor) ==="
    docker build -f infrastructure/docker/sidecar-lang.Dockerfile -t securescan-lang:local .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    docker builder prune -af | Out-Null
    Show-Disk | Out-Null
}

Write-Host "=== [3/6] Building sidecar-ai-mobile-cloud (mobsfscan, presidio, modelscan, promptfoo, garak, pyrit, prowler, scout, steampipe, cartography) ==="
docker build -f infrastructure/docker/sidecar-ai-mobile-cloud.Dockerfile `
    -t securescan-mobile:local `
    -t securescan-ai:local `
    -t securescan-cloud:local .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker builder prune -af | Out-Null
Show-Disk | Out-Null

Write-Host "=== [4/6] Building sidecar-browser (Playwright Chromium DPDP Auditor) ==="
docker build -f infrastructure/docker/sidecar-browser.Dockerfile -t securescan-dast-browser:local .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker builder prune -af | Out-Null
Show-Disk | Out-Null

if ((Show-Disk) -ge 4.5) {
    Write-Host "=== [5/6] Pulling OWASP ZAP stable (securescan-zap:local) ==="
    docker pull ghcr.io/zaproxy/zaproxy:stable
    if ($LASTEXITCODE -eq 0) {
        docker tag ghcr.io/zaproxy/zaproxy:stable securescan-zap:local
    }
}

if ((Show-Disk) -ge 4.5) {
    Write-Host "=== [6/6] Building sidecar-sast-heavy (CodeQL, SpotBugs+FindSecBugs, Joern, Dependency-Check, ScanCode) ==="
    docker build -f infrastructure/docker/sidecar-sast-heavy.Dockerfile -t securescan-sast-heavy:local .
    docker builder prune -af | Out-Null
}

Show-Disk | Out-Null
Write-Host "=== Sidecar builds complete ==="
