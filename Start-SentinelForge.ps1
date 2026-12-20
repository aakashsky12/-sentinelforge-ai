param([int]$Port = 8000)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "sentinelforge\backend")
if (!(Test-Path "venv\Scripts\python.exe")) {
    py -3.11 -m venv venv
    if ($LASTEXITCODE -ne 0) {
        py -3.12 -m venv venv
        if ($LASTEXITCODE -ne 0) { throw "Python 3.11 or 3.12 is required." }
    }
}
$python = (Resolve-Path "venv\Scripts\python.exe").Path
& $python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }
if (!(Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    $key = & $python -c "import secrets; print(secrets.token_urlsafe(64))"
    (Get-Content ".env") -replace '^JWT_SECRET_KEY=.*$', "JWT_SECRET_KEY=$key" | Set-Content ".env"
    Remove-Variable key
}
& $python -m alembic upgrade head
if ($LASTEXITCODE -ne 0) { throw "Database migration failed." }
$worker = Start-Process -FilePath $python -ArgumentList "-m","app.workers.scan_worker" -NoNewWindow -PassThru
try {
    Write-Host "Open http://127.0.0.1:$Port in Chrome. Press Ctrl+C to stop."
    & $python -m uvicorn app.main:app --host 127.0.0.1 --port $Port
} finally {
    if (!$worker.HasExited) { Stop-Process -Id $worker.Id -ErrorAction SilentlyContinue }
}
