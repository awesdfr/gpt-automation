$ErrorActionPreference = 'Stop'
$projectDir = 'C:\Users\37661\Documents\Codex\2026-08-10\bang\work\repo_0810'
$python = Join-Path $projectDir '.venv\Scripts\python.exe'

Set-Location $projectDir
& $python 'start_webui.py' '--no-browser' '--host' '127.0.0.1' '--port' '8765'
