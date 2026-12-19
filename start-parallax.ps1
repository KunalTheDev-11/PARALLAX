Set-Location $PSScriptRoot
Start-Process "http://127.0.0.1:8765"
if (Test-Path ".\.venv\Scripts\python.exe") {
  & ".\.venv\Scripts\python.exe" server.py
} else {
  python server.py
}
