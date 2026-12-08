@echo off
if exist "%~dp0.venv\Scripts\python.exe" (
  "%~dp0.venv\Scripts\python.exe" "%~dp0securescan.py" %*
) else (
  python "%~dp0securescan.py" %*
)
