@echo off
REM APISecTester v1.0 — Setup Script (Windows)
REM 50 Cybersecurity Apps in 100 Days — Gonzabot

echo.
echo   =================================================
echo    APISecTester v1.0 -- Setup
echo    OWASP API Security Top 10 2023 Tester
echo   =================================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    echo         Download it from: https://www.python.org/downloads/
    echo         Make sure to check "Add Python to PATH" during install.
    pause
    exit /b 1
)

for /f "tokens=2" %%v in ('python --version 2^>^&1') do set PY_VER=%%v
echo [OK] Python version: %PY_VER%

REM Create venv if not exists
if not exist "%~dp0venv\" (
    echo [*] Creating virtual environment...
    python -m venv "%~dp0venv"
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
    echo [*] Installing dependencies...
    "%~dp0venv\Scripts\pip.exe" install --quiet requests rich urllib3
    if errorlevel 1 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
    echo [OK] Dependencies installed: requests, rich, urllib3
) else (
    echo [OK] Virtual environment already exists.
    echo [*] Updating dependencies...
    "%~dp0venv\Scripts\pip.exe" install --quiet --upgrade requests rich urllib3
)

REM Create reports directory
if not exist "%~dp0reports\" (
    mkdir "%~dp0reports"
)
echo [OK] reports\ directory ready.

echo.
echo ===================================================
echo  Setup complete! Quick start examples:
echo ===================================================
echo.
echo   # Bearer token scan
echo   venv\Scripts\python apisectester.py ^
echo     --url https://api.target.com ^
echo     --auth bearer --token YOUR_TOKEN ^
echo     --endpoint "GET /api/users/{id}" ^
echo     --user-id 1001 --alt-user-id 1002 ^
echo     --export html
echo.
echo   # From config file
echo   venv\Scripts\python apisectester.py --config target.json
echo.
echo   # Interactive launcher: run.bat
echo.
echo   [WARNING] For authorized security testing only.
echo.
pause