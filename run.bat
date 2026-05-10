@echo off
REM APISecTester v1.0 — Interactive Launcher (Windows)
REM 50 Cybersecurity Apps in 100 Days — Gonzabot

cd /d "%~dp0"

REM Check venv
if not exist "venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found. Please run setup.bat first.
    pause
    exit /b 1
)

echo.
echo   =================================================
echo    APISecTester v1.0 -- Interactive Launcher
echo    OWASP API Security Top 10 2023 Tester
echo   =================================================
echo.

REM Collect target URL
set /p "TARGET=[?] API URL (e.g. https://api.target.com): "
if "%TARGET%"=="" (
    echo [ERROR] URL is required.
    pause
    exit /b 1
)

REM Auth type
echo.
echo   Auth types: none / bearer / apikey / basic
set /p "AUTH_TYPE=[?] Auth type [bearer]: "
if "%AUTH_TYPE%"=="" set AUTH_TYPE=bearer

REM Auth credentials
set TOKEN_ARG=
set APIKEY_HEADER_ARG=
set APIKEY_VALUE_ARG=
set USER_ARG=
set PASS_ARG=

if "%AUTH_TYPE%"=="bearer" (
    set /p "TOKEN=[?] Bearer token (JWT): "
    if not "!TOKEN!"=="" set TOKEN_ARG=--token "!TOKEN!"
)
if "%AUTH_TYPE%"=="apikey" (
    set /p "APIKEY_HDR=[?] API Key header name [X-API-Key]: "
    if "!APIKEY_HDR!"=="" set APIKEY_HDR=X-API-Key
    set /p "APIKEY_VAL=[?] API Key value: "
    set APIKEY_HEADER_ARG=--apikey-header "!APIKEY_HDR!"
    set APIKEY_VALUE_ARG=--apikey-value "!APIKEY_VAL!"
)
if "%AUTH_TYPE%"=="basic" (
    set /p "BUSER=[?] Username: "
    set /p "BPASS=[?] Password: "
    set USER_ARG=--username "!BUSER!"
    set PASS_ARG=--password "!BPASS!"
)

REM Endpoints (loop)
echo.
echo   Add endpoints to test. Press Enter with no input when done.
echo   Format: METHOD /path   (e.g. GET /api/users/{id})
set ENDPOINT_ARGS=
:endpoint_loop
set /p "EP=[?] Endpoint (or Enter to skip): "
if "%EP%"=="" goto endpoints_done
set ENDPOINT_ARGS=%ENDPOINT_ARGS% --endpoint "%EP%"
goto endpoint_loop
:endpoints_done

REM BOLA IDs
echo.
set /p "USER_ID=[?] Your User ID (for BOLA test, e.g. 1001): "
set /p "ALT_ID=[?] Another User ID (for BOLA test, e.g. 1002): "
set USER_ID_ARG=
set ALT_ID_ARG=
if not "%USER_ID%"=="" set USER_ID_ARG=--user-id "%USER_ID%"
if not "%ALT_ID%"=="" set ALT_ID_ARG=--alt-user-id "%ALT_ID%"

REM Checks
echo.
set /p "CHECKS=[?] Checks to run (e.g. API1,API4,API8 or Enter for all): "
set CHECKS_ARG=
if not "%CHECKS%"=="" set CHECKS_ARG=--checks "%CHECKS%"

REM Export
echo.
echo   Export formats: json / html / all / n (no export)
set /p "EXPORT=[?] Export report? [html]: "
if "%EXPORT%"=="" set EXPORT=html
set EXPORT_ARG=
if not "%EXPORT%"=="n" set EXPORT_ARG=--export %EXPORT%

REM Build command
set CMD=venv\Scripts\python apisectester.py --url "%TARGET%" --auth %AUTH_TYPE%
set CMD=%CMD% %TOKEN_ARG% %APIKEY_HEADER_ARG% %APIKEY_VALUE_ARG%
set CMD=%CMD% %USER_ARG% %PASS_ARG%
set CMD=%CMD% %ENDPOINT_ARGS%
set CMD=%CMD% %USER_ID_ARG% %ALT_ID_ARG%
set CMD=%CMD% %CHECKS_ARG% %EXPORT_ARG%

echo.
echo ===================================================
echo  Running: %CMD%
echo ===================================================
echo.

%CMD%

echo.
echo ===================================================
set /p "AGAIN=[?] Run another scan? (y/n) [n]: "
if /i "%AGAIN%"=="y" goto :eof
pause