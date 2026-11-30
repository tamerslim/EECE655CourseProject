@echo off
setlocal enabledelayedexpansion

REM This code was AI generated (Claude) based on ech_probe_core_library.py 


REM EECE655 - ECH probe matrix runner (WINDOWS client)
REM   run_matrix.bat <target> <attacker-mode> [repeats]
REM     target        : cloudflare | bye
REM     attacker-mode : transparent | active-full | active-partial
REM     repeats       : N per (browser,dns) combo (default 1)
REM
REM Run from an ELEVATED (Administrator) prompt - tshark/Npcap + the HKLM policy
REM writes both need admin. The attacker mode is set EXTERNALLY on Kali.

set "PY=C:\ech\ech-venv\Scripts\python.exe"
set "LAUNCHER=C:\ech\ech_probe_launcher.py"
set "OUTDIR=%USERPROFILE%\Desktop\results"
set "BROWSERS=firefox chrome edge"
set "DNSES=plain doh-optional doh-strict"

set "TKEY=%~1"
set "MODE=%~2"
set "REPEATS=%~3"
if "%REPEATS%"=="" set "REPEATS=1"

if /i "%TKEY%"=="cloudflare" (
  set "URL=https://crypto.cloudflare.com/"
  set "HOST=crypto.cloudflare.com"
) else if /i "%TKEY%"=="bye" (
  set "URL=https://bye.ad"
  set "HOST=bye.ad"
) else (
  echo target must be: cloudflare ^| bye
  exit /b 1
)

if /i not "%MODE%"=="transparent" if /i not "%MODE%"=="active-full" if /i not "%MODE%"=="active-partial" (
  echo attacker-mode must be: transparent ^| active-full ^| active-partial
  exit /b 1
)

set "CSV=%OUTDIR%\results_%TKEY%_%MODE%.csv"
echo [*] target = %TKEY%  (%URL%)
echo [*] host   = %HOST%
echo [*] mode   = %MODE%   -^>   %CSV%
echo [!] Make sure the Kali attacker is set to: %MODE%
set /p "ANS=    Kali ready in '%MODE%' mode? [y/N] "
if /i not "%ANS%"=="y" (
  echo [*] Aborted - set the attacker to '%MODE%', then re-run.
  exit /b 1
)
echo.

del "%CSV%" 2>nul

for %%b in (%BROWSERS%) do (
  for %%d in (%DNSES%) do (
    echo === %%b / %%d ===
    "%PY%" "%LAUNCHER%" --attacker %MODE% --browser %%b --dns %%d --repeats %REPEATS% --target "%URL%" --host "%HOST%" --note "%TKEY%/%MODE%" --csv "%CSV%"
    echo.
  )
)

echo [*] Done -^> %CSV%
endlocal
