@echo off
rem Launcher for the ccr engine (consensus-code-repair) on Windows.
rem Uses a prebuilt binary when present, otherwise builds it once with cargo.
rem   <skill-dir>\scripts\ccr.cmd scan . scan_findings.json
setlocal
set "SKILL_DIR=%~dp0.."

if exist "%SKILL_DIR%\bin\ccr.exe" goto run_bin
if exist "%SKILL_DIR%\target\release\ccr.exe" goto run_target

where cargo >nul 2>nul
if errorlevel 1 if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>nul
if errorlevel 1 goto no_cargo

echo ccr: building release binary (first run only)... 1>&2
cargo build --release --quiet --manifest-path "%SKILL_DIR%\Cargo.toml" 1>&2
if errorlevel 1 exit /b %errorlevel%
goto run_target

:run_bin
"%SKILL_DIR%\bin\ccr.exe" %*
exit /b %errorlevel%

:run_target
"%SKILL_DIR%\target\release\ccr.exe" %*
exit /b %errorlevel%

:no_cargo
echo ccr: no prebuilt binary in %SKILL_DIR%\bin and cargo is not installed. 1>&2
echo      Install Rust from https://rustup.rs (or download a release binary into %SKILL_DIR%\bin) and retry. 1>&2
exit /b 127
