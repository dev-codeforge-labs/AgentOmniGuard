@echo off
setlocal enabledelayedexpansion

REM ============================================================================
REM AgentOmniGuard release build script (Windows)
REM Usage:
REM   build.cmd                  -> builds v1.0.0 (runs tests + all 4 archives)
REM   build.cmd 1.2.3            -> builds v1.2.3
REM   build.cmd 1.2.3 --skip-tests
REM   build.cmd --skip-tests
REM ============================================================================

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
pushd "%ROOT_DIR%" || exit /b 1

set "VERSION=1.0.0"
set "SKIP_TESTS=0"

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--skip-tests" (
    set "SKIP_TESTS=1"
) else if /i "%~1"=="-h" (
    goto :usage
) else if /i "%~1"=="--help" (
    goto :usage
) else (
    set "VERSION=%~1"
)
shift
goto :parse_args

:args_done
set "CGO_ENABLED=0"
set "AOG_BUILD_TAGS=grammar_subset,grammar_subset_java,grammar_subset_c_sharp,grammar_subset_python,grammar_subset_rust,grammar_subset_typescript,grammar_subset_tsx,grammar_subset_javascript,grammar_subset_angular,grammar_subset_html,grammar_subset_sql"
set "LDFLAGS=-s -w -X github.com/dev-codeforge-labs/agentomniguard/internal/cli.Version=%VERSION%"
set "DIST_DIR=%ROOT_DIR%\dist"
set "STAGE_DIR=%DIST_DIR%\stage"

echo [AgentOmniGuard] Building release deliverables v%VERSION% (CGO_ENABLED=0)...

if "%SKIP_TESTS%"=="0" (
    echo [1/3] Running test suite...
    go test -count=1 -tags "%AOG_BUILD_TAGS%" ./...
    if errorlevel 1 (
        echo ERROR: go test failed. Aborting release build.
        popd
        exit /b 1
    )
) else (
    echo [1/3] Skipping tests.
)

echo [2/3] Cross-compiling and packaging 4 targets...
if exist "%DIST_DIR%" rmdir /s /q "%DIST_DIR%"
mkdir "%STAGE_DIR%" || (popd & exit /b 1)

call :build_target windows amd64 .exe zip
if errorlevel 1 goto :fail
call :build_target linux amd64 "" tar.gz
if errorlevel 1 goto :fail
call :build_target linux arm64 "" tar.gz
if errorlevel 1 goto :fail
call :build_target darwin arm64 "" tar.gz
if errorlevel 1 goto :fail

rmdir /s /q "%STAGE_DIR%"

echo [3/3] Generating SHA256SUMS.txt...
powershell -NoProfile -Command "$out = Join-Path '%DIST_DIR%' 'SHA256SUMS.txt'; Get-ChildItem '%DIST_DIR%' -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object Name | ForEach-Object { $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); '{0}  {1}' -f $h, $_.Name } | Set-Content -Encoding Ascii $out"
if errorlevel 1 goto :fail

echo.
echo Release deliverables ready in %DIST_DIR%:
dir /b "%DIST_DIR%"
echo.
type "%DIST_DIR%\SHA256SUMS.txt"

popd
exit /b 0

:build_target
set "GOOS=%~1"
set "GOARCH=%~2"
set "EXT=%~3"
set "ARCHIVE_EXT=%~4"
set "PKG_NAME=agentomniguard-%VERSION%-%GOOS%-%GOARCH%"
set "PKG_DIR=%STAGE_DIR%\%PKG_NAME%"

echo   -^> %GOOS%/%GOARCH% (%PKG_NAME%.%ARCHIVE_EXT%)
mkdir "%PKG_DIR%\docs" || exit /b 1

go build -tags "%AOG_BUILD_TAGS%" -ldflags "%LDFLAGS%" -o "%PKG_DIR%\agentomniguard%EXT%" ./cmd/agentomniguard
if errorlevel 1 (
    echo ERROR: go build failed for %GOOS%/%GOARCH%.
    exit /b 1
)

copy /y "%ROOT_DIR%\README.md" "%PKG_DIR%\" >nul
copy /y "%ROOT_DIR%\LICENSE" "%PKG_DIR%\" >nul
copy /y "%ROOT_DIR%\NOTICE" "%PKG_DIR%\" >nul
copy /y "%ROOT_DIR%\docs\USAGE.md" "%PKG_DIR%\docs\" >nul
copy /y "%ROOT_DIR%\docs\RULES.md" "%PKG_DIR%\docs\" >nul

if /i "%ARCHIVE_EXT%"=="zip" (
    tar -a -cf "%DIST_DIR%\%PKG_NAME%.zip" -C "%STAGE_DIR%" "%PKG_NAME%"
    if errorlevel 1 exit /b 1
) else (
    tar -czf "%DIST_DIR%\%PKG_NAME%.tar.gz" -C "%STAGE_DIR%" "%PKG_NAME%"
    if errorlevel 1 exit /b 1
)
exit /b 0

:usage
echo Usage: build.cmd [version] [--skip-tests]
echo   Example: build.cmd 1.0.0
popd
exit /b 0

:fail
echo ERROR: Release build failed.
popd
exit /b 1
