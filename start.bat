@echo off
rem Starts the demo website. server.py is both the backend (API) and the frontend (serves web\).
rem Usage: start.bat [port] [real|synthetic]   default port 8000; default study: real if it has been built.
rem Close this window or press Ctrl+C to stop.
setlocal
cd /d "%~dp0"
set "PORT=%~1"
if "%PORT%"=="" set "PORT=8000"
set "DATASET=%~2"
if "%DATASET%"=="" (
    if exist "data\processed\real\model.joblib" (set "DATASET=real") else (set "DATASET=synthetic")
)
if /i "%DATASET%"=="real" if not exist "data\processed\real\model.joblib" (
    echo [error] The real study is not built. Run: python src\ingest_real.py  then  python run_pipeline.py --dataset real
    pause & exit /b 1
)

set "PYTHON_EXE=python"
if exist ".venv\Scripts\python.exe" (
    set "PYTHON_EXE=.venv\Scripts\python.exe"
) else (
    where python >nul 2>&1 || (echo [error] Python not found on PATH. & pause & exit /b 1)
)
"%PYTHON_EXE%" -c "import numpy, pandas, scipy, sklearn, pyarrow, joblib, yaml, networkx, xgboost; assert sklearn.__version__ == '1.5.1'" >nul 2>&1
if errorlevel 1 (
    echo [setup] Installing the model dependencies into .venv...
    if not exist ".venv\Scripts\python.exe" (
        python -m venv .venv || (echo [error] Virtual environment creation failed. & pause & exit /b 1)
    )
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (echo [error] pip install failed. & pause & exit /b 1)
    set "PYTHON_EXE=.venv\Scripts\python.exe"
)

if not exist "data\processed\model.joblib" (
    echo [setup] Model files missing - running the pipeline first, about 10 minutes...
    "%PYTHON_EXE%" run_pipeline.py || (echo [error] Pipeline failed. & pause & exit /b 1)
)

title AIML-PBL demo (%DATASET% data) - http://127.0.0.1:%PORT%
echo Starting backend + frontend at http://127.0.0.1:%PORT% with the %DATASET% study  (browser opens when it is ready)
"%PYTHON_EXE%" server.py "%PORT%" --dataset %DATASET%
echo.
echo Server stopped.
pause
