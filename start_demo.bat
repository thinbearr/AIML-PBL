@echo off
rem Starts the demo in the background (no window) at http://127.0.0.1:8000. It keeps running until you log off.
rem Uses the real study when it has been built, otherwise the synthetic one. Stop it from Task Manager (pythonw.exe).
cd /d "%~dp0"
setlocal
set "PYTHONW_EXE=pythonw"
if exist ".venv\Scripts\pythonw.exe" set "PYTHONW_EXE=.venv\Scripts\pythonw.exe"
set "DATASET=synthetic"
if exist "data\processed\real\model.joblib" set "DATASET=real"
start "" /b "%PYTHONW_EXE%" server.py 8000 --no-browser --dataset %DATASET%
echo Demo starting at http://127.0.0.1:8000 (%DATASET% data)
