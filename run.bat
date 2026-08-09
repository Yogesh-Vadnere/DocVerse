@echo off
title DocVerse
if not exist ".venv\Scripts\python.exe" (
  echo Creating virtual environment...
  python -m venv .venv
)
echo Installing/refreshing dependencies...
.venv\Scripts\python.exe -m pip install -r requirements.txt
echo Starting DocVerse...
.venv\Scripts\python.exe app.py
pause
