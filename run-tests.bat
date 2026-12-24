@echo off
chcp 65001 >nul
title SNiBypass - tests
cd /d "%~dp0"
python -m pip install -q -r requirements-dev.txt
python -m unittest discover -s tests -v
echo.
pause
