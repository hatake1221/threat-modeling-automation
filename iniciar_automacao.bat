@echo off
chcp 65001 >nul
title Threat Modeling Studio - Ollama Qwen 14B
echo =======================================================
echo    🛡️ Iniciando Threat Modeling Studio Local...
echo =======================================================
echo.
cd /d "%~dp0"
python main.py --ui
pause
