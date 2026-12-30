@echo off
chcp 65001 >nul
title EdgeTools Traffic WebUI
node "%~dp0webui\server.mjs" --open
pause
