@echo off
echo ========================================
echo Security Triage System - Startup
echo ========================================
echo.
echo Starting Backend API in new window...
start "Security Triage Backend" cmd /k "cd /d %~dp0 && python backend/main.py"
echo Waiting 3 seconds for backend to start...
timeout /t 3 /nobreak >nul
echo.
echo Starting Frontend Dashboard in new window...
start "Security Triage Frontend" cmd /k "cd /d %~dp0 && streamlit run frontend/app.py"
echo.
echo ========================================
echo System started!
echo ========================================
echo Backend API: http://localhost:5000
echo Frontend Dashboard: http://localhost:8501
echo.
echo Note: Keep both windows open. Close them to stop the servers.
echo.
pause
