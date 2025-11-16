@echo off
echo Starting Security Triage Frontend Dashboard...
cd /d %~dp0
streamlit run frontend/app.py
pause

