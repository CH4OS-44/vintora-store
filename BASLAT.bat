@echo off
cd /d "%~dp0"
py -m pip install -r requirements.txt
if errorlevel 1 goto end
set /p VINTORA_PASSWORD=Yonetici sifresi (en az 12 karakter): 
start "" http://127.0.0.1:5000
py app.py
:end
pause
