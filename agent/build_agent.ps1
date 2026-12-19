# Build a single-file agent executable (run on a Windows build machine with Python 3.10+)
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --name zentcore-agent --hidden-import watchdog.observers --hidden-import winreg agent.py
Write-Host "Built: dist\zentcore-agent.exe  (code-sign it before wide deployment)"
