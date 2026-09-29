@echo off
setlocal
cd /d "%~dp0"
py -3 --version >nul 2>&1
if errorlevel 1 (
  echo Python 3 is required. Install Python 3.11 or 3.12 x64 from python.org with Tcl/Tk.
  exit /b 1
)
if not exist ".venv-build\Scripts\python.exe" (
  py -3 -m venv .venv-build
  if errorlevel 1 exit /b 1
)
".venv-build\Scripts\python.exe" -m pip install -e ".[build]"
if errorlevel 1 exit /b 1
".venv-build\Scripts\python.exe" -m unittest discover -s tests
if errorlevel 1 exit /b 1
".venv-build\Scripts\python.exe" -c "from tkinterdnd2 import TkinterDnD; from bmc_analyzer.gui import AnalyzerApp; r=TkinterDnD.Tk(); r.withdraw(); a=AnalyzerApp(r, True); r.update(); r.destroy(); print('TkDnD GUI smoke test passed')"
if errorlevel 1 exit /b 1
".venv-build\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed --name DP2220-BMC-Analyzer --additional-hooks-dir packaging\hooks launch_gui.py
if errorlevel 1 exit /b 1
echo EXE ready: %CD%\dist\DP2220-BMC-Analyzer.exe
echo RAR/7z require a local 7-Zip installation. ZIP/TAR work without it.
