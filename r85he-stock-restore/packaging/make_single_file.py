#!/usr/bin/env python3
"""Build ONE double-clickable R85HE-Stock-Restore.bat.

The tool (stock_restore.py + restore_core + stock image) is
zipped, base64-encoded and embedded in the .bat. On Windows,
double-clicking it checks Python, extracts itself to
%LOCALAPPDATA%\\R85HE-Stock-Restore\\app via PowerShell, and
runs the restore. This is the file to attach to a GitHub
release and link to people with a stuck keyboard.
"""
import base64
import hashlib
import io
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.expanduser(
    "~/workspace/your_files/R85HE-Stock-Restore.bat")
SKIP_DIRS = {".github", "tests", "__pycache__", "docs",
             "packaging"}
INCLUDE = ("stock_restore.py", "R85HE-Stock-Restore.bat",
           "README.md", "LICENSE", "requirements.txt")

HEADER = r"""@echo off
rem ============================================================
rem  R85HE Stock Restore - ONE FILE. Double-click me.
rem  Puts the exact factory firmware back on an Attack Shark
rem  R85HE (device ID 3123) - for dark / stuck keyboards and
rem  interrupted updates. No custom firmware, nothing else.
rem  Needs Python 3.10+ from python.org (tick "Add to PATH").
rem ============================================================
setlocal
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY (
  where python >nul 2>nul && set PY=python
)
if not defined PY (
  echo.
  echo   Python was not found on this computer.
  echo   This tool needs Python 3.10 or newer - it is free:
  echo.
  echo       https://www.python.org/downloads/
  echo.
  echo   During install, tick "Add python.exe to PATH",
  echo   then double-click this file again.
  echo.
  start "" "https://www.python.org/downloads/"
  pause
  exit /b 1
)
set "DEST=%LOCALAPPDATA%\R85HE-Stock-Restore\app"
echo Unpacking R85HE Stock Restore to "%DEST%" ...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$lines = Get-Content -LiteralPath '%~f0';" ^
  "$i = [Array]::IndexOf($lines, '::PAYLOAD-BEGIN');" ^
  "if ($i -lt 0) { Write-Host 'Payload missing - file damaged.'; exit 1 };" ^
  "$b64 = ($lines[($i+1)..($lines.Count-1)] -join '') -replace '::PAYLOAD-END.*','';" ^
  "$zip = Join-Path $env:TEMP 'r85he-stock-restore-payload.zip';" ^
  "[IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String($b64));" ^
  "Expand-Archive -LiteralPath $zip -DestinationPath $env:DEST -Force;" ^
  "Remove-Item $zip -Force"
if %errorlevel% neq 0 (
  echo.
  echo Unpacking failed. Try downloading R85HE-Stock-Restore.bat again.
  pause
  exit /b 1
)
cd /d "%DEST%"
call "R85HE-Stock-Restore.bat" %*
endlocal
exit /b %errorlevel%
::PAYLOAD-BEGIN
"""


def build_payload():
    buf = io.BytesIO()
    names = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in INCLUDE:
            path = os.path.join(ROOT, name)
            if os.path.isfile(path):
                z.write(path, name)
                names.append(name)
        for sub in ("restore_core", "firmware"):
            for dirpath, dirnames, filenames in os.walk(
                    os.path.join(ROOT, sub)):
                dirnames[:] = sorted(
                    d for d in dirnames if d not in SKIP_DIRS)
                for name in sorted(filenames):
                    if name.endswith(".pyc"):
                        continue
                    path = os.path.join(dirpath, name)
                    rel = os.path.relpath(path, ROOT)
                    z.write(path, rel)
                    names.append(rel)
    return buf.getvalue(), names


def main():
    payload, names = build_payload()
    b64 = base64.b64encode(payload).decode()
    lines = [b64[i:i + 100] for i in range(0, len(b64), 100)]
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\r\n") as fh:
        fh.write(HEADER.replace("\n", "\r\n"))
        fh.write("\r\n".join(lines))
        fh.write("\r\n::PAYLOAD-END\r\n")
    digest = hashlib.sha256(open(OUT, "rb").read()).hexdigest()
    print(f"payload files: {len(names)}: {names}")
    print(f"payload zip bytes: {len(payload)}")
    print(f"single file: {OUT} ({os.path.getsize(OUT)} bytes)")
    print(f"sha256: {digest}")


if __name__ == "__main__":
    main()
