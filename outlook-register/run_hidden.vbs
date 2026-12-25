Option Explicit

Dim shell, projectDir, pythonExe, command
Set shell = CreateObject("WScript.Shell")

projectDir = "C:\Users\37661\Documents\Codex\2026-08-10\bang\work\repo_0810"
pythonExe = projectDir & "\.venv\Scripts\pythonw.exe"
command = Chr(34) & pythonExe & Chr(34) & " start_webui.py --no-browser --host 127.0.0.1 --port 8765"

shell.CurrentDirectory = projectDir
shell.Run command, 0, True
