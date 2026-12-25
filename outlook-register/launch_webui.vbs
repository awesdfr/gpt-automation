Option Explicit

Dim shell, projectDir, pythonExe, command, appUrl, healthUrl, readyUrl, i
Set shell = CreateObject("WScript.Shell")

projectDir = "C:\Users\37661\Documents\Codex\2026-08-10\bang\work\repo_0810"
pythonExe = projectDir & "\.venv\Scripts\python.exe"
appUrl = "http://127.0.0.1:8765/"
readyUrl = appUrl & "api/ready"

If Not IsServiceReady(readyUrl) Then
    command = Chr(34) & pythonExe & Chr(34) & _
        " start_webui.py --no-browser --host 127.0.0.1 --port 8765"
    shell.CurrentDirectory = projectDir
    shell.Run command, 0, False

    For i = 1 To 60
        WScript.Sleep 250
        If IsServiceReady(readyUrl) Then Exit For
    Next
End If

shell.Run appUrl, 1, False

Function IsServiceReady(url)
    Dim request
    On Error Resume Next
    Set request = CreateObject("WinHttp.WinHttpRequest.5.1")
    request.SetTimeouts 500, 500, 500, 500
    request.Open "GET", url, False
    request.Send
    IsServiceReady = (Err.Number = 0 And request.Status = 200)
    Set request = Nothing
    Err.Clear
    On Error GoTo 0
End Function
