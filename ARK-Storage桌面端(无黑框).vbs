Option Explicit

Function PickExe(fso, root, rel)
    Dim p
    p = fso.BuildPath(root, rel)
    If fso.FileExists(p) Then
        PickExe = p
    Else
        PickExe = ""
    End If
End Function

Dim fso, WshShell, scriptDir, root, exePath
Set fso = CreateObject("Scripting.FileSystemObject")
Set WshShell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
root = scriptDir

' Search order: portable ZIP beside this script, then repo build outputs.
exePath = PickExe(fso, root, "ark-storage.exe")
If exePath = "" Then exePath = PickExe(fso, root, "engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe")
If exePath = "" Then exePath = PickExe(fso, root, "engine\target\release\ark-storage.exe")

If exePath = "" Then
    MsgBox "ark-storage.exe was not found." & vbCrLf & vbCrLf & _
        "Searched in order:" & vbCrLf & _
        "  1. <this folder>\ark-storage.exe" & vbCrLf & _
        "  2. <this folder>\engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe" & vbCrLf & _
        "  3. <this folder>\engine\target\release\ark-storage.exe" & vbCrLf & vbCrLf & _
        "Portable release: keep this script next to ark-storage.exe." & vbCrLf & _
        "Source build: open a terminal in engine\ and run cargo build --release", _
        vbExclamation, "ARK-Storage"
    WScript.Quit 1
End If

WshShell.CurrentDirectory = root
WshShell.Run """" & exePath & """ ui", 0, False
