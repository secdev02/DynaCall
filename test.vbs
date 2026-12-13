' ---------------------------------------------------------------------------
'  test.vbs - self-test for DynaCall (x86 and x64)
'
'    %windir%\SysWOW64\cscript.exe //nologo test.vbs      32-bit host
'    %windir%\System32\cscript.exe //nologo test.vbs      64-bit host
'
'  /regfree  load bin\x86 or bin\x64 through DynaCall.manifest instead of
'            the registry (no regsvr32 needed)
'  /nomsg    skip the message box
' ---------------------------------------------------------------------------
Option Explicit

Dim fso, here, arch, actCtx, w, ok, n, buf, size, h, p, r, ini, f, failures
Dim code, mem, cb, cbCount

Set fso = CreateObject("Scripting.FileSystemObject")
here = fso.GetParentFolderName(WScript.ScriptFullName)
arch = CreateObject("WScript.Shell").Environment("Process")("PROCESSOR_ARCHITECTURE")
failures = 0

If WScript.Arguments.Named.Exists("regfree") Then
    Set actCtx = CreateObject("Microsoft.Windows.ActCtx")
    If UCase(arch) = "X86" Then
        actCtx.Manifest = fso.BuildPath(here, "bin\x86\DynaCall.manifest")
    Else
        actCtx.Manifest = fso.BuildPath(here, "bin\x64\DynaCall.manifest")
    End If
    Set w = actCtx.CreateObject("DynamicWrapper")
    WScript.Echo "Host " & arch & ", registration-free"
Else
    Set w = CreateObject("DynamicWrapper")
    WScript.Echo "Host " & arch & ", registered"
End If

' 1. No parameters, unsigned result
ok = w.Register("kernel32.dll", "GetTickCount", "r=u")
Report "GetTickCount = " & w.GetTickCount(), ok

' 2. Unicode string parameter
ok = w.Register("kernel32.dll", "lstrlenW", "i=w", "r=l")
Report "lstrlenW(""DynaCall"") = 8", ok And w.lstrlenW("DynaCall") = 8

' 3. cdecl C runtime function with doubles
ok = w.Register("msvcrt.dll", "pow", "i=dd", "f=c", "r=d")
Report "pow(2, 10) = 1024", ok And w.pow(2, 10) = 1024

' 4. Handles and pointers (pointer-sized on both)
ok = w.Register("kernel32.dll", "GetModuleHandleW", "i=w", "r=h")
h = w.GetModuleHandleW("kernel32.dll")
ok = ok And w.Register("kernel32.dll", "GetProcAddress", "i=hs", "r=p")
p = w.GetProcAddress(h, "GetTickCount")
Report "GetModuleHandleW and GetProcAddress (" & h & ", " & p & ")", ok And h <> 0 And p <> 0

' 5. 64-bit integers on both
ok = w.Register("msvcrt.dll", "_abs64", "i=q", "f=c", "r=q")
Report "_abs64(-5000000000000) = 5000000000000", ok And w._abs64(-5000000000000) = 5000000000000

' 6. By-reference string (r) and DWORD (n)
ok = w.Register("kernel32.dll", "GetComputerNameA", "i=rn", "r=l")
buf = Space(64)
size = 64
r = w.GetComputerNameA(buf, size)
Report "GetComputerNameA: """ & buf & """, size " & size, ok And r <> 0 And size = Len(buf)

' 7. The example from the original DynaCall page, buffer as r
ok = w.Register("kernel32.dll", "GetPrivateProfileString", "i=sssrls", "r=l")
ini = fso.BuildPath(fso.GetSpecialFolder(2), "dynacall_test.ini")
Set f = fso.CreateTextFile(ini, True)
f.WriteLine "[Demo]"
f.WriteLine "Greeting=Hello from an INI file"
f.Close
buf = Space(255)
n = w.GetPrivateProfileString("Demo", "Greeting", "(default)", buf, 255, ini)
Report "INI value: " & buf, n = 22 And buf = "Hello from an INI file"
fso.DeleteFile ini

' 8. Varargs function (f=v) with a by-reference buffer
ok = w.Register("user32.dll", "wsprintfA", "i=rsll", "f=v", "r=l")
buf = Space(64)
n = w.wsprintfA(buf, "%d-%d", 12, -34)
Report "wsprintfA: " & buf, ok And buf = "12--34" And n = 6

' 9. LastError
ok = w.Register("kernel32.dll", "GetFileAttributesW", "i=w", "r=l")
r = w.GetFileAttributesW("C:\does\not\exist.txt")
Report "LastError after a failed call = 3: " & w.LastError, r = -1 And w.LastError = 3

' 10. Null passes a NULL pointer
ok = w.Register("kernel32.dll", "GetModuleHandleA", "i=s", "r=h")
Report "GetModuleHandleA(Null) returns the host module", ok And w.GetModuleHandleA(Null) <> 0

' 11. A crash in the called function becomes a script error
ok = w.Register("msvcrt.dll", "memset", "i=plp", "f=c", "r=p")
On Error Resume Next
w.memset 16, 0, 64
r = Err.Number
WScript.Echo "      Err.Number = " & Hex(r) & ", " & Err.Description
On Error GoTo 0
Report "Access violation caught (C0000005)", Hex(r) = "C0000005"

' 12. Still usable after the crash
Report "Calls work after the crash", w.lstrlenW("ok") = 2

' 13. Message box
ok = w.Register("user32.dll", "MessageBoxW", "i=hwwu", "r=l")
If WScript.Arguments.Named.Exists("nomsg") Then
    WScript.Echo "      (message box skipped)"
Else
    Report "MessageBoxW returned IDOK", w.MessageBoxW(0, "DynaCall works.", "test.vbs", 64) = 1
End If

' 14. Missing function
Report "NoSuchFunction rejected", Not w.Register("kernel32.dll", "NoSuchFunction", "r=l")

' 15. Bitness
If UCase(arch) = "X86" Then
    Report "Bitness = 32", w.Bitness = 32
Else
    Report "Bitness = 64", w.Bitness = 64
End If

' 16. RegisterCode: the Multiply example from the DynamicWrapperX documentation
If w.Bitness = 32 Then
    code = "8B442404F76C2408C3"
Else
    code = "4889C8 (mov rax,rcx) 48F7EA (imul rdx) C3 (ret)"
End If
p = w.RegisterCode(code, "Multiply", "i=ll", "r=l")
Report "RegisterCode: Multiply(5, 4) = 20", p <> 0 And w.Multiply(5, 4) = 20

' 17. RegisterCode with only the code (; comments), then RegisterAddr on it
If w.Bitness = 32 Then
    code = "8B442404 ; mov eax,[esp+4]" & vbLf & "F76C2408 ; imul dword [esp+8]" & vbLf & "C3       ; ret"
Else
    code = "4889C8 ; mov rax,rcx" & vbLf & "48F7EA ; imul rdx" & vbLf & "C3     ; ret"
End If
p = w.RegisterCode(code)
ok = w.RegisterAddr(p, "Times", "i=ll", "r=l")
Report "RegisterCode(code) returns an address; RegisterAddr: Times(6, 7) = 42", p <> 0 And ok And w.Times(6, 7) = 42
Report "Invalid hex code is rejected", w.RegisterCode("4889C") = 0

' 18. RegisterAddr with the address of an API function
p = w.GetProcAddress(w.GetModuleHandleW("kernel32.dll"), "lstrlenW")
ok = w.RegisterAddr(p, "LengthByAddress", "i=w", "r=l")
Report "RegisterAddr: LengthByAddress(""abc"") = 3", ok And w.LengthByAddress("abc") = 3

' 19. MemAlloc, StrGet, MemFree
mem = w.MemAlloc(256)
ok = w.Register("kernel32.dll", "lstrcpyW", "i=pw", "r=p") And w.Register("kernel32.dll", "lstrcpyA", "i=ps", "r=p")
w.lstrcpyW mem, "wide text"
r = w.StrGet(mem)
w.lstrcpyA mem, "ansi text"
Report "MemAlloc and StrGet (w, s)", ok And mem <> 0 And r = "wide text" And w.StrGet(mem, "s") = "ansi text"
w.MemFree mem

' 20. RegisterCallback, stdcall: EnumWindows, stopped after 3 windows
ok = w.Register("user32.dll", "EnumWindows", "i=pp", "r=l")
cb = w.RegisterCallback(GetRef("CountWindow"), "i=hp", "r=l")
cbCount = 0
w.EnumWindows cb, 0
Report "RegisterCallback: EnumWindows called back " & cbCount & " time(s)", ok And cb <> 0 And cbCount >= 1 And cbCount <= 3

' 21. RegisterCallback, cdecl: qsort from the C runtime sorts four bytes
ok = w.Register("msvcrt.dll", "qsort", "i=pppp", "f=c")
cb = w.RegisterCallback(GetRef("CompareBytes"), "i=pp", "r=l", "f=c")
mem = w.MemAlloc(16)
w.lstrcpyA mem, "dbca"
w.qsort mem, 4, 1, cb
Report "RegisterCallback (f=c): qsort sorted ""dbca"" to """ & w.StrGet(mem, "s") & """", ok And w.StrGet(mem, "s") = "abcd"
w.MemFree mem

WScript.Echo failures & " failure(s)"
WScript.Quit failures

Function CountWindow(hwnd, lparam)
    cbCount = cbCount + 1
    If cbCount < 3 Then CountWindow = 1 Else CountWindow = 0
End Function

Function CompareBytes(a, b)
    CompareBytes = Asc(w.StrGet(a, "s")) - Asc(w.StrGet(b, "s"))
End Function

Sub Report(text, passed)
    If passed Then
        WScript.Echo "PASS  " & text
    Else
        WScript.Echo "FAIL  " & text
        failures = failures + 1
    End If
End Sub
