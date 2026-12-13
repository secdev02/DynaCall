# DynaCall

Call functions in any Windows DLL from VBScript or JScript.

DynaCall is a small COM object, ProgID `DynamicWrapper`, written in NASM assembly for 32-bit (x86) and 64-bit (x64) Windows. It is a modern rewrite of the classic **DynaWrap / dynacall.dll** component, and scripts written for that component run unchanged.

```vbscript
Set w = CreateObject("DynamicWrapper")
w.Register "user32.dll", "MessageBoxW", "i=hwwu", "r=l"
w.MessageBoxW 0, "Hello from a DLL call", "DynaCall", 64
```

**Features**

- One script works in 32-bit and 64-bit script hosts. Both DLLs share one CLSID and ProgID.
- Correct calls on both platforms: stdcall and cdecl on x86; the full Windows x64 convention (register and XMM arguments, shadow space, alignment) on x64. Varargs functions work too.
- 64-bit integers, by-reference strings and numbers, and `GetLastError` captured right after each call.
- A crash inside the called function becomes a script error instead of killing the script host.
- Script functions as **callbacks** for API functions (`EnumWindows`, `qsort`, ...), **machine code** from a hex string, and functions registered **by address**.
- No C runtime and no dependencies beyond `kernel32`, `oleaut32`, `advapi32` and `user32`. Each DLL is 12 to 17 KB.
- Works registered or **registration-free** (with a manifest).

---

## Contents

1. [Repository layout](#1-repository-layout)
2. [Building](#2-building)
3. [Installing](#3-installing)
4. [Script reference](#4-script-reference)
5. [Examples](#5-examples)
6. [Testing](#6-testing)
7. [How it works](#7-how-it-works)
8. [Limitations and security](#8-limitations-and-security)
9. [Troubleshooting](#9-troubleshooting)
10. [Credits](#10-credits)

---

## 1. Repository layout

| File | Purpose |
|---|---|
| `src/x86.asm` | 32-bit source (NASM) |
| `src/x64.asm` | 64-bit source (NASM) |
| `DynaCall.def` | Export list for the linker |
| `DynaCall.manifest` | Manifest for registration-free use, copied next to each DLL |
| `build.sh` | Builds both DLLs into `bin/x86` and `bin/x64` |
| `test.vbs` | Self-test for either host, registered or registration-free |

The build output (`bin/`) is not tracked by git.

---

## 2. Building

### Requirements

- **NASM** 2.14 or later: <https://www.nasm.us/>
- **LLVM** 15 or later, for `lld-link` and `llvm-dlltool`: <https://llvm.org/> (on Windows: `winget install LLVM.LLVM`)
- **bash**: on Windows, the Git Bash that comes with Git for Windows.

No Visual Studio, Windows SDK or MinGW is needed. `build.sh` generates the few import libraries it needs from a list of the functions it uses.

### Build

```sh
./build.sh
```

Point the script at tools that are not on the `PATH` with environment variables:

```sh
NASM="/c/Users/Tester/AppData/Local/bin/NASM/nasm.exe" \
LLD_LINK="/c/Program Files/LLVM/bin/lld-link.exe" \
DLLTOOL="/c/Program Files/LLVM/bin/llvm-dlltool.exe" ./build.sh
```

Output:

```
bin/x86/DynaCall.dll        bin/x86/DynaCall.manifest
bin/x64/DynaCall.dll        bin/x64/DynaCall.manifest
```

Builds are reproducible (`-Brepro`): the same sources produce byte-identical DLLs.

### What the build does

1. Writes a `.def` file per system DLL from the import list in `build.sh`, and turns each into an import library with `llvm-dlltool`. For x86, `-k` makes the DLL import the plain names (`LoadLibraryW`, not `LoadLibraryW@4`).
2. Assembles `src/x86.asm` with `nasm -f win32` and `src/x64.asm` with `nasm -f win64`.
3. Links with `lld-link -dll -entry:DllEntry -nodefaultlib -def:DynaCall.def`. The x86 link adds `-safeseh`, which builds the SafeSEH table for the crash handler. Both DLLs get ASLR and DEP, and x64 also gets high-entropy ASLR.

---

## 3. Installing

Use **either** registration **or** registration-free activation.

### Registered

From an **elevated** command prompt, with each DLL's own `regsvr32`:

```bat
rem 32-bit hosts
%windir%\SysWOW64\regsvr32.exe "C:\Tools\DynaCall\bin\x86\DynaCall.dll"
rem 64-bit hosts
%windir%\System32\regsvr32.exe "C:\Tools\DynaCall\bin\x64\DynaCall.dll"
```

Windows keeps separate registry views for 32-bit and 64-bit programs, so both registrations exist side by side. `CreateObject("DynamicWrapper")` loads the right DLL in each host. On 32-bit Windows, register only the x86 DLL with `System32\regsvr32.exe`.

Registry entries, in each view:

| Key (HKCR) | Value |
|---|---|
| `CLSID\{E2A4C3B1-6F0D-4C55-9B7E-3A1D5C8F2E64}` | `DynamicWrapper (DynaCall)` |
| `...\InprocServer32` | DLL path, `ThreadingModel = Apartment` |
| `...\ProgID` | `DynamicWrapper` |
| `DynamicWrapper\CLSID` | `{E2A4C3B1-6F0D-4C55-9B7E-3A1D5C8F2E64}` |

To unregister, run the same commands with `/u`. Unregistering removes the `DynamicWrapper` ProgID only if it still points to this CLSID, so another DynamicWrapper registered later (such as the original dynacall.dll) keeps working.

### Registration-free

No `regsvr32` and no administrator rights are needed. The script creates the object through `Microsoft.Windows.ActCtx` and the manifest next to the DLL, choosing the folder that matches the host:

```vbscript
Set fso  = CreateObject("Scripting.FileSystemObject")
here     = fso.GetParentFolderName(WScript.ScriptFullName)
arch     = CreateObject("WScript.Shell").Environment("Process")("PROCESSOR_ARCHITECTURE")

Set actCtx = CreateObject("Microsoft.Windows.ActCtx")
If UCase(arch) = "X86" Then
    actCtx.Manifest = fso.BuildPath(here, "bin\x86\DynaCall.manifest")
Else
    actCtx.Manifest = fso.BuildPath(here, "bin\x64\DynaCall.manifest")
End If
Set w = actCtx.CreateObject("DynamicWrapper")    ' not CreateObject(...)
```

Only objects created with `actCtx.CreateObject` use the manifest. Both folders hold the same manifest, because both DLLs have the same file name and CLSID.

---

## 4. Script reference

### Object model

| Member | Meaning |
|---|---|
| `Register(dll, function [, "i=..."] [, "f=..."] [, "r=..."])` | Declares a function and adds it to the object as a method. Returns `True`, or `False` if the DLL or function can't be found or the declaration is invalid. Does not raise errors. |
| `LastError` | `GetLastError()` as captured immediately after the most recent call. |
| `RegisterAddr(address, name, ...)` | Like `Register`, for a function at a memory address. |
| `RegisterCode(hex [, name, ...])` | Places machine code in memory, optionally as a method. Returns its address. |
| `RegisterCallback(function, ...)` | Makes a script function callable from native code. Returns a function pointer. |
| `Bitness` | 32 or 64. |
| `MemAlloc(bytes)`, `MemFree(address)` | Memory for buffers passed to functions. |
| `StrGet(address [, "w" / "s" / "z"])` | Reads a string from memory. |
| *function name* | Every registered function, called with exactly the declared number of arguments. |

`Register` details:

- `dll` is loaded with `LoadLibraryW` (normal DLL search rules; a full path also works). It stays loaded until the object is released.
- If `function` is not exported under that name, `function & "A"` is tried, so `MessageBox` finds `MessageBoxA`. The script still calls it as `w.MessageBox`.
- The options can come in any order. Letters are case-insensitive and spaces are ignored.
- Names are case-insensitive. Registering a name again replaces the declaration and keeps its DISPID.
- Up to 256 functions per object and 32 parameters per function. Every object has its own set of functions.

### Machine code, addresses and callbacks

These members follow the DynamicWrapperX documentation, so its examples work after changing the ProgID to `DynamicWrapper`.

#### RegisterAddr(address, name [, "i=..."] [, "f=..."] [, "r=..."])

Registers a function by its memory address instead of a DLL export. The other parameters are the same as for `Register`. Returns `True`, or `False` if the address is 0 or the declaration is invalid.

```vbscript
p = w.GetProcAddress(w.GetModuleHandleW("kernel32.dll"), "lstrlenW")
w.RegisterAddr p, "LengthByAddress", "i=w", "r=l"
WScript.Echo w.LengthByAddress("abc")          ' 3
```

#### RegisterCode(hex [, name [, "i=..."] [, "f=..."] [, "r=..."]])

Writes machine code, given as a hex string, into memory and returns its address. With a name, the code also becomes a method of the object. Machine code differs between x86 and x64, so check `Bitness` first:

```javascript
w = new ActiveXObject("DynamicWrapper");
if (w.Bitness == 32)
    Code = "8B442404F76C2408C3";          // mov eax,[esp+4] / imul dword [esp+8] / ret
else
    Code = "4889C8 48F7EA C3";            // mov rax,rcx / imul rdx / ret
CodeAddr = w.RegisterCode(Code, "Multiply", "i=ll", "r=l");
WScript.Echo(w.Multiply(5, 4));          // 20
```

- The hex digits can be continuous or separated by spaces, tabs or line breaks.
- Text in parentheses is a comment: `"4889C8 (mov rax,rcx) 48F7EA (imul rdx) C3 (ret)"`.
- A semicolon starts a comment that ends at the next line feed. Every line except the last needs a line break at its end (in VBScript `& vbLf`, in JScript `\n`).
- With only the hex string, the code is placed and its address returned, without creating a method. `RegisterAddr` can register it later.
- Returns 0 if the hex text is invalid (an odd number of digits, a character that isn't a hex digit, or an unclosed comment) or the declaration is invalid.
- The memory belongs to the object and is freed when the object is released. It is read+execute: written once, then made executable and never writable again. Code must not modify itself.
- On x64, code placed this way has no unwind data. Keep it to leaf functions that don't raise exceptions; a crash in it is still caught (see Errors).

#### RegisterCallback(function [, "i=..."] [, "r=..."] [, "f=..."])

Turns a script function into a function pointer that a DLL function can call, such as `EnumWindows`, `EnumChildWindows`, `SetTimer` or `qsort`. Returns the pointer; pass it as a `p` argument.

- **JScript:** pass the function itself (its name without parentheses). **VBScript:** pass `GetRef("FunctionName")`.
- `i=` describes the parameters the caller passes, and `r=` the value returned to it.
- `f=s` (stdcall, default) suits Windows API callbacks; use `f=c` for cdecl callbacks such as `qsort`'s comparison function.

| Callback letter | Script function receives | Callback letter | Script returns |
|---|---|---|---|
| `c t l` | Long | `c t l u` | number (32 bits passed back) |
| `u h p q` | Long, or Double from 2^31 / outside 32 bits | `h p q` | number (pointer-sized / 64 bits) |
| `d f` | Double | `d f` | number |
| `s w` | String (copied from `char*` / `wchar_t*`) | (none) | nothing |
| `a k` | object | | |

JScript:

```javascript
w = new ActiveXObject("DynamicWrapper");
w.Register("user32", "EnumWindows",    "i=pp");
w.Register("user32", "GetWindowTextW", "i=hpl");

pCbkFunc = w.RegisterCallback(CbkEnumWin, "i=hp", "r=l");
n = 0; m = 0; WinList = "";
Buf = w.MemAlloc(256);                 // room for 128 UTF-16 characters
w.EnumWindows(pCbkFunc, 0);
w.MemFree(Buf);
WScript.Echo("Windows in total: " + m + "\nWith a title: " + n + "\n\n" + WinList);

function CbkEnumWin(hwnd, lparam) {
    w.GetWindowTextW(hwnd, Buf, 128);
    var Title = w.StrGet(Buf, "w");
    if (Title.length > 0) { WinList += hwnd + "\t" + Title + "\n"; ++n; }
    ++m;
    return 1;                          // 0 stops the enumeration
}
```

VBScript:

```vbscript
Set w = CreateObject("DynamicWrapper")
w.Register "user32", "EnumWindows",    "i=pp"
w.Register "user32", "GetWindowTextW", "i=hpl"

pCbkFunc = w.RegisterCallback(GetRef("CbkEnumWin"), "i=hp", "r=l")
n = 0 : m = 0 : WinList = ""
Buf = w.MemAlloc(256)
w.EnumWindows pCbkFunc, 0
w.MemFree Buf
WScript.Echo "Windows in total: " & m & vbCrLf & "With a title: " & n & vbCrLf & vbCrLf & WinList

Function CbkEnumWin(hwnd, lparam)
    w.GetWindowTextW hwnd, Buf, 128
    Title = w.StrGet(Buf, "w")
    If Len(Title) > 0 Then
        WinList = WinList & hwnd & vbTab & Title & vbCrLf
        n = n + 1
    End If
    m = m + 1
    CbkEnumWin = 1
End Function
```

(The DynamicWrapperX sample declares `EnumWindows` as `"i=ph"`. `"i=pp"` is the same on x86 and also correct on x64, where `LPARAM` is 64 bits.)

Callbacks must be called on the script's own thread, while the script is running. That covers enumeration functions, sorting, window procedures and timers driven by the script's message loop, but not callbacks from other threads. Each callback holds a reference to its script function until the object is released. An object can hold up to 256 code blocks and callbacks in total.

#### Bitness, MemAlloc, MemFree, StrGet

| Member | Meaning |
|---|---|
| `Bitness` | 32 or 64: the bitness of the process, and so of the machine code it runs. |
| `MemAlloc(bytes [, zero])` | Allocates memory from the process heap and returns its address. The memory is always zero-filled (the second argument is accepted for compatibility). |
| `MemFree(address)` | Frees memory from `MemAlloc`. |
| `StrGet(address [, type])` | Reads a zero-terminated string: `"w"` UTF-16 (default), `"s"` ANSI, `"z"` OEM code page. An address of 0 gives an empty string. |

Memory from `MemAlloc` does not belong to the object; free it with `MemFree`.

**Compatibility note.** DynamicWrapperX has more members than these (for example `NumGet`, `NumPut`, `StrPut`, `Space`, `ObjPtr`). Only the members described in this README exist here.

### `i=` parameter types, `r=` result type

| Letter | C type | Size x86 / x64 | Parameter | Result |
|---|---|---|---|---|
| `a` | `IDispatch*` | 4 / 8 | object | object |
| `c` | `char` | 4 / 8 (slot) | number | Long |
| `d` | `double` | 8 | number | Double |
| `f` | `float` | 4 / 8 (slot) | number | Double |
| `h` | `HANDLE`, `HWND`, ... | 4 / 8 | number | Long or Double |
| `k` | `IUnknown*` | 4 / 8 | object | object |
| `l` | `long`, `int`, `BOOL` | 4 / 8 (slot) | number | Long |
| `n` | `DWORD*`, in/out | 4 / 8 | **variable**, updated after the call | (not allowed) |
| `p` | pointer, `size_t`, `UINT_PTR`, `LPARAM` | 4 / 8 | number | Long or Double |
| `q` | `__int64`, `LONGLONG` | 8 | number | Long or Double |
| `r` | `char*` buffer, in/out | 4 / 8 | **variable**, updated after the call | (not allowed) |
| `s` | `const char*` (ANSI) | 4 / 8 | string | String |
| `t` | `short` | 4 / 8 (slot) | number | Long |
| `u` | `unsigned int`, `DWORD` | 4 / 8 (slot) | number | Long or Double |
| `w` | `const wchar_t*` (Unicode) | 4 / 8 | string | String |

**Pick the letter that matches the C type, and the same declaration works in both bitnesses.** Use `p` for every pointer-sized integer (`size_t`, `SIZE_T`, `UINT_PTR`, `LPARAM`, `WPARAM`), `h` for handles, and `q` only for types that are 64-bit everywhere.

### `f=` calling convention

| Letter | Meaning |
|---|---|
| `s` | stdcall (default). Windows API functions. |
| `c`, `m` | cdecl. C runtime (`msvcrt.dll`) and most third-party C libraries. |
| `v` | cdecl **varargs** (`wsprintfA`, `printf`-style). |

Both DLLs restore the stack pointer after every call, so a wrong letter does no harm. Declaring it correctly still documents the function, and it keeps the script correct for other implementations of DynamicWrapper.

### Values

- **Numbers in:** anything VBScript can convert: numbers, numeric strings, `True` (-1) and `False`. `Empty` and `Null` give 0.
- **Numbers out:** VBScript has no 64-bit integer type. A `h`, `p`, `q` or `u` result is a Long when it fits in a signed 32-bit value, and otherwise a Double. Doubles hold integers exactly up to 2^53, which covers every user-mode address, so a returned pointer can be passed back in.
- **Strings:** `s` and `r` are converted to the system ANSI code page. `w` passes the script's Unicode string directly. `Null`, `Empty` and `vbNullString` give a **NULL pointer**. `""` gives a pointer to an empty string.
- **Objects:** `a` and `k` take object references (or `Nothing`/`Null` for NULL). An `a`/`k` result becomes an object; its reference count is adopted as is.

### By-reference arguments (`r`, `n`)

Pass a **variable**; it receives the result after the call.

- `r`: the buffer is `2 * Len(variable) + 2` bytes. Fill the variable to the size you need first (`buf = Space(260)`) and pass that size to the function. The result is cut at the first zero byte, so it needs no `Trim`. Strings that contain zero bytes (double-NUL-terminated lists) come back only up to the first zero.
- `n`: a 32-bit cell initialised from the variable. Afterwards the variable holds the new value (as a Double if 2^31 or larger).

JScript passes arguments by value, so it can't receive these results.

### Errors

| Situation | Script sees |
|---|---|
| `Register` fails | `False` (no error) |
| Name never registered | error 438, "Object doesn't support this property or method" |
| Wrong number of arguments | error 450 |
| An argument can't be converted | error 13, "Type mismatch" |
| **The called function crashes** | `Err.Number` = the exception code (for example `&HC0000005`), `Err.Description` = `Exception 0xC0000005 in memset. The call was aborted.`, `Err.Source` = `DynamicWrapper` |

After a caught crash the object stays usable, but the crashed function may have left its own data inconsistent. Stack overflows are not caught.

---

## 5. Examples

```vbscript
Set w = CreateObject("DynamicWrapper")

' INI files (the example from the original DynaCall page, buffer as r)
w.Register "kernel32.dll", "GetPrivateProfileString", "i=sssrls", "r=l"
buf = Space(255)
w.GetPrivateProfileString "Section", "Key", "default", buf, 255, "C:\app.ini"
WScript.Echo buf

' Buffer and size both by reference
w.Register "kernel32.dll", "GetComputerNameA", "i=rn", "r=l"
buf = Space(64) : size = 64
w.GetComputerNameA buf, size
WScript.Echo buf & " (" & size & " characters)"

' Errors from the API
w.Register "kernel32.dll", "DeleteFileW", "i=w", "r=l"
If w.DeleteFileW("C:\nope.txt") = 0 Then WScript.Echo "Error " & w.LastError

' cdecl C runtime function
w.Register "msvcrt.dll", "pow", "i=dd", "f=c", "r=d"
WScript.Echo w.pow(2, 0.5)

' Varargs
w.Register "user32.dll", "wsprintfA", "i=rsll", "f=v", "r=l"
buf = Space(64)
w.wsprintfA buf, "%d + %d", 2, 3
WScript.Echo buf

' Windows
w.Register "user32.dll", "FindWindowW", "i=ww", "r=h"
w.Register "user32.dll", "SetWindowTextW", "i=hw", "r=l"
hwnd = w.FindWindowW("Notepad", Null)
If hwnd <> 0 Then w.SetWindowTextW hwnd, "Renamed by DynaCall"

' Sounds and delays
w.Register "kernel32.dll", "Beep", "i=uu", "r=l"
w.Register "kernel32.dll", "Sleep", "i=u"
w.Beep 880, 200 : w.Sleep 300
```

---

## 6. Testing

```bat
%windir%\SysWOW64\cscript.exe //nologo test.vbs
%windir%\System32\cscript.exe //nologo test.vbs
%windir%\SysWOW64\cscript.exe //nologo test.vbs /regfree
%windir%\System32\cscript.exe //nologo test.vbs /regfree
```

Every line should start with `PASS`. The exit code is the number of failures. Add `/nomsg` to skip the message box.

**Verified during development**, on Linux:

- Both sources assemble without warnings and link into DLLs that export exactly the four COM functions and import only plain function names.
- x86: the SafeSEH table contains the crash handler and `NO_SEH` is not set.
- x64: every procedure has unwind data, and `DoCall` carries the exception handler.
- Both sources also assemble as Linux objects (`-DTEST_BUILD`). These were linked with C test programs that stand in for the Windows functions they use and for a script function (a fake `IDispatch`).
- The call engines were run against test functions. x86: stdcall and cdecl functions; mixed int/double/float/int64 arguments; `ST(0)` and `EDX:EAX` results; 32 arguments; varargs; LastError capture (18,000 checks). x64: Windows-ABI functions with integer/float/double arguments in register and stack positions; float and 64-bit results; varargs doubles; 32 arguments; stack alignment at every call; LastError capture (10,000 checks).
- Machine code and callbacks: the hex parser (spacing, both comment styles, invalid input); the documented x86 and x64 `Multiply` code run through the call engine; and callbacks entered from native code through the generated thunk. Arguments: integers, 64-bit values, `float`/`double` (x64 in XMM registers, x86 on the stack), ANSI and Unicode strings, and objects with correct reference counting. Results: `EAX`, `EDX:EAX`, `ST(0)`, `RAX` and `XMM0`. On x86, stdcall callbacks remove exactly their argument bytes and cdecl callbacks none, measured on ESP, and 200,000 repeated calls leave the stack balanced. 30 checks on x64, 22 on x86.

**Not yet run on Windows:** COM activation, the IDispatch layer, registration-free activation, crash catching, and callbacks called by real API functions (`EnumWindows`, `qsort`). `test.vbs` covers all of these.

---

## 7. How it works

### 7.1 Structure (both sources)

```
DllEntry, DllGetClassObject, DllCanUnloadNow,
DllRegisterServer, DllUnregisterServer          exported COM server functions
ClassFactory                                    static IClassFactory
DynamicWrapper object                           IDispatch (heap object)
    WrapGetIDsOfNames   built-in members 1-9 (NameTable), function n -> 1000 + n
    WrapInvoke          runs a built-in member or a function call
        DoRegister      Register, RegisterAddr, RegisterCode, RegisterCallback:
                        parses the declaration, finds or creates the address
        PrepArg         converts one VARIANT to raw argument bits
        DoCall          the platform-specific call (with crash handling)
        StoreVariant    writes r and n results back into script variables
        ParseHex, AddCode           machine code from hex text
        MakeCallback, CallbackEntry callback thunks and the shared entry
```

`Invoke` reads `DISPPARAMS` directly. Arguments arrive right to left in `rgvarg`, and script variables come as `VT_BYREF|VT_VARIANT`, which is followed to the real variable for write-back. VARIANTs are 16 bytes on x86 and 24 on x64. Every conversion goes through `VariantChangeType`, so scripts get the usual OLE Automation rules.

### 7.2 x86 call (`src/x86.asm`, `DoCall`)

1. `SetLastError(0)`, then a 16-byte SEH registration record is pushed (`prev`, `DoCallHandler`, exception code, `EBP`) and linked into `FS:[0]`.
2. The argument slots are pushed right to left (a `double` or `__int64` takes two), and the function is called.
3. `ESP` is restored from a saved copy. That undoes the callee's cleanup (stdcall) or the missing cleanup (cdecl) alike.
4. `EAX`, `EDX`, `ST(0)` (for `r=d` and `r=f`) and `GetLastError()` are saved, and the SEH record is unlinked.

If the function raises an exception, `DoCallHandler` calls `RtlUnwind`, which runs the termination handlers of the frames in between. It then stores the exception code and resumes at `DoCall.recover` with the saved `ESP` and `EBP`. The handler is listed in the DLL's SafeSEH table. Because there is no C runtime, `x86.asm` supplies the `_load_config_used` block itself, which points Windows at that table.

### 7.3 x64 call (`src/x64.asm`, `DoCall`)

1. `SetLastError(0)`. Stack space for `max(n, 4)` arguments is reserved, keeping `RSP` 16-byte aligned, and every argument is copied there. This includes the 32-byte shadow space.
2. Arguments 1 to 4 are loaded into `RCX`, `RDX`, `R8`, `R9` **and** into `XMM0` to `XMM3`. A callee reads the register its prototype names, and varargs callees, which expect floating-point values in both, also work.
3. After the call, `RSP` is restored from `RBP`, and `RAX`, `XMM0` and `GetLastError()` are saved.

Every procedure has the same prologue (`push rbp, rbx, rsi, rdi, r12-r15`, `sub rsp`, `mov rbp, rsp`), described by `.pdata`/`.xdata` unwind codes that the `proc` macro generates. `DoCall`'s unwind data names `DoCallHandler` as its exception handler. For an exception raised by the called function (and not a stack overflow), the handler calls `RtlUnwindEx` to `DoCall.recover`, with the exception code as the return value.

### 7.4 Machine code and callbacks

`RegisterCode` parses the hex text twice: once to count and validate, once to write. The bytes go into memory from `VirtualAlloc` (read/write). `VirtualProtect` then makes it read+execute, and `FlushInstructionCache` follows. The block is recorded in the object's block list.

`RegisterCallback` allocates one page per callback and writes a small thunk followed by a context:

| | x86 (12 bytes) | x64 (23 bytes) |
|---|---|---|
| 1 | `mov eax, context` | `mov rax, context` |
| 2 | `mov ecx, CallbackEntry` | `mov r11, CallbackEntry` |
| 3 | `jmp ecx` | `jmp r11` |

The context holds the script function's `IDispatch` pointer (with one reference), the parameter and result letters, and on x86 the number of argument bytes a stdcall callback must remove. The page is then made read+execute like code blocks.

`CallbackEntry` is an ordinary procedure of the DLL. On x64 it has unwind data, and since the thunk jumps rather than calls, the thunk never appears on the stack.

1. It collects the arguments. On x86 they are on the stack (`d` and `q` take two slots). On x64 the first four are in `RCX`/`RDX`/`R8`/`R9` or `XMM0`-`XMM3` by position and type, and the rest are on the stack.
2. It converts each argument to a VARIANT, as in the tables above, and calls `IDispatch::Invoke(DISPID_VALUE, DISPATCH_METHOD)` on the script function.
3. It converts the result with `VariantChangeType` into `EAX`, `EDX:EAX` or `ST(0)` (x86), or into `RAX` and `XMM0` (x64).
4. It clears the VARIANTs and returns. On x86 a stdcall callback must remove a number of bytes that differs per callback, and `ret n` only accepts a constant. So the return address is moved up over the arguments and ESP adjusted before a plain `ret`.

When the object is released, every block is freed with `VirtualFree` and every callback's script function is released.

### 7.5 Memory and lifetime

String buffers, `n` cells and converted copies of the arguments are freed after each call. Returned strings are copied; the wrapper never frees memory a function returns. Each registered function holds one `LoadLibraryW` reference until the object is released. `DllCanUnloadNow` keeps the DLL loaded while objects or class-factory locks exist.

### 7.6 Source conventions

- NASM macros at the top of each file: `import` (calls through the import table), `invoke` (stdcall on x86, Windows x64 convention on x64), and `proc`/`begin`/`return`/`endproc` or `proc`/`return`/`endproc` for frames.
- x86: `%arg` and `%local` name arguments and locals. `array` reserves local buffers.
- x64: locals are `struc` layouts addressed from `RBP`. `ARG(n)` reaches stack arguments.
- Assembling with `-DTEST_BUILD` (`-f elf32` / `-f elf64`) produces the same code as a Linux object, without the Windows-only parts (the SEH link on x86, the SafeSEH table, decorated names), and exports the internal procedures. It is used to test the call engine, the hex parser and callbacks outside Windows.

---

## 8. Limitations and security

- No structures by value.
- Callbacks only from the script's own thread (see RegisterCallback). Callback parameters can't be `r` or `n`, and callback results are numbers only.
- At most 256 code blocks and callbacks per object. Their memory is freed only when the object is released.
- No by-reference Unicode buffer. Use the ANSI (`...A`) function with `r`.
- Floating-point varargs on x64 must be declared `d` (C promotes `float` to `double` in varargs).
- 32-bit and 64-bit only. ARM64 processes can't load these DLLs.
- **Security:** any script that can create the object can call any function in any DLL with the user's rights. Register it only where that is acceptable, or use the registration-free form so that only scripts that ship the manifest can create it.

---

## 9. Troubleshooting

| Symptom | Fix |
|---|---|
| `ActiveX component can't create object` | Not registered for this host's bitness. Register the matching DLL, or use `/regfree`. |
| `regsvr32` fails with 0x80040201 | Run it from an elevated prompt. |
| `Register` returns `False` | Wrong DLL name, misspelled function (exports are case-sensitive), or an invalid letter. |
| Error 450 | The number of `i=` letters differs from the arguments passed. |
| Error 13 | An argument can't be converted to its declared type. |
| An `r` variable is unchanged | A literal was passed instead of a variable, or the script is JScript. |
| Crash with error `&HC0000005` | The declaration doesn't match the function (wrong types or count), or a buffer is too small. |
| Nonsense floating-point result | `r=d`/`r=f` declared for a function that doesn't return a floating-point value, or the reverse. |
| Build: `llvm-dlltool: command not found` | Install LLVM, or set `DLLTOOL` to its full path. |

---

## 10. Credits

The original DynaCall/DynaWrap: Ton Plooy (Windows Developer's Journal, August 1998), Jeff Stong (WDJ, November 1998), William Epp (by-reference strings), and Michael Hines (distribution). It was published on Günter Born's WSH Bazaar. This repository is an independent re-implementation in assembly language and contains none of the original code.
