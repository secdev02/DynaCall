;=============================================================================
;  x86.asm - DynaCall "DynamicWrapper" for 32-bit Windows (NASM)
;
;  Part of DynaCall: one COM object (ProgID "DynamicWrapper") built for
;  x86, x64 and ARM64 from three sources that implement the same design.
;  See README.md for the script-level reference.
;
;  x86 specifics:
;    - arguments are pushed right to left; ESP is saved before and
;      restored after the call, so stdcall and cdecl callees both work
;    - double and __int64 arguments take two stack slots
;    - results come from EAX, EDX:EAX or ST(0)
;    - crashes in the called function are caught by a stack-based SEH
;      frame (registered as a SafeSEH handler) and unwound with RtlUnwind
;    - callbacks: a 12-byte thunk per callback (mov eax,ctx / mov ecx,
;      CallbackEntry / jmp ecx) leads into CallbackEntry, which calls the
;      script function through IDispatch::Invoke
;=============================================================================

bits 32

[warning -unknown-warning]
[warning -reloc-abs-dword]

;-----------------------------------------------------------------------------
;  Macros
;-----------------------------------------------------------------------------

; import Name, ArgBytes -> "call Name" calls through the import table
%macro import 2
%ifdef TEST_BUILD
    extern test_%1              ; test build: plain names
    %define %1 [test_%1]
%else
    extern __imp__%1@%2
    %define %1 [__imp__%1@%2]
%endif
%endmacro

; invoke Func, a1, a2, ... : pushes right to left and calls (stdcall)
%macro invoke 1-*
    %rep %0 - 1
        %rotate -1
        push dword %1
    %endrep
    %rotate -1
    call %1
%endmacro

; proc Name, ArgCount / %arg, %local, array / begin / return / endproc
; Every procedure keeps an EBP frame and saves EBX, ESI and EDI.
%macro proc 2
%1:
    %push proc
    %stacksize flat
    %assign %$localsize 0
    %assign %$argbytes (%2)*4
%endmacro

; array Name, Bytes: a local buffer made of consecutive DWORD locals
; (%local only knows scalars and keeps its own running offset)
%assign __pad 0
%macro array 2
    %rep ((%2)/4)-1
        %local __pad%[__pad]:dword
        %assign __pad __pad+1
    %endrep
    %local %1:dword
%endmacro

%macro begin 0
    push ebp
    mov ebp,esp
    %if %$localsize
    sub esp,%$localsize
    %endif
    push ebx
    push esi
    push edi
%endmacro

%macro return 0
    lea esp,[ebp-%$localsize-12]
    pop edi
    pop esi
    pop ebx
    leave
    ret %$argbytes
%endmacro

%macro endproc 0
    %pop
%endmacro

;-----------------------------------------------------------------------------
;  Imports
;-----------------------------------------------------------------------------

import SetLastError,4
import GetLastError,0
import VirtualAlloc,16
import VirtualFree,12
import VirtualProtect,16
import FlushInstructionCache,12
import DisableThreadLibraryCalls,4
import GetProcessHeap,0
import HeapAlloc,12
import HeapFree,12
import LoadLibraryW,4
import FreeLibrary,4
import GetProcAddress,8
import GetModuleFileNameA,12
import InterlockedIncrement,4
import InterlockedDecrement,4
import MultiByteToWideChar,24
import WideCharToMultiByte,32
import RtlUnwind,16
import lstrcmpiW,8
import lstrcmpiA,8
import lstrcpynW,12
import lstrlenA,4
import SysAllocString,4
import SysAllocStringLen,8
import SysFreeString,4
import SysStringLen,4
import VariantInit,4
import VariantClear,4
import VariantCopyInd,8
import VariantChangeType,16
import RegCreateKeyExA,36
import RegSetValueExA,24
import RegCloseKey,4
import RegDeleteKeyA,8
import RegQueryValueA,16
%ifdef TEST_BUILD
extern test_wsprintfW
%define wsprintfW [test_wsprintfW]
%else
extern __imp__wsprintfW         ; cdecl, varargs
%define wsprintfW [__imp__wsprintfW]
%endif

; TEST_BUILD (nasm -f elf32 -DTEST_BUILD): the same code as a Linux object,
; without the Windows-only parts (SEH link, SafeSEH table, decorated
; names), with internal procedures exported for the call-engine tests.
%ifdef TEST_BUILD
global DoCall, ParseHex, MakeCallback, CallbackEntry, hHeap
%else

; Entry points carry several names so that LLVM lld-link, MSVC LINK and
; GNU ld all find them (x86 linkers add or expect a leading underscore).
global DllEntry, _DllEntry, _DllEntry@12
global DllGetClassObject, _DllGetClassObject
global DllCanUnloadNow, _DllCanUnloadNow
global DllRegisterServer, _DllRegisterServer
global DllUnregisterServer, _DllUnregisterServer

; The exception handler goes into the image's SafeSEH table. Without a C
; runtime the DLL must supply the load configuration block that points
; Windows at that table (the linker fills in the two symbols).
safeseh DoCallHandler
global __load_config_used
extern ___safe_se_handler_table
extern ___safe_se_handler_count
%endif

;-----------------------------------------------------------------------------
;  Constants
;-----------------------------------------------------------------------------

S_OK                      equ 0
S_FALSE                   equ 1
E_NOINTERFACE             equ 0x80004002
E_POINTER                 equ 0x80004003
E_OUTOFMEMORY             equ 0x8007000E
CLASS_E_NOAGGREGATION     equ 0x80040110
CLASS_E_CLASSNOTAVAILABLE equ 0x80040111
SELFREG_E_CLASS           equ 0x80040201
DISP_E_MEMBERNOTFOUND     equ 0x80020003
DISP_E_TYPEMISMATCH       equ 0x80020005
DISP_E_UNKNOWNNAME        equ 0x80020006
DISP_E_NONAMEDARGS        equ 0x80020007
DISP_E_EXCEPTION          equ 0x80020009
DISP_E_BADINDEX           equ 0x8002000B
DISP_E_BADPARAMCOUNT      equ 0x8002000E

VT_EMPTY          equ 0
VT_NULL           equ 1
VT_I4             equ 3
VT_R4             equ 4
VT_R8             equ 5
VT_BSTR           equ 8
VT_DISPATCH       equ 9
VT_BOOL           equ 11
VT_UNKNOWN        equ 13
VT_UI4            equ 19
VT_I8             equ 20
VT_UI8            equ 21
VT_BYREF          equ 0x4000
VT_BYREF_BSTR     equ 0x4008
VT_BYREF_VARIANT  equ 0x400C

VARIANT_SIZE      equ 16
EI_SOURCE         equ 4             ; EXCEPINFO (x86)
EI_DESC           equ 8
EI_SCODE          equ 28
EI_SIZE           equ 32

EXCEPTION_UNWIND_FLAGS equ 6        ; UNWINDING | EXIT_UNWIND
STATUS_STACK_OVERFLOW  equ 0xC00000FD
CTX_EBP           equ 0xB4          ; CONTEXT (x86)
CTX_EIP           equ 0xB8
CTX_ESP           equ 0xC4

DLL_PROCESS_ATTACH equ 1
HEAP_ZERO_MEMORY   equ 8
CP_ACP             equ 0
HKEY_CLASSES_ROOT  equ 0x80000000
KEY_WRITE          equ 0x20006
REG_SZ             equ 1

; Function table entry
FN_NAME    equ 0        ; WCHAR[64]
FN_NAMECH  equ 64
FN_PROC    equ 128
FN_HMOD    equ 132
FN_NARGS   equ 136      ; parameters (letters in i=)
FN_CONV    equ 140      ; f= letter
FN_RET     equ 144      ; r= letter, 0 = none
FN_TYPES   equ 148      ; BYTE[33]
FN_SIZE    equ 184

MAX_FUNCS   equ 256
TABLE_BYTES equ MAX_FUNCS*FN_SIZE
MAX_ARGS    equ 32
MAX_SLOTS   equ 2*MAX_ARGS  ; d and q take two stack slots

; DynamicWrapper object
OBJ_VTBL    equ 0
OBJ_REF     equ 4
OBJ_COUNT   equ 8
OBJ_TABLE   equ 12
OBJ_LASTERR equ 16
OBJ_BLOCKS  equ 20      ; -> MAX_BLOCKS entries {address, IDispatch*}
OBJ_NBLOCKS equ 24
OBJ_SIZE    equ 28

; Executable blocks owned by an object (RegisterCode, RegisterCallback)
MAX_BLOCKS         equ 256
BLOCK_SIZE         equ 8
MEM_COMMIT_RESERVE equ 0x3000
MEM_RELEASE        equ 0x8000
PAGE_READWRITE     equ 0x04
PAGE_EXECUTE_READ  equ 0x20
CP_OEMCP           equ 1
DISPATCH_METHOD    equ 1

; Callback block: thunk code at 0, context at CB_CTX
CB_ALLOC    equ 4096
CB_CTX      equ 16
CTX_DISP    equ 0       ; IDispatch* of the script function
CTX_NARGS   equ 4
CTX_RET     equ 8       ; r= letter
CTX_STACK   equ 12      ; bytes to remove on return (stdcall)
CTX_TYPES   equ 16      ; BYTE[33] i= letters

; Register variants (DoRegister mode)
MODE_REGISTER equ 0
MODE_ADDR     equ 1
MODE_CODE     equ 2
MODE_CALLBACK equ 3

DISPID_REGISTER    equ 1
DISPID_LASTERROR   equ 2
DISPID_BITNESS     equ 3
DISPID_MEMALLOC    equ 4
DISPID_MEMFREE     equ 5
DISPID_STRGET      equ 6
DISPID_REGADDR     equ 7
DISPID_REGCODE     equ 8
DISPID_REGCALLBACK equ 9
DISPID_FIRSTFN     equ 1000

; DoCall result block
RES_EAX    equ 0
RES_EDX    equ 4
RES_FPU    equ 8
RES_LASTERR equ 16
RES_SIZE   equ 20

;=============================================================================
section .data
;=============================================================================

hInstance    dd 0
hHeap        dd 0
gObjCount    dd 0
gLockCount   dd 0

; {E2A4C3B1-6F0D-4C55-9B7E-3A1D5C8F2E64} (same for x86, x64 and ARM64)
CLSID_DynamicWrapper dd 0xE2A4C3B1
                     dw 0x6F0D, 0x4C55
                     db 0x9B,0x7E,0x3A,0x1D,0x5C,0x8F,0x2E,0x64
IID_IUnknown         dd 0x00000000
                     dw 0x0000, 0x0000
                     db 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46
IID_IClassFactory    dd 0x00000001
                     dw 0x0000, 0x0000
                     db 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46
IID_IDispatch        dd 0x00020400
                     dw 0x0000, 0x0000
                     db 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46

WrapVtbl     dd WrapQueryInterface, WrapAddRef, WrapRelease
             dd WrapGetTypeInfoCount, WrapGetTypeInfo
             dd WrapGetIDsOfNames, WrapInvoke
CFVtbl       dd CFQueryInterface, CFAddRef, CFRelease
             dd CFCreateInstance, CFLockServer
ClassFactory dd CFVtbl

wszRegister  dw __utf16__('Register'), 0
wszLastError dw __utf16__('LastError'), 0
wszBitness   dw __utf16__('Bitness'), 0
wszMemAlloc  dw __utf16__('MemAlloc'), 0
wszMemFree   dw __utf16__('MemFree'), 0
wszStrGet    dw __utf16__('StrGet'), 0
wszRegAddr   dw __utf16__('RegisterAddr'), 0
wszRegCode   dw __utf16__('RegisterCode'), 0
wszRegCback  dw __utf16__('RegisterCallback'), 0

align 4
NameTable    dd wszRegister, DISPID_REGISTER
             dd wszLastError, DISPID_LASTERROR
             dd wszBitness, DISPID_BITNESS
             dd wszMemAlloc, DISPID_MEMALLOC
             dd wszMemFree, DISPID_MEMFREE
             dd wszStrGet, DISPID_STRGET
             dd wszRegAddr, DISPID_REGADDR
             dd wszRegCode, DISPID_REGCODE
             dd wszRegCback, DISPID_REGCALLBACK
             dd 0, 0

IID_NULL     times 16 db 0
wszSource    dw __utf16__('DynamicWrapper'), 0
wszExcFmt    dw __utf16__('Exception 0x%08X in %s. The call was aborted.'), 0

szValidArg   db 'acdfhklnpqrstuw',0     ; i=
szValidRet   db 'acdfhklpqstuw',0       ; r=
szValidConv  db 'scmv',0                ; f=
szValidCbArg db 'acdfhklpqstuw',0       ; RegisterCallback i=
szValidCbRet db 'cdfhlpqtu',0           ; RegisterCallback r=
szValidCbConv db 'scm',0                ; RegisterCallback f=

%define CLSID_STR '{E2A4C3B1-6F0D-4C55-9B7E-3A1D5C8F2E64}'
szFriendly     db 'DynamicWrapper (DynaCall)',0
szProgID       db 'DynamicWrapper',0
szProgIDClsid  db 'DynamicWrapper\CLSID',0
szClsidStr     db CLSID_STR,0
szClsidKey     db 'CLSID\',CLSID_STR,0
szInprocKey    db 'CLSID\',CLSID_STR,'\InprocServer32',0
szProgIDKey    db 'CLSID\',CLSID_STR,'\ProgID',0
szThreading    db 'ThreadingModel',0
szApartment    db 'Apartment',0

;=============================================================================
section .bss
;=============================================================================

szModulePath   resb 264

%ifndef TEST_BUILD
;=============================================================================
section .rdata rdata align=4
;=============================================================================

; IMAGE_LOAD_CONFIG_DIRECTORY32 up to SEHandlerCount (72 bytes)
__load_config_used:
    dd 72                           ; Size
    times 15 dd 0                   ; TimeDateStamp .. SecurityCookie
    dd ___safe_se_handler_table     ; SEHandlerTable
    dd ___safe_se_handler_count     ; SEHandlerCount
%endif

;=============================================================================
section .text
;=============================================================================

_DllEntry@12:
_DllEntry:
proc DllEntry, 3
    %arg hInst:dword, dwReason:dword, lpReserved:dword
    begin
    cmp dword [dwReason],DLL_PROCESS_ATTACH
    jne .done
    mov eax,[hInst]
    mov [hInstance],eax
    invoke DisableThreadLibraryCalls, eax
    invoke GetProcessHeap
    mov [hHeap],eax
.done:
    mov eax,1
    return
endproc

;=============================================================================
;  DoCall(proc, slots, nSlots, pRes, fpuResult) -> EAX = 0 or exception code
;
;  Pushes slots[nSlots-1] .. slots[0], calls proc and restores ESP (so
;  stdcall and cdecl both work). Stores EAX, EDX, ST(0) (if fpuResult)
;  and GetLastError() into pRes. The call runs inside an SEH frame:
;
;     [esp+0]  previous handler record     <- FS:[0]
;     [esp+4]  DoCallHandler
;     [esp+8]  exception code (filled by the handler)
;     [esp+12] EBP of this frame
;=============================================================================
proc DoCall, 5
    %arg dcProc:dword, dcSlots:dword, dcCount:dword, dcRes:dword, dcFpu:dword
    begin
    invoke SetLastError, 0
    push ebp
    push dword 0
%ifdef TEST_BUILD
    push dword 0
    push dword 0
%else
    push DoCallHandler
    push dword [fs:0]
    mov [fs:0],esp
%endif
    mov esi,esp
    mov ecx,[dcCount]
    mov edx,[dcSlots]
.push:
    test ecx,ecx
    jz .call
    dec ecx
    push dword [edx+ecx*4]
    jmp .push
.call:
    mov eax,[dcProc]
.callsite:
    call eax
.after_call:
    mov esp,esi
    mov ecx,[dcRes]
    mov [ecx+RES_EAX],eax
    mov [ecx+RES_EDX],edx
    cmp dword [dcFpu],0
    je .nofpu
    fstp qword [ecx+RES_FPU]
.nofpu:
    invoke GetLastError
    mov ecx,[dcRes]
    mov [ecx+RES_LASTERR],eax
    xor ebx,ebx
.unlink:
%ifndef TEST_BUILD
    mov eax,[esp]
    mov [fs:0],eax
%endif
    mov eax,ebx
    return
.recover:                       ; DoCallHandler resumes here, ESP = record
    mov ebx,[esp+8]
    jmp .unlink
endproc

;-----------------------------------------------------------------------------
;  DoCallHandler(ExceptionRecord, EstablisherFrame, Context, Dispatcher)
;  cdecl. For an exception raised by the called function: runs the
;  termination handlers of the frames in between (RtlUnwind), stores the
;  exception code in the record and resumes at DoCall.recover.
;-----------------------------------------------------------------------------
proc DoCallHandler, 0
    %arg pRec:dword, pFrame:dword, pCtx:dword, pDisp:dword
    begin
    mov eax,[pRec]
    test dword [eax+4],EXCEPTION_UNWIND_FLAGS
    jnz .search
    cmp dword [eax],STATUS_STACK_OVERFLOW
    je .search
    push dword 0
    push dword [pRec]
    push .unwound
    push dword [pFrame]
    call RtlUnwind
.unwound:
    mov eax,[pRec]
    mov eax,[eax]
    mov edx,[pFrame]
    mov [edx+8],eax
    mov ecx,[pCtx]
    mov dword [ecx+CTX_EIP],DoCall.recover
    mov [ecx+CTX_ESP],edx
    mov eax,[edx+12]
    mov [ecx+CTX_EBP],eax
    xor eax,eax                 ; ExceptionContinueExecution
    return
.search:
    mov eax,1                   ; ExceptionContinueSearch
    return
endproc

;=============================================================================
;  Helpers
;=============================================================================

; GuidEqual(pA, pB) -> EAX = 1 if equal
proc GuidEqual, 2
    %arg pA:dword, pB:dword
    begin
    mov esi,[pA]
    mov edi,[pB]
    mov ecx,4
    xor eax,eax
    repe cmpsd
    jne .done
    inc eax
.done:
    return
endproc

; IsInSet(chr, pSet) -> EAX = 1 if ASCII chr is in the zero-terminated set
proc IsInSet, 2
    %arg chr:dword, pSet:dword
    begin
    mov ecx,[chr]
    cmp ecx,0x7F
    ja .no
    mov edx,[pSet]
.loop:
    mov al,[edx]
    test al,al
    jz .no
    cmp al,cl
    je .yes
    inc edx
    jmp .loop
.yes:
    mov eax,1
    return
.no:
    xor eax,eax
    return
endproc

; CopyLetters(pSrcW, pDst, maxLen, pValid) -> EAX = count, or -1
proc CopyLetters, 4
    %arg pSrcW:dword, pDst:dword, maxLen:dword, pValid:dword
    begin
    mov esi,[pSrcW]
    mov edi,[pDst]
    xor ebx,ebx
.loop:
    movzx eax,word [esi]
    test eax,eax
    jz .end
    cmp eax,' '
    je .skip
    cmp eax,'A'
    jb .check
    cmp eax,'Z'
    ja .check
    or eax,0x20
.check:
    cmp ebx,[maxLen]
    jae .bad
    mov [edi+ebx],al
    invoke IsInSet, eax, [pValid]
    test eax,eax
    jz .bad
    inc ebx
.skip:
    add esi,2
    jmp .loop
.end:
    mov byte [edi+ebx],0
    mov eax,ebx
    return
.bad:
    mov eax,-1
    return
endproc

; AnsiToBstr(pA, codePage) -> EAX = new BSTR, or 0
proc AnsiToBstr, 2
    %arg pA:dword, codePage:dword
    begin
    mov eax,[pA]
    test eax,eax
    jz .done
    invoke MultiByteToWideChar, [codePage], 0, [pA], -1, 0, 0
    test eax,eax
    jz .done
    mov esi,eax
    dec eax
    invoke SysAllocStringLen, 0, eax
    test eax,eax
    jz .done
    mov edi,eax
    invoke MultiByteToWideChar, [codePage], 0, [pA], -1, edi, esi
    mov eax,edi
.done:
    return
endproc

; FindFunc(pThis, pName) -> EAX = index, or -1 (case-insensitive)
proc FindFunc, 2
    %arg pThis:dword, pName:dword
    begin
    cmp dword [pName],0
    je .none
    mov ebx,[pThis]
    mov edi,[ebx+OBJ_TABLE]
    xor esi,esi
.loop:
    cmp esi,[ebx+OBJ_COUNT]
    jae .none
    invoke lstrcmpiW, edi, [pName]
    test eax,eax
    jz .found
    add edi,FN_SIZE
    inc esi
    jmp .loop
.found:
    mov eax,esi
    return
.none:
    mov eax,-1
    return
endproc

; GetStrArg(pDP, idx, pDst) -> EAX = BSTR of argument idx (0 = leftmost)
proc GetStrArg, 3
    %arg pDP:dword, idx:dword, pDst:dword
    begin
    mov ebx,[pDst]
    invoke VariantInit, ebx
    mov edx,[pDP]
    mov eax,[edx+8]
    sub eax,[idx]
    dec eax
    shl eax,4
    add eax,[edx]
    invoke VariantCopyInd, ebx, eax
    test eax,eax
    jnz .fail
    invoke VariantChangeType, ebx, ebx, 0, VT_BSTR
    test eax,eax
    jnz .fail
    mov eax,[ebx+8]
    return
.fail:
    xor eax,eax
    return
endproc

; StoreVariant(pv, vt, valueLo, valueHi)
; Stores a by-reference result into a script variable (a plain VARIANT, or
; a VT_BYREF|VT_BSTR slot). A BSTR that cannot be stored is freed.
proc StoreVariant, 4
    %arg pv:dword, vt:dword, valLo:dword, valHi:dword
    begin
    mov ebx,[pv]
    movzx eax,word [ebx]
    cmp eax,VT_BYREF_BSTR
    jne .notref
    cmp dword [vt],VT_BSTR
    jne .drop
    mov esi,[ebx+8]
    test esi,esi
    jz .drop
    invoke SysFreeString, [esi]
    mov eax,[valLo]
    mov [esi],eax
    return
.notref:
    test eax,VT_BYREF
    jnz .drop
    invoke VariantClear, ebx
    mov eax,[vt]
    mov [ebx],eax
    mov dword [ebx+4],0
    mov eax,[valLo]
    mov [ebx+8],eax
    mov eax,[valHi]
    mov [ebx+12],eax
    return
.drop:
    cmp dword [vt],VT_BSTR
    jne .ret
    invoke SysFreeString, [valLo]
.ret:
    return
endproc

;-----------------------------------------------------------------------------
;  PrepArg(pSrc, pDst, letter, pBuf, pOut) -> EAX = DWORDs written (1 or 2),
;  or -1 on type mismatch
;-----------------------------------------------------------------------------
proc PrepArg, 5
    %arg pSrc:dword, pDst:dword, letter:dword, pBuf:dword, pOut:dword
    %local cb:dword
    begin
    mov esi,[pSrc]
    mov edi,[pDst]
    mov ebx,[pOut]
    invoke VariantCopyInd, edi, esi
    test eax,eax
    jnz .bad
    mov eax,[letter]
    cmp al,'d'
    je .double
    cmp al,'q'
    je .int64
    cmp al,'f'
    je .float
    cmp al,'s'
    je .astr
    cmp al,'r'
    je .astr
    cmp al,'w'
    je .wstr
    cmp al,'a'
    je .disp
    cmp al,'k'
    je .unk
    cmp al,'n'
    je .byrefnum

    ; 32-bit integers c t l u h p: signed first, then unsigned
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_I4
    test eax,eax
    jz .store1
    invoke VariantChangeType, edi, edi, 0, VT_UI4
    test eax,eax
    jnz .bad
.store1:
    mov eax,[edi+8]
    mov [ebx],eax
    mov eax,1
    return
.zero1:
    mov dword [ebx],0
    mov eax,1
    return

.int64:                         ; __int64: two slots
    cmp word [edi],VT_NULL
    jbe .zero2
    invoke VariantChangeType, edi, edi, 0, VT_I8
    test eax,eax
    jz .store2
    invoke VariantChangeType, edi, edi, 0, VT_UI8
    test eax,eax
    jnz .bad
    jmp .store2
.double:                        ; double: two slots
    cmp word [edi],VT_NULL
    jbe .zero2
    invoke VariantChangeType, edi, edi, 0, VT_R8
    test eax,eax
    jnz .bad
.store2:
    mov eax,[edi+8]
    mov [ebx],eax
    mov eax,[edi+12]
    mov [ebx+4],eax
    mov eax,2
    return
.zero2:
    mov dword [ebx],0
    mov dword [ebx+4],0
    mov eax,2
    return

.float:
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_R4
    test eax,eax
    jnz .bad
    jmp .store1

.wstr:                          ; the BSTR itself; Null/Empty -> NULL
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_BSTR
    test eax,eax
    jnz .bad
    jmp .store1

.disp:
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_DISPATCH
    test eax,eax
    jnz .bad
    jmp .store1

.unk:
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_UNKNOWN
    test eax,eax
    jnz .bad
    jmp .store1

.byrefnum:                      ; 'n': pointer to a DWORD cell
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, 8
    test eax,eax
    jz .bad
    mov ecx,[pBuf]
    mov [ecx],eax
    mov [ebx],eax
    mov esi,eax
    cmp word [edi],VT_NULL
    jbe .ndone
    invoke VariantChangeType, edi, edi, 0, VT_I4
    test eax,eax
    jz .nval
    invoke VariantChangeType, edi, edi, 0, VT_UI4
    test eax,eax
    jnz .bad
.nval:
    mov eax,[edi+8]
    mov [esi],eax
.ndone:
    mov eax,1
    return

.astr:                          ; 's', 'r': ANSI copy; Null/Empty -> NULL
    cmp word [edi],VT_NULL
    jbe .zero1
    invoke VariantChangeType, edi, edi, 0, VT_BSTR
    test eax,eax
    jnz .bad
    mov esi,[edi+8]
    test esi,esi
    jz .zero1                   ; NULL BSTR (vbNullString) -> NULL
    invoke SysStringLen, esi
    lea eax,[eax*2+2]
    mov [cb],eax
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, eax
    test eax,eax
    jz .bad
    mov ecx,[pBuf]
    mov [ecx],eax
    mov [ebx],eax
    invoke WideCharToMultiByte, CP_ACP, 0, esi, -1, [ebx], [cb], 0, 0
    mov eax,1
    return

.bad:
    mov eax,-1
    return
endproc

;=============================================================================
;  DynamicWrapper: IUnknown
;=============================================================================

proc WrapQueryInterface, 3
    %arg pThis:dword, riid:dword, ppv:dword
    begin
    mov eax,[ppv]
    test eax,eax
    jz .pointer
    mov dword [eax],0
    invoke GuidEqual, [riid], IID_IUnknown
    test eax,eax
    jnz .ok
    invoke GuidEqual, [riid], IID_IDispatch
    test eax,eax
    jz .nointerface
.ok:
    mov eax,[ppv]
    mov ecx,[pThis]
    mov [eax],ecx
    invoke WrapAddRef, ecx
    xor eax,eax
    return
.nointerface:
    mov eax,E_NOINTERFACE
    return
.pointer:
    mov eax,E_POINTER
    return
endproc

proc WrapAddRef, 1
    %arg pThis:dword
    begin
    mov eax,[pThis]
    add eax,OBJ_REF
    invoke InterlockedIncrement, eax
    return
endproc

proc WrapRelease, 1
    %arg pThis:dword
    begin
    mov ebx,[pThis]
    lea eax,[ebx+OBJ_REF]
    invoke InterlockedDecrement, eax
    test eax,eax
    jnz .done
    xor esi,esi
.loop:
    cmp esi,[ebx+OBJ_COUNT]
    jae .free
    imul eax,esi,FN_SIZE
    add eax,[ebx+OBJ_TABLE]
    mov eax,[eax+FN_HMOD]
    test eax,eax
    jz .next
    invoke FreeLibrary, eax
.next:
    inc esi
    jmp .loop
.free:
    xor esi,esi                 ; code and callback blocks
.blocks:
    cmp esi,[ebx+OBJ_NBLOCKS]
    jae .blocksdone
    mov eax,[ebx+OBJ_BLOCKS]
    lea edi,[eax+esi*8]
    invoke VirtualFree, [edi], 0, MEM_RELEASE
    mov ecx,[edi+4]
    test ecx,ecx
    jz .nextblock
    mov eax,[ecx]               ; release the script function
    push ecx
    call [eax+8]
.nextblock:
    inc esi
    jmp .blocks
.blocksdone:
    invoke HeapFree, [hHeap], 0, [ebx+OBJ_BLOCKS]
    invoke HeapFree, [hHeap], 0, [ebx+OBJ_TABLE]
    invoke HeapFree, [hHeap], 0, ebx
    invoke InterlockedDecrement, gObjCount
    xor eax,eax
.done:
    return
endproc

;=============================================================================
;  DynamicWrapper: IDispatch
;=============================================================================

proc WrapGetTypeInfoCount, 2
    %arg pThis:dword, pctinfo:dword
    begin
    mov eax,[pctinfo]
    test eax,eax
    jz .pointer
    mov dword [eax],0
    xor eax,eax
    return
.pointer:
    mov eax,E_POINTER
    return
endproc

proc WrapGetTypeInfo, 4
    %arg pThis:dword, iTInfo:dword, lcid:dword, ppTInfo:dword
    begin
    mov eax,[ppTInfo]
    test eax,eax
    jz .done
    mov dword [eax],0
.done:
    mov eax,DISP_E_BADINDEX
    return
endproc

proc WrapGetIDsOfNames, 6
    %arg pThis:dword, riid:dword, rgszNames:dword, cNames:dword, lcid:dword, rgDispId:dword
    begin
    mov esi,[rgszNames]
    mov edi,[rgDispId]
    mov ecx,[cNames]
    test ecx,ecx
    jz .ok
    xor ebx,ebx
.fill:
    mov dword [edi+ebx*4],-1
    inc ebx
    cmp ebx,ecx
    jb .fill
    mov ebx,NameTable           ; built-in members first
.builtin:
    mov eax,[ebx]
    test eax,eax
    jz .lookup
    invoke lstrcmpiW, [esi], eax
    test eax,eax
    jz .hit
    add ebx,8
    jmp .builtin
.hit:
    mov eax,[ebx+4]
    mov [edi],eax
    jmp .names
.lookup:
    invoke FindFunc, [pThis], [esi]
    cmp eax,-1
    je .unknown
    add eax,DISPID_FIRSTFN
    mov [edi],eax
.names:
    cmp dword [cNames],1
    ja .unknown
.ok:
    xor eax,eax
    return
.unknown:
    mov eax,DISP_E_UNKNOWNNAME
    return
endproc

;=============================================================================
;  Arguments, numbers, machine code and callbacks
;=============================================================================

; ArgVariant(pDP, idx) -> EAX = argument idx (0 = leftmost), with
; VT_BYREF|VT_VARIANT followed to the script variable
proc ArgVariant, 2
    %arg avDP:dword, avIdx:dword
    begin
    mov edx,[avDP]
    mov eax,[edx+8]
    sub eax,[avIdx]
    dec eax
    shl eax,4
    add eax,[edx]
.deref:
    cmp word [eax],VT_BYREF_VARIANT
    jne .done
    mov eax,[eax+8]
    jmp .deref
.done:
    return
endproc

; ArgInt(pDP, idx, pOut) -> EAX = 0 and [pOut] = 32-bit value, or -1
; Accepts signed or unsigned 32-bit values; Empty and Null give 0.
proc ArgInt, 3
    %arg aiDP:dword, aiIdx:dword, aiOut:dword
    array aiVar, 16
    begin
    lea ebx,[aiVar]
    invoke VariantInit, ebx
    invoke ArgVariant, [aiDP], [aiIdx]
    invoke VariantCopyInd, ebx, eax
    test eax,eax
    jnz .bad
    xor eax,eax
    cmp word [ebx],VT_NULL
    jbe .store
    invoke VariantChangeType, ebx, ebx, 0, VT_I4
    test eax,eax
    jz .ok
    invoke VariantChangeType, ebx, ebx, 0, VT_UI4
    test eax,eax
    jnz .bad
.ok:
    mov eax,[ebx+8]
.store:
    mov ecx,[aiOut]
    mov [ecx],eax
    invoke VariantClear, ebx
    xor eax,eax
    return
.bad:
    invoke VariantClear, ebx
    mov eax,-1
    return
endproc

; SetUNumber(pVar, value): unsigned 32-bit value (an address) as a Long,
; or as a Double from 2^31. pVar may be NULL.
proc SetUNumber, 2
    %arg snVar:dword, snValue:dword
    begin
    mov edi,[snVar]
    test edi,edi
    jz .done
    xor eax,eax
    mov [edi],eax
    mov [edi+4],eax
    mov [edi+12],eax
    mov ecx,[snValue]
    test ecx,ecx
    js .big
    mov word [edi],VT_I4
    mov [edi+8],ecx
    return
.big:
    push 0
    push ecx
    fild qword [esp]
    add esp,8
    fstp qword [edi+8]
    mov word [edi],VT_R8
.done:
    return
endproc

;-----------------------------------------------------------------------------
;  ParseHex(pText, pDest) -> EAX = bytes, or -1 if the text is invalid
;  Hex digits, optionally separated by spaces, tabs or line breaks.
;  "( ... )" is a comment, and ";" starts a comment that ends at the next
;  line feed. pDest = NULL only counts.
;-----------------------------------------------------------------------------
proc ParseHex, 2
    %arg phText:dword, phDest:dword
    begin
    mov esi,[phText]
    mov edi,[phDest]
    xor ebx,ebx                 ; hex digits seen
    xor edx,edx                 ; high nibble of the current byte
.loop:
    movzx eax,word [esi]
    add esi,2
    test eax,eax
    jz .end
    cmp eax,'('
    je .paren
    cmp eax,';'
    je .semi
    cmp eax,' '
    je .loop
    cmp eax,9
    je .loop
    cmp eax,10
    je .loop
    cmp eax,13
    je .loop
    lea ecx,[eax-'0']
    cmp ecx,9
    jbe .digit
    or eax,0x20
    lea ecx,[eax-'a']
    cmp ecx,5
    ja .bad
    add ecx,10
.digit:
    test edi,edi
    jz .count
    test ebx,1
    jnz .low
    shl ecx,4
    mov edx,ecx
    jmp .count
.low:
    or ecx,edx
    mov eax,ebx
    shr eax,1
    mov [edi+eax],cl
.count:
    inc ebx
    jmp .loop
.paren:
    movzx eax,word [esi]
    add esi,2
    test eax,eax
    jz .bad
    cmp eax,')'
    jne .paren
    jmp .loop
.semi:
    movzx eax,word [esi]
    test eax,eax
    jz .end
    add esi,2
    cmp eax,10
    jne .semi
    jmp .loop
.end:
    test ebx,1
    jnz .bad
    mov eax,ebx
    shr eax,1
    return
.bad:
    mov eax,-1
    return
endproc

; AddBlock(pThis, address, pDispatch) -> EAX = 1, or 0 if the list is full
proc AddBlock, 3
    %arg abThis:dword, abAddr:dword, abDisp:dword
    begin
    mov ebx,[abThis]
    mov eax,[ebx+OBJ_NBLOCKS]
    cmp eax,MAX_BLOCKS
    jae .full
    mov ecx,[ebx+OBJ_BLOCKS]
    mov edx,[abAddr]
    mov [ecx+eax*8],edx
    mov edx,[abDisp]
    mov [ecx+eax*8+4],edx
    inc dword [ebx+OBJ_NBLOCKS]
    mov eax,1
    return
.full:
    xor eax,eax
    return
endproc

; MakeExecutable(address, size) -> EAX nonzero on success
; Turns written memory into read+execute (never writable and executable).
proc MakeExecutable, 2
    %arg mxAddr:dword, mxSize:dword
    %local mxOld:dword
    begin
    lea eax,[mxOld]
    invoke VirtualProtect, [mxAddr], [mxSize], PAGE_EXECUTE_READ, eax
    mov ebx,eax
    invoke FlushInstructionCache, -1, [mxAddr], [mxSize]
    mov eax,ebx
    return
endproc

; AddCode(pThis, hexText) -> EAX = address of the code, or 0
proc AddCode, 2
    %arg acThis:dword, acText:dword
    begin
    invoke ParseHex, [acText], 0
    test eax,eax
    jle .fail
    mov esi,eax
    invoke VirtualAlloc, 0, esi, MEM_COMMIT_RESERVE, PAGE_READWRITE
    test eax,eax
    jz .fail
    mov ebx,eax
    invoke ParseHex, [acText], ebx
    invoke MakeExecutable, ebx, esi
    test eax,eax
    jz .free
    invoke AddBlock, [acThis], ebx, 0
    test eax,eax
    jz .free
    mov eax,ebx
    return
.free:
    invoke VirtualFree, ebx, 0, MEM_RELEASE
.fail:
    xor eax,eax
    return
endproc

;-----------------------------------------------------------------------------
;  MakeCallback(pThis, pDispatch, pTypes, nArgs, retLetter, convLetter)
;  -> EAX = thunk address, or 0
;
;  Block layout (one page, read+execute after setup):
;     0  B8 <ctx>           mov eax, ctx
;     5  B9 <entry>         mov ecx, CallbackEntry
;    10  FF E1              jmp ecx
;    16  context: IDispatch*, nArgs, r= letter, bytes to pop, i= letters
;  The block holds one reference to the script function until the
;  object is released.
;-----------------------------------------------------------------------------
proc MakeCallback, 6
    %arg mcThis:dword, mcDisp:dword, mcTypes:dword, mcCount:dword, mcRet:dword, mcConv:dword
    begin
    invoke VirtualAlloc, 0, CB_ALLOC, MEM_COMMIT_RESERVE, PAGE_READWRITE
    test eax,eax
    jz .fail
    mov ebx,eax
    mov eax,[mcDisp]
    mov [ebx+CB_CTX+CTX_DISP],eax
    mov eax,[mcCount]
    mov [ebx+CB_CTX+CTX_NARGS],eax
    mov eax,[mcRet]
    mov [ebx+CB_CTX+CTX_RET],eax
    lea edi,[ebx+CB_CTX+CTX_TYPES]
    mov esi,[mcTypes]
    mov ecx,MAX_ARGS+1
    rep movsb
    ; stdcall: the callback removes its arguments (d and q take 8 bytes)
    xor edx,edx
    mov eax,[mcConv]
    cmp al,'c'
    je .stackdone
    cmp al,'m'
    je .stackdone
    mov esi,[mcTypes]
    mov ecx,[mcCount]
.size:
    test ecx,ecx
    jz .stackdone
    add edx,4
    mov al,[esi]
    cmp al,'d'
    je .eight
    cmp al,'q'
    jne .sized
.eight:
    add edx,4
.sized:
    inc esi
    dec ecx
    jmp .size
.stackdone:
    mov [ebx+CB_CTX+CTX_STACK],edx
    mov byte [ebx],0xB8
    lea eax,[ebx+CB_CTX]
    mov [ebx+1],eax
    mov byte [ebx+5],0xB9
    mov dword [ebx+6],CallbackEntry
    mov word [ebx+10],0xE1FF
    invoke MakeExecutable, ebx, CB_ALLOC
    test eax,eax
    jz .free
    invoke AddBlock, [mcThis], ebx, [mcDisp]
    test eax,eax
    jz .free
    mov ecx,[mcDisp]            ; AddRef: the block keeps the function
    mov eax,[ecx]
    push ecx
    call [eax+4]
    mov eax,ebx
    return
.free:
    invoke VirtualFree, ebx, 0, MEM_RELEASE
.fail:
    xor eax,eax
    return
endproc

; NativeToVariant(pVar, letter, low, high): one callback argument -> VARIANT
; (pVar is zeroed by the caller; high is used by d and q)
proc NativeToVariant, 4
    %arg nvVar:dword, nvLetter:dword, nvLow:dword, nvHigh:dword
    begin
    mov ebx,[nvVar]
    mov eax,[nvLetter]
    mov ecx,[nvLow]
    cmp al,'d'
    je .double
    cmp al,'f'
    je .float
    cmp al,'q'
    je .int64
    cmp al,'s'
    je .astr
    cmp al,'w'
    je .wstr
    cmp al,'a'
    je .disp
    cmp al,'k'
    je .unk
    cmp al,'c'
    je .char
    cmp al,'t'
    je .short
    cmp al,'u'
    je .unsigned
    cmp al,'p'
    je .unsigned
.long:                          ; l, h
    mov word [ebx],VT_I4
    mov [ebx+8],ecx
    return
.char:
    movsx ecx,cl
    jmp .long
.short:
    movsx ecx,cx
    jmp .long
.unsigned:
    test ecx,ecx
    jns .long
    push 0
    push ecx
    fild qword [esp]
    add esp,8
    fstp qword [ebx+8]
    mov word [ebx],VT_R8
    return
.int64:
    mov eax,ecx
    sar eax,31
    cmp eax,[nvHigh]
    je .long                    ; fits in 32 bits
    fild qword [nvLow]
    fstp qword [ebx+8]
    mov word [ebx],VT_R8
    return
.double:
    mov [ebx+8],ecx
    mov eax,[nvHigh]
    mov [ebx+12],eax
    mov word [ebx],VT_R8
    return
.float:
    fld dword [nvLow]
    fstp qword [ebx+8]
    mov word [ebx],VT_R8
    return
.astr:
    invoke AnsiToBstr, ecx, CP_ACP
    mov word [ebx],VT_BSTR
    mov [ebx+8],eax
    return
.wstr:
    invoke SysAllocString, ecx
    mov word [ebx],VT_BSTR
    mov [ebx+8],eax
    return
.disp:
    mov word [ebx],VT_DISPATCH
    jmp .iface
.unk:
    mov word [ebx],VT_UNKNOWN
.iface:
    mov [ebx+8],ecx
    test ecx,ecx
    jz .done
    mov eax,[ecx]               ; the VARIANT owns a reference
    push ecx
    call [eax+4]
.done:
    return
endproc

;-----------------------------------------------------------------------------
;  CallbackEntry: reached from a callback thunk with EAX = context.
;  The arguments are on the stack, as for any x86 function. They are
;  converted to VARIANTs and the script function is called with
;  IDispatch::Invoke(DISPID_VALUE, DISPATCH_METHOD). The result goes to
;  EAX, EDX:EAX or ST(0). For stdcall callbacks the argument bytes are
;  removed here: the return address is moved up past the arguments,
;  because "ret n" needs a constant.
;-----------------------------------------------------------------------------
proc CallbackEntry, 0
    array ceVars, VARIANT_SIZE*MAX_ARGS
    array ceRes, 16
    array ceDP, 16
    array ceRet, 8
    %local ceCount:dword
    begin
    mov ebx,eax                 ; context
    lea edi,[ceVars]
    mov ecx,VARIANT_SIZE*MAX_ARGS/4
    xor eax,eax
    rep stosd
    lea edi,[ceRes]
    mov ecx,4
    rep stosd
    mov [ceRet],eax
    mov [ceRet+4],eax
    mov eax,[ebx+CTX_NARGS]
    mov [ceCount],eax

    xor esi,esi
    lea edi,[ebp+8]             ; first argument
.arg:
    cmp esi,[ceCount]
    jae .call
    movzx ecx,byte [ebx+CTX_TYPES+esi]
    mov eax,[ceCount]           ; rgvarg is right to left
    sub eax,esi
    dec eax
    shl eax,4
    lea edx,[ceVars]
    add eax,edx
    cmp cl,'d'
    je .two
    cmp cl,'q'
    je .two
    invoke NativeToVariant, eax, ecx, [edi], 0
    add edi,4
    jmp .next
.two:
    invoke NativeToVariant, eax, ecx, [edi], [edi+4]
    add edi,8
.next:
    inc esi
    jmp .arg

.call:
    lea eax,[ceVars]
    mov [ceDP],eax
    mov dword [ceDP+4],0
    mov eax,[ceCount]
    mov [ceDP+8],eax
    mov dword [ceDP+12],0
    mov esi,[ebx+CTX_DISP]
    mov ecx,[esi]
    lea eax,[ceRes]
    lea edx,[ceDP]
    invoke [ecx+24], esi, 0, IID_NULL, 0, DISPATCH_METHOD, edx, eax, 0, 0

    movzx eax,byte [ebx+CTX_RET]
    test eax,eax
    jz .cleanup
    lea edi,[ceRes]
    cmp word [edi],VT_NULL
    jbe .cleanup
    cmp al,'d'
    je .rdouble
    cmp al,'f'
    je .rfloat
    cmp al,'q'
    je .rint64
    invoke VariantChangeType, edi, edi, 0, VT_I4
    test eax,eax
    jz .r32
    invoke VariantChangeType, edi, edi, 0, VT_UI4
    test eax,eax
    jnz .cleanup
.r32:
    mov eax,[edi+8]
    mov [ceRet],eax
    jmp .cleanup
.rint64:
    invoke VariantChangeType, edi, edi, 0, VT_I8
    test eax,eax
    jz .r64
    invoke VariantChangeType, edi, edi, 0, VT_UI8
    test eax,eax
    jnz .cleanup
    jmp .r64
.rdouble:
    invoke VariantChangeType, edi, edi, 0, VT_R8
    test eax,eax
    jnz .cleanup
.r64:
    mov eax,[edi+8]
    mov [ceRet],eax
    mov eax,[edi+12]
    mov [ceRet+4],eax
    jmp .cleanup
.rfloat:
    invoke VariantChangeType, edi, edi, 0, VT_R4
    test eax,eax
    jnz .cleanup
    fld dword [edi+8]
    fstp qword [ceRet]

.cleanup:
    xor esi,esi
.clear:
    cmp esi,[ceCount]
    jae .clearres
    mov eax,esi
    shl eax,4
    lea edx,[ceVars]
    add eax,edx
    invoke VariantClear, eax
    inc esi
    jmp .clear
.clearres:
    lea eax,[ceRes]
    invoke VariantClear, eax

    movzx eax,byte [ebx+CTX_RET]
    cmp al,'d'
    je .fpu
    cmp al,'f'
    jne .ints
.fpu:
    fld qword [ceRet]           ; floating-point result in ST(0)
.ints:
    mov ecx,[ebx+CTX_STACK]
    mov eax,[ceRet]
    mov edx,[ceRet+4]
    lea esp,[ebp-%$localsize-12]
    pop edi
    pop esi
    pop ebx
    leave
    test ecx,ecx
    jz .plain
    push eax                    ; stdcall: drop ecx bytes of arguments
    mov eax,[esp+4]
    mov [esp+4+ecx],eax
    pop eax
    add esp,ecx
.plain:
    ret
endproc

;-----------------------------------------------------------------------------
;  DoRegister(pThis, pDP, pVarRes, mode)
;    MODE_REGISTER  Register(dll, name [, i=] [, f=] [, r=])         -> Boolean
;    MODE_ADDR      RegisterAddr(address, name [, ...])              -> Boolean
;    MODE_CODE      RegisterCode(hex [, name [, ...]])               -> address
;    MODE_CALLBACK  RegisterCallback(function [, i=] [, r=] [, f=])  -> address
;-----------------------------------------------------------------------------
proc DoRegister, 4
    %arg pThis:dword, pDP:dword, pVarRes:dword, mode:dword
    array vArg0, 16
    array vFn, 16
    array vOpt, 16
    array ansiName, 136
    array types, 36
    %local cArgs:dword, idx:dword, hMod:dword, pProc:dword, nArgs:dword
    %local conv:dword, rett:dword, result:dword, bstrFn:dword
    %local optStart:dword, minArgs:dword, addr:dword
    %local vArgs:dword, vRet:dword, vConv:dword
    begin

    xor eax,eax
    mov [result],eax
    mov [hMod],eax
    mov [pProc],eax
    mov [nArgs],eax
    mov [rett],eax
    mov [addr],eax
    mov byte [types],0
    mov dword [conv],'s'
    lea eax,[vArg0]
    invoke VariantInit, eax
    lea eax,[vFn]
    invoke VariantInit, eax
    lea eax,[vOpt]
    invoke VariantInit, eax

    ; argument counts and letter sets per mode
    mov dword [minArgs],2
    mov dword [optStart],2
    mov dword [vArgs],szValidArg
    mov dword [vRet],szValidRet
    mov dword [vConv],szValidConv
    cmp dword [mode],MODE_CODE
    jne .notcode
    mov dword [minArgs],1
.notcode:
    cmp dword [mode],MODE_CALLBACK
    jne .counts
    mov dword [minArgs],1
    mov dword [optStart],1
    mov dword [vArgs],szValidCbArg
    mov dword [vRet],szValidCbRet
    mov dword [vConv],szValidCbConv
.counts:
    mov edx,[pDP]
    cmp dword [edx+12],0
    jne .badcount
    mov eax,[edx+8]
    mov [cArgs],eax
    cmp eax,[minArgs]
    jb .badcount
    mov ecx,[optStart]
    add ecx,3
    cmp eax,ecx
    ja .badcount

    ; ---- argument 0 ----
    mov eax,[mode]
    cmp eax,MODE_ADDR
    je .arg0addr
    cmp eax,MODE_CALLBACK
    je .arg0func
    lea eax,[vArg0]             ; DLL name or hex code
    invoke GetStrArg, [pDP], 0, eax
    test eax,eax
    jz .finish
    jmp .arg0done
.arg0addr:
    lea eax,[pProc]
    invoke ArgInt, [pDP], 0, eax
    test eax,eax
    jnz .finish
    cmp dword [pProc],0
    je .finish
    jmp .arg0done
.arg0func:
    invoke ArgVariant, [pDP], 0
    lea ebx,[vArg0]
    invoke VariantCopyInd, ebx, eax
    test eax,eax
    jnz .finish
    invoke VariantChangeType, ebx, ebx, 0, VT_DISPATCH
    test eax,eax
    jnz .finish
    cmp dword [vArg0+8],0
    je .finish
.arg0done:

    ; RegisterCode(hex) alone: just place the code
    cmp dword [mode],MODE_CODE
    jne .name
    cmp dword [cArgs],1
    jne .name
    invoke AddCode, [pThis], [vArg0+8]
    mov [addr],eax
    jmp .finish

    ; ---- argument 1: the method name ----
.name:
    cmp dword [mode],MODE_CALLBACK
    je .options
    lea eax,[vFn]
    invoke GetStrArg, [pDP], 1, eax
    test eax,eax
    jz .finish
    mov [bstrFn],eax
    invoke SysStringLen, eax
    test eax,eax
    jz .finish
    cmp eax,FN_NAMECH-1
    ja .finish

    ; ---- "i=...", "f=...", "r=..." in any order ----
.options:
    mov eax,[optStart]
    mov [idx],eax
.optloop:
    mov eax,[idx]
    cmp eax,[cArgs]
    jae .optdone
    lea eax,[vOpt]
    invoke VariantClear, eax
    lea eax,[vOpt]
    invoke GetStrArg, [pDP], [idx], eax
    test eax,eax
    jz .finish
    mov esi,eax
    invoke SysStringLen, esi
    cmp eax,2
    jb .finish
    cmp word [esi+2],'='
    jne .finish
    movzx eax,word [esi]
    or eax,0x20
    add esi,4
    cmp eax,'i'
    je .opt_i
    cmp eax,'f'
    je .opt_f
    cmp eax,'r'
    je .opt_r
    jmp .finish
.opt_i:
    lea edi,[types]
    invoke CopyLetters, esi, edi, MAX_ARGS, [vArgs]
    cmp eax,-1
    je .finish
    mov [nArgs],eax
    jmp .optnext
.opt_f:
    lea edi,[ansiName]
    invoke CopyLetters, esi, edi, 1, [vConv]
    cmp eax,-1
    je .finish
    test eax,eax
    jz .optnext
    movzx eax,byte [edi]
    mov [conv],eax
    jmp .optnext
.opt_r:
    lea edi,[ansiName]
    invoke CopyLetters, esi, edi, 1, [vRet]
    cmp eax,-1
    je .finish
    test eax,eax
    jz .optnext
    movzx eax,byte [edi]
    mov [rett],eax
.optnext:
    inc dword [idx]
    jmp .optloop
.optdone:

    ; ---- the function's address ----
    mov eax,[mode]
    cmp eax,MODE_CALLBACK
    je .callback
    cmp eax,MODE_ADDR
    je .register                ; address already in pProc
    cmp eax,MODE_CODE
    je .code
    invoke LoadLibraryW, [vArg0+8]
    test eax,eax
    jz .finish
    mov [hMod],eax
    lea edi,[ansiName]
    invoke WideCharToMultiByte, CP_ACP, 0, [bstrFn], -1, edi, 128, 0, 0
    test eax,eax
    jz .finish
    invoke GetProcAddress, [hMod], edi
    test eax,eax
    jnz .gotproc
    invoke lstrlenA, edi        ; try the ANSI name: MessageBox -> MessageBoxA
    mov word [edi+eax],'A'
    invoke GetProcAddress, [hMod], edi
    test eax,eax
    jz .finish
.gotproc:
    mov [pProc],eax
    jmp .register
.code:
    invoke AddCode, [pThis], [vArg0+8]
    test eax,eax
    jz .finish
    mov [pProc],eax

    ; ---- add or replace the method ----
.register:
    invoke FindFunc, [pThis], [bstrFn]
    mov ebx,[pThis]
    cmp eax,-1
    jne .reuse
    mov eax,[ebx+OBJ_COUNT]
    cmp eax,MAX_FUNCS
    jae .finish
    inc dword [ebx+OBJ_COUNT]
    imul edi,eax,FN_SIZE
    add edi,[ebx+OBJ_TABLE]
    jmp .fill
.reuse:
    imul edi,eax,FN_SIZE
    add edi,[ebx+OBJ_TABLE]
    mov eax,[edi+FN_HMOD]
    test eax,eax
    jz .fill
    invoke FreeLibrary, eax
.fill:
    invoke lstrcpynW, edi, [bstrFn], FN_NAMECH
    mov eax,[pProc]
    mov [edi+FN_PROC],eax
    mov [addr],eax
    mov eax,[hMod]
    mov [edi+FN_HMOD],eax
    mov dword [hMod],0          ; now owned by the table
    mov eax,[nArgs]
    mov [edi+FN_NARGS],eax
    mov eax,[conv]
    mov [edi+FN_CONV],eax
    mov eax,[rett]
    mov [edi+FN_RET],eax
    lea esi,[types]
    add edi,FN_TYPES
    mov ecx,MAX_ARGS+1
    rep movsb
    mov dword [result],-1
    jmp .finish

.callback:
    lea eax,[types]
    invoke MakeCallback, [pThis], [vArg0+8], eax, [nArgs], [rett], [conv]
    mov [addr],eax

.finish:
    mov eax,[hMod]
    test eax,eax
    jz .clean
    invoke FreeLibrary, eax
.clean:
    lea eax,[vArg0]
    invoke VariantClear, eax
    lea eax,[vFn]
    invoke VariantClear, eax
    lea eax,[vOpt]
    invoke VariantClear, eax
    mov eax,[pVarRes]
    test eax,eax
    jz .ret
    cmp dword [mode],MODE_CODE
    jae .resaddr
    mov dword [eax],VT_BOOL
    mov dword [eax+4],0
    mov ecx,[result]
    mov [eax+8],ecx
    mov dword [eax+12],0
    jmp .ret
.resaddr:                       ; RegisterCode, RegisterCallback: address or 0
    invoke SetUNumber, eax, [addr]
.ret:
    xor eax,eax
    return
.badcount:
    mov eax,DISP_E_BADPARAMCOUNT
    return
endproc

;-----------------------------------------------------------------------------
;  WrapInvoke(this, dispid, riid, lcid, wFlags, pDP, pVarRes, pExcepInfo,
;             puArgErr)
;-----------------------------------------------------------------------------
proc WrapInvoke, 9
    %arg pThis:dword, dispid:dword, riid:dword, lcid:dword, wFlags:dword
    %arg pDP:dword, pVarRes:dword, pExcepInfo:dword, puArgErr:dword
    array tmpVars, VARIANT_SIZE*MAX_ARGS
    array slots, 4*MAX_SLOTS
    array bufs, 4*MAX_ARGS
    array srcs, 4*MAX_ARGS
    array res, 24
    array msg, 384
    %local nArgs:dword, nSlots:dword, idx:dword, hr:dword, status:dword
    begin

    mov eax,[dispid]
    cmp eax,DISPID_FIRSTFN
    jae .function
    cmp eax,DISPID_REGISTER
    je .register
    cmp eax,DISPID_REGADDR
    je .regaddr
    cmp eax,DISPID_REGCODE
    je .regcode
    cmp eax,DISPID_REGCALLBACK
    je .regcallback
    cmp eax,DISPID_LASTERROR
    je .lasterror
    cmp eax,DISPID_BITNESS
    je .bitness
    cmp eax,DISPID_MEMALLOC
    je .memalloc
    cmp eax,DISPID_MEMFREE
    je .memfree
    cmp eax,DISPID_STRGET
    je .strget
    jmp .notfound

.register:
    invoke DoRegister, [pThis], [pDP], [pVarRes], MODE_REGISTER
    return
.regaddr:
    invoke DoRegister, [pThis], [pDP], [pVarRes], MODE_ADDR
    return
.regcode:
    invoke DoRegister, [pThis], [pDP], [pVarRes], MODE_CODE
    return
.regcallback:
    invoke DoRegister, [pThis], [pDP], [pVarRes], MODE_CALLBACK
    return

.bitness:
    invoke SetUNumber, [pVarRes], 32
    xor eax,eax
    return

.memalloc:                      ; MemAlloc(bytes [, zero]): always zeroed
    mov edx,[pDP]
    mov eax,[edx+8]
    cmp eax,1
    jb .badcount
    cmp eax,2
    ja .badcount
    lea eax,[res]
    invoke ArgInt, [pDP], 0, eax
    test eax,eax
    jnz .mismatch
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, [res]
    invoke SetUNumber, [pVarRes], eax
    xor eax,eax
    return

.memfree:                       ; MemFree(address)
    mov edx,[pDP]
    cmp dword [edx+8],1
    jne .badcount
    lea eax,[res]
    invoke ArgInt, [pDP], 0, eax
    test eax,eax
    jnz .mismatch
    mov eax,[res]
    test eax,eax
    jz .memfreed
    invoke HeapFree, [hHeap], 0, eax
.memfreed:
    xor eax,eax
    return

.strget:                        ; StrGet(address [, "w" | "s" | "z"])
    mov edx,[pDP]
    mov eax,[edx+8]
    cmp eax,1
    jb .badcount
    cmp eax,2
    ja .badcount
    lea eax,[res]
    invoke ArgInt, [pDP], 0, eax
    test eax,eax
    jnz .mismatch
    mov esi,'w'
    mov edx,[pDP]
    cmp dword [edx+8],2
    jb .sgread
    lea ebx,[tmpVars]
    invoke GetStrArg, [pDP], 1, ebx
    test eax,eax
    jz .sgclear
    movzx esi,word [eax]
    or esi,0x20
.sgclear:
    invoke VariantClear, ebx
.sgread:
    mov ecx,[res]
    xor eax,eax
    test ecx,ecx
    jz .sgset
    cmp esi,'w'
    je .sgwide
    mov edx,CP_ACP
    cmp esi,'z'
    jne .sgansi
    mov edx,CP_OEMCP
.sgansi:
    invoke AnsiToBstr, ecx, edx
    jmp .sgset
.sgwide:
    invoke SysAllocString, ecx
.sgset:
    mov edi,[pVarRes]
    test edi,edi
    jz .sgdrop
    mov dword [edi],VT_BSTR
    mov dword [edi+4],0
    mov [edi+8],eax
    mov dword [edi+12],0
    xor eax,eax
    return
.sgdrop:
    invoke SysFreeString, eax
    xor eax,eax
    return
.mismatch:
    mov eax,DISP_E_TYPEMISMATCH
    return

.lasterror:
    mov edi,[pVarRes]
    test edi,edi
    jz .lastok
    mov ebx,[pThis]
    mov dword [edi],VT_I4
    mov dword [edi+4],0
    mov eax,[ebx+OBJ_LASTERR]
    mov [edi+8],eax
    mov dword [edi+12],0
.lastok:
    xor eax,eax
    return

.function:
    sub eax,DISPID_FIRSTFN
    mov ebx,[pThis]
    cmp eax,[ebx+OBJ_COUNT]
    jae .notfound
    imul eax,eax,FN_SIZE
    add eax,[ebx+OBJ_TABLE]
    mov ebx,eax                 ; EBX = table entry
    mov edx,[pDP]
    cmp dword [edx+12],0
    jne .nonamed
    mov eax,[edx+8]
    cmp eax,[ebx+FN_NARGS]
    jne .badcount
    mov [nArgs],eax

    xor eax,eax
    lea edi,[tmpVars]
    mov ecx,VARIANT_SIZE*MAX_ARGS/4
    rep stosd
    lea edi,[bufs]
    mov ecx,MAX_ARGS
    rep stosd
    lea edi,[srcs]
    mov ecx,MAX_ARGS
    rep stosd
    mov [nSlots],eax
    mov [hr],eax
    mov [idx],eax

.argloop:
    mov esi,[idx]
    cmp esi,[nArgs]
    jae .argsdone
    mov edx,[pDP]
    mov eax,[nArgs]
    sub eax,esi
    dec eax
    shl eax,4
    add eax,[edx]
.deref:
    cmp word [eax],VT_BYREF_VARIANT
    jne .derefd
    mov eax,[eax+8]
    jmp .deref
.derefd:
    lea edx,[srcs]
    mov [edx+esi*4],eax
    mov edi,eax
    mov ecx,esi
    shl ecx,4
    lea edx,[tmpVars]
    add ecx,edx
    mov eax,[nSlots]
    lea edx,[slots]
    lea eax,[edx+eax*4]
    lea edx,[bufs]
    lea edx,[edx+esi*4]
    movzx esi,byte [ebx+FN_TYPES+esi]
    invoke PrepArg, edi, ecx, esi, edx, eax
    cmp eax,-1
    je .typemismatch
    add [nSlots],eax
    inc dword [idx]
    jmp .argloop

.argsdone:
    xor ecx,ecx                 ; FPU result for r=d and r=f
    mov eax,[ebx+FN_RET]
    cmp al,'d'
    je .fpu
    cmp al,'f'
    jne .nofpu
.fpu:
    inc ecx
.nofpu:
    lea eax,[slots]
    lea edx,[res]
    invoke DoCall, [ebx+FN_PROC], eax, [nSlots], edx, ecx
    test eax,eax
    jnz .exception
    mov eax,[res+RES_LASTERR]
    mov ecx,[pThis]
    mov [ecx+OBJ_LASTERR],eax

    ; write back 'r' and 'n'
    xor esi,esi
.wbloop:
    cmp esi,[nArgs]
    jae .result
    lea edx,[bufs]
    mov edi,[edx+esi*4]
    test edi,edi
    jz .wbnext
    lea edx,[srcs]
    mov edx,[edx+esi*4]
    mov al,[ebx+FN_TYPES+esi]
    cmp al,'r'
    je .wbstr
    cmp al,'n'
    jne .wbnext
    mov eax,[edi]
    test eax,eax
    js .wbbig
    invoke StoreVariant, edx, VT_I4, eax, 0
    jmp .wbnext
.wbbig:
    push 0
    push eax
    fild qword [esp]
    fstp qword [esp]
    pop eax
    pop ecx
    invoke StoreVariant, edx, VT_R8, eax, ecx
    jmp .wbnext
.wbstr:
    push edx
    invoke AnsiToBstr, edi, CP_ACP
    pop edx
    invoke StoreVariant, edx, VT_BSTR, eax, 0
.wbnext:
    inc esi
    jmp .wbloop

.result:
    mov edi,[pVarRes]
    test edi,edi
    jz .cleanup
    xor eax,eax
    mov [edi],eax
    mov [edi+4],eax
    mov [edi+8],eax
    mov [edi+12],eax
    mov eax,[ebx+FN_RET]
    mov ecx,[res+RES_EAX]
    test eax,eax
    jz .cleanup
    cmp al,'d'
    je .r_r8
    cmp al,'f'
    je .r_r8
    cmp al,'q'
    je .r_q
    cmp al,'s'
    je .r_astr
    cmp al,'w'
    je .r_wstr
    cmp al,'a'
    je .r_disp
    cmp al,'k'
    je .r_unk
    cmp al,'c'
    je .r_char
    cmp al,'t'
    je .r_short
    cmp al,'u'
    je .r_uint
    cmp al,'p'
    je .r_uint
.r_i4:                          ; l, h
    mov dword [edi],VT_I4
    mov [edi+8],ecx
    jmp .cleanup
.r_char:
    movsx ecx,cl
    jmp .r_i4
.r_short:
    movsx ecx,cx
    jmp .r_i4
.r_uint:                        ; u, p: unsigned 32-bit
    test ecx,ecx
    jns .r_i4
    mov [res+RES_FPU],ecx
    mov dword [res+RES_FPU+4],0
    fild qword [res+RES_FPU]
    fstp qword [res+RES_FPU]
    jmp .r_r8
.r_q:                           ; EDX:EAX
    mov edx,[res+RES_EDX]
    mov eax,ecx
    sar eax,31
    cmp eax,edx
    je .r_i4                    ; fits in 32 bits
    fild qword [res+RES_EAX]
    fstp qword [res+RES_FPU]
.r_r8:
    mov dword [edi],VT_R8
    mov eax,[res+RES_FPU]
    mov [edi+8],eax
    mov eax,[res+RES_FPU+4]
    mov [edi+12],eax
    jmp .cleanup
.r_astr:
    invoke AnsiToBstr, ecx, CP_ACP
    mov dword [edi],VT_BSTR
    mov [edi+8],eax
    jmp .cleanup
.r_wstr:
    invoke SysAllocString, ecx
    mov dword [edi],VT_BSTR
    mov [edi+8],eax
    jmp .cleanup
.r_disp:
    mov dword [edi],VT_DISPATCH
    mov [edi+8],ecx
    jmp .cleanup
.r_unk:
    mov dword [edi],VT_UNKNOWN
    mov [edi+8],ecx

.cleanup:
    xor esi,esi
.cloop:
    cmp esi,MAX_ARGS
    jae .done
    mov eax,esi
    shl eax,4
    lea edx,[tmpVars]
    add eax,edx
    invoke VariantClear, eax
    lea edx,[bufs]
    mov eax,[edx+esi*4]
    test eax,eax
    jz .cnext
    invoke HeapFree, [hHeap], 0, eax
.cnext:
    inc esi
    jmp .cloop
.done:
    mov eax,[hr]
    return

.exception:
    mov [status],eax
    mov dword [hr],DISP_E_EXCEPTION
    mov esi,[pExcepInfo]
    test esi,esi
    jz .cleanup
    mov edi,esi
    mov ecx,EI_SIZE/4
    xor eax,eax
    rep stosd
    mov eax,[status]
    mov [esi+EI_SCODE],eax
    invoke SysAllocString, wszSource
    mov [esi+EI_SOURCE],eax
    lea eax,[msg]
    invoke wsprintfW, eax, wszExcFmt, [status], ebx
    add esp,16                  ; wsprintfW is cdecl
    lea eax,[msg]
    invoke SysAllocString, eax
    mov [esi+EI_DESC],eax
    jmp .cleanup

.typemismatch:
    mov eax,[puArgErr]
    test eax,eax
    jz .tm2
    mov ecx,[nArgs]
    sub ecx,[idx]
    dec ecx
    mov [eax],ecx
.tm2:
    mov dword [hr],DISP_E_TYPEMISMATCH
    jmp .cleanup
.notfound:
    mov eax,DISP_E_MEMBERNOTFOUND
    return
.badcount:
    mov eax,DISP_E_BADPARAMCOUNT
    return
.nonamed:
    mov eax,DISP_E_NONAMEDARGS
    return
endproc

;=============================================================================
;  Class factory
;=============================================================================

proc CFQueryInterface, 3
    %arg pThis:dword, riid:dword, ppv:dword
    begin
    mov eax,[ppv]
    test eax,eax
    jz .pointer
    mov dword [eax],0
    invoke GuidEqual, [riid], IID_IUnknown
    test eax,eax
    jnz .ok
    invoke GuidEqual, [riid], IID_IClassFactory
    test eax,eax
    jz .nointerface
.ok:
    mov eax,[ppv]
    mov ecx,[pThis]
    mov [eax],ecx
    invoke InterlockedIncrement, gLockCount
    xor eax,eax
    return
.nointerface:
    mov eax,E_NOINTERFACE
    return
.pointer:
    mov eax,E_POINTER
    return
endproc

proc CFAddRef, 1
    %arg pThis:dword
    begin
    invoke InterlockedIncrement, gLockCount
    mov eax,2
    return
endproc

proc CFRelease, 1
    %arg pThis:dword
    begin
    invoke InterlockedDecrement, gLockCount
    mov eax,1
    return
endproc

proc CFCreateInstance, 4
    %arg pThis:dword, pUnkOuter:dword, riid:dword, ppv:dword
    begin
    mov eax,[ppv]
    test eax,eax
    jz .pointer
    mov dword [eax],0
    cmp dword [pUnkOuter],0
    jne .noagg
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, OBJ_SIZE
    test eax,eax
    jz .nomem
    mov ebx,eax
    mov dword [ebx+OBJ_VTBL],WrapVtbl
    mov dword [ebx+OBJ_REF],1
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, TABLE_BYTES
    test eax,eax
    jz .notable
    mov [ebx+OBJ_TABLE],eax
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, MAX_BLOCKS*BLOCK_SIZE
    test eax,eax
    jz .noblocks
    mov [ebx+OBJ_BLOCKS],eax
    invoke InterlockedIncrement, gObjCount
    invoke WrapQueryInterface, ebx, [riid], [ppv]
    mov esi,eax
    invoke WrapRelease, ebx
    mov eax,esi
    return
.noblocks:
    invoke HeapFree, [hHeap], 0, [ebx+OBJ_TABLE]
.notable:
    invoke HeapFree, [hHeap], 0, ebx
.nomem:
    mov eax,E_OUTOFMEMORY
    return
.noagg:
    mov eax,CLASS_E_NOAGGREGATION
    return
.pointer:
    mov eax,E_POINTER
    return
endproc

proc CFLockServer, 2
    %arg pThis:dword, fLock:dword
    begin
    cmp dword [fLock],0
    je .unlock
    invoke InterlockedIncrement, gLockCount
    xor eax,eax
    return
.unlock:
    invoke InterlockedDecrement, gLockCount
    xor eax,eax
    return
endproc

;=============================================================================
;  Exported COM server functions
;=============================================================================

_DllGetClassObject:
proc DllGetClassObject, 3
    %arg rclsid:dword, riid:dword, ppv:dword
    begin
    mov eax,[ppv]
    test eax,eax
    jz .pointer
    mov dword [eax],0
    invoke GuidEqual, [rclsid], CLSID_DynamicWrapper
    test eax,eax
    jz .noclass
    invoke CFQueryInterface, ClassFactory, [riid], [ppv]
    return
.noclass:
    mov eax,CLASS_E_CLASSNOTAVAILABLE
    return
.pointer:
    mov eax,E_POINTER
    return
endproc

_DllCanUnloadNow:
proc DllCanUnloadNow, 0
    begin
    mov eax,[gObjCount]
    or eax,[gLockCount]
    jnz .busy
    xor eax,eax
    return
.busy:
    mov eax,S_FALSE
    return
endproc

proc SetRegValue, 3
    %arg pSubKey:dword, pName:dword, pData:dword
    %local hKey:dword
    begin
    lea eax,[hKey]
    invoke RegCreateKeyExA, HKEY_CLASSES_ROOT, [pSubKey], 0, 0, 0, KEY_WRITE, 0, eax, 0
    test eax,eax
    jnz .done
    invoke lstrlenA, [pData]
    inc eax
    invoke RegSetValueExA, [hKey], [pName], 0, REG_SZ, [pData], eax
    mov esi,eax
    invoke RegCloseKey, [hKey]
    mov eax,esi
.done:
    return
endproc

_DllRegisterServer:
proc DllRegisterServer, 0
    begin
    invoke GetModuleFileNameA, [hInstance], szModulePath, 260
    test eax,eax
    jz .fail
    invoke SetRegValue, szClsidKey, 0, szFriendly
    test eax,eax
    jnz .fail
    invoke SetRegValue, szInprocKey, 0, szModulePath
    test eax,eax
    jnz .fail
    invoke SetRegValue, szInprocKey, szThreading, szApartment
    test eax,eax
    jnz .fail
    invoke SetRegValue, szProgIDKey, 0, szProgID
    test eax,eax
    jnz .fail
    invoke SetRegValue, szProgID, 0, szFriendly
    test eax,eax
    jnz .fail
    invoke SetRegValue, szProgIDClsid, 0, szClsidStr
    test eax,eax
    jnz .fail
    xor eax,eax
    return
.fail:
    invoke DllUnregisterServer
    mov eax,SELFREG_E_CLASS
    return
endproc

_DllUnregisterServer:
proc DllUnregisterServer, 0
    array buf, 64
    %local cb:dword
    begin
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szInprocKey
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgIDKey
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szClsidKey
    mov dword [cb],64
    lea eax,[cb]
    lea edx,[buf]
    invoke RegQueryValueA, HKEY_CLASSES_ROOT, szProgIDClsid, edx, eax
    test eax,eax
    jnz .done
    lea edx,[buf]
    invoke lstrcmpiA, edx, szClsidStr
    test eax,eax
    jnz .done
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgIDClsid
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgID
.done:
    xor eax,eax
    return
endproc

