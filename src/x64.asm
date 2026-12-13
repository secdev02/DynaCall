;=============================================================================
;  x64.asm - DynaCall "DynamicWrapper" for 64-bit Windows (NASM)
;
;  Part of DynaCall: one COM object (ProgID "DynamicWrapper") built for
;  x86, x64 and ARM64 from three sources that implement the same design.
;  See README.md for the script-level reference.
;
;  x64 specifics (DoCall):
;    - arguments 1-4 go into RCX, RDX, R8, R9 and, at the same time, into
;      XMM0-XMM3, so integer, floating-point and varargs callees all work
;    - 32 bytes of shadow space, RSP 16-byte aligned at the CALL
;    - results come from RAX and XMM0
;    - crashes in the called function are caught with table-based SEH
;      (.pdata/.xdata, RtlUnwindEx); every procedure has unwind data
;    - callbacks: a 23-byte thunk per callback (mov rax,ctx / mov r11,
;      CallbackEntry / jmp r11) leads into CallbackEntry, which calls the
;      script function through IDispatch::Invoke
;=============================================================================

bits 64
default rel

; Newer NASM versions warn under -Wall about absolute addresses into other
; sections; the vtables need them and the linker relocates them.
[warning -unknown-warning]
[warning -reloc-abs-dword]
[warning -reloc-abs-qword]

;=============================================================================
;  Constants (defined with %define so that "invoke" sees plain numbers)
;=============================================================================

; HRESULTs
%define S_OK                      0
%define S_FALSE                   1
%define E_NOINTERFACE             0x80004002
%define E_POINTER                 0x80004003
%define E_OUTOFMEMORY             0x8007000E
%define CLASS_E_NOAGGREGATION     0x80040110
%define CLASS_E_CLASSNOTAVAILABLE 0x80040111
%define SELFREG_E_CLASS           0x80040201
%define DISP_E_MEMBERNOTFOUND     0x80020003
%define DISP_E_TYPEMISMATCH       0x80020005
%define DISP_E_UNKNOWNNAME        0x80020006
%define DISP_E_NONAMEDARGS        0x80020007
%define DISP_E_EXCEPTION          0x80020009
%define DISP_E_BADINDEX           0x8002000B
%define DISP_E_BADPARAMCOUNT      0x8002000E

; VARIANT types
%define VT_EMPTY          0
%define VT_NULL           1
%define VT_I4             3
%define VT_R4             4
%define VT_R8             5
%define VT_BSTR           8
%define VT_DISPATCH       9
%define VT_BOOL           11
%define VT_UNKNOWN        13
%define VT_UI4            19
%define VT_I8             20
%define VT_UI8            21
%define VT_BYREF          0x4000
%define VT_BYREF_BSTR     0x4008
%define VT_BYREF_VARIANT  0x400C

; Structure layouts (x64)
%define VARIANT_SIZE      24       ; vt at 0, value at 8
%define DP_RGVARG         0        ; DISPPARAMS
%define DP_CARGS          16
%define DP_CNAMED         20
%define EI_SOURCE         8        ; EXCEPINFO
%define EI_DESC           16
%define EI_SCODE          56
%define EI_SIZE           64

; SEH
%define EXCEPTION_UNWIND_FLAGS   0x66   ; UNWINDING | EXIT_UNWIND | TARGET | COLLIDED
%define STATUS_STACK_OVERFLOW    0xC00000FD
%define DC_CONTROLPC             0x00   ; DISPATCHER_CONTEXT
%define DC_CONTEXTRECORD         0x28
%define DC_HISTORYTABLE          0x40
%define ExceptionContinueSearch  1

; Win32
%define DLL_PROCESS_ATTACH 1
%define HEAP_ZERO_MEMORY   8
%define CP_ACP             0
%define HKEY_CLASSES_ROOT  -0x80000000   ; (HKEY)(LONG)0x80000000, sign-extended
%define KEY_WRITE          0x20006
%define REG_SZ             1

; Function table entry (FN_SIZE bytes)
%define FN_NAME    0        ; WCHAR[64]
%define FN_NAMECH  64
%define FN_PROC    128      ; QWORD  address
%define FN_HMOD    136      ; QWORD  module handle
%define FN_NARGS   144      ; QWORD  parameter count
%define FN_CONV    152      ; QWORD  f= letter (informational on x64)
%define FN_RET     160      ; QWORD  r= letter, 0 = none
%define FN_TYPES   168      ; BYTE[33] parameter letters, 0-terminated
%define FN_SIZE    208

%define MAX_FUNCS   256
%define TABLE_BYTES (MAX_FUNCS*FN_SIZE)
%define MAX_ARGS    32

; DynamicWrapper object (OBJ_SIZE bytes)
%define OBJ_VTBL    0       ; -> WrapVtbl
%define OBJ_REF     8       ; DWORD reference count
%define OBJ_COUNT   16      ; QWORD registered functions
%define OBJ_TABLE   24      ; -> function table
%define OBJ_LASTERR 32      ; DWORD GetLastError after the last call
%define OBJ_BLOCKS  40      ; -> MAX_BLOCKS entries {address, IDispatch*}
%define OBJ_NBLOCKS 48      ; QWORD blocks in use
%define OBJ_SIZE    56

; Executable blocks owned by an object (RegisterCode, RegisterCallback)
%define MAX_BLOCKS  256
%define BLOCK_SIZE  16
%define MEM_COMMIT_RESERVE 0x3000
%define MEM_RELEASE        0x8000
%define PAGE_READWRITE     0x04
%define PAGE_EXECUTE_READ  0x20
%define CP_OEMCP           1
%define DISPATCH_METHOD    1

; Callback block: thunk code at 0, context at CB_CTX
%define CB_ALLOC    4096
%define CB_CTX      32
%define CTX_DISP    0       ; IDispatch* of the script function
%define CTX_NARGS   8
%define CTX_RET     16      ; r= letter
%define CTX_TYPES   24      ; BYTE[33] i= letters

; Register variants (DoRegister mode)
%define MODE_REGISTER 0
%define MODE_ADDR     1
%define MODE_CODE     2
%define MODE_CALLBACK 3

; DISPIDs
%define DISPID_REGISTER    1
%define DISPID_LASTERROR   2
%define DISPID_BITNESS     3
%define DISPID_MEMALLOC    4
%define DISPID_MEMFREE     5
%define DISPID_STRGET      6
%define DISPID_REGADDR     7
%define DISPID_REGCODE     8
%define DISPID_REGCALLBACK 9
%define DISPID_FIRSTFN     1000

; Bytes reserved at the bottom of every frame for outgoing calls:
; 32 bytes shadow space + up to 6 stack arguments.
%define OUTAREA 80

;=============================================================================
;  Macros
;=============================================================================

; import Name : "call Name" becomes "call [rel __imp_Name]" (IAT call)
%macro import 1
    extern __imp_%1
    %define %1 [rel __imp_%1]
%endmacro

; Registers that may be passed to invoke as plain values
%define __reg_rax 1
%define __reg_rbx 1
%define __reg_rcx 1
%define __reg_rdx 1
%define __reg_rsi 1
%define __reg_rdi 1
%define __reg_r8  1
%define __reg_r9  1
%define __reg_r10 1
%define __reg_r11 1
%define __reg_r12 1
%define __reg_r13 1
%define __reg_r14 1
%define __reg_r15 1

; loadarg Reg, Value : a label becomes its RIP-relative address (lea),
; anything else (register, number, [memory]) is moved as a QWORD.
%macro loadarg 2
    %ifid %2
        %ifdef __reg_%2
            %ifnidni %1, %2
                mov %1, %2
            %endif
        %else
            lea %1, [rel %2]
        %endif
    %else
        mov %1, %2
    %endif
%endmacro

; invoke Func, a1, a2, ...   (Windows x64 convention)
;   a1..a4 -> RCX, RDX, R8, R9;  a5.. -> [rsp+32], [rsp+40], ...
;   Arguments are loaded left to right and RAX carries stack arguments,
;   so an argument must not name RAX, RCX, RDX, R8 or R9 if an earlier
;   argument loads that register. The frame keeps RSP aligned and
;   provides the shadow space (OUTAREA).
%macro invoke 1-*
    %assign %%i 0
    %rep %0-1
        %rotate 1
        %assign %%i %%i+1
        %if %%i == 1
            loadarg rcx, %1
        %elif %%i == 2
            loadarg rdx, %1
        %elif %%i == 3
            loadarg r8, %1
        %elif %%i == 4
            loadarg r9, %1
        %else
            loadarg rax, %1
            mov [rsp+32+8*(%%i-5)], rax
        %endif
    %endrep
    %rotate 1
    call %1
%endmacro

; proc Name, LocalBytes [, Handler]
;   Every procedure uses one prologue shape, described by unwind codes:
;       push rbp, rbx, rsi, rdi, r12, r13, r14, r15
;       sub  rsp, FRAME          ; FRAME keeps RSP 16-byte aligned
;       mov  rbp, rsp            ; RBP = frame register (offset 0)
;   Locals live at [rbp+OUTAREA ...]; the area below is for outgoing
;   calls. ARG(n) addresses incoming argument n (0-based) in the caller's
;   home space; arguments 0-3 arrive in RCX, RDX, R8, R9.
;   With Handler, the procedure gets an SEH exception handler.
%macro proc 2-3
    %push proc
    %define %$frame ((((%2)+15)&~15)+8)
%1:
    push rbp
%%p1:
    push rbx
%%p2:
    push rsi
%%p3:
    push rdi
%%p4:
    push r12
%%p5:
    push r13
%%p6:
    push r14
%%p7:
    push r15
%%p8:
    sub rsp, %$frame
%%p9:
    mov rbp, rsp
%%p10:
%ifidn __OUTPUT_FORMAT__, win64
    [section .xdata]
    align 4
%%unwind:
  %if %0 == 3
    db 1 | (1 << 3)             ; version 1, UNW_FLAG_EHANDLER
  %else
    db 1                        ; version 1
  %endif
    db %%p10 - %1               ; size of prologue
    db 11                       ; unwind code slots
    db 5                        ; frame register RBP, offset 0
    db %%p10 - %1, 0x03         ; UWOP_SET_FPREG
    db %%p9  - %1, 0x01         ; UWOP_ALLOC_LARGE, size/8 in next slot
    dw %$frame / 8
    db %%p8  - %1, 0xF0         ; UWOP_PUSH_NONVOL r15
    db %%p7  - %1, 0xE0         ;                  r14
    db %%p6  - %1, 0xD0         ;                  r13
    db %%p5  - %1, 0xC0         ;                  r12
    db %%p4  - %1, 0x70         ;                  rdi
    db %%p3  - %1, 0x60         ;                  rsi
    db %%p2  - %1, 0x30         ;                  rbx
    db %%p1  - %1, 0x50         ;                  rbp
    dw 0                        ; pad to an even slot count
  %if %0 == 3
    dd %3 wrt ..imagebase       ; exception handler
  %endif
    [section .pdata]
    dd %1 wrt ..imagebase, %$end wrt ..imagebase, %%unwind wrt ..imagebase
    __SECT__
%endif
%endmacro

; Address of incoming argument n (only valid inside a proc)
%define ARG(n) rbp+%$frame+72+8*(n)

; return : epilogue (a form the x64 unwinder recognizes)
%macro return 0
    lea rsp, [rbp+%$frame]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    pop rbp
    ret
%endmacro

%macro endproc 0
%$end:
    %pop
%endmacro

;=============================================================================
;  Imports
;=============================================================================

import SetLastError
import GetLastError
import RtlUnwindEx
import VirtualAlloc
import VirtualFree
import VirtualProtect
import FlushInstructionCache
import DisableThreadLibraryCalls
import GetProcessHeap
import HeapAlloc
import HeapFree
import LoadLibraryW
import FreeLibrary
import GetProcAddress
import GetModuleFileNameA
import MultiByteToWideChar
import WideCharToMultiByte
import lstrcmpiW
import lstrcmpiA
import lstrcpynW
import lstrlenA
import SysAllocString
import SysAllocStringLen
import SysFreeString
import SysStringLen
import VariantInit
import VariantClear
import VariantCopyInd
import VariantChangeType
import RegCreateKeyExA
import RegSetValueExA
import RegCloseKey
import RegDeleteKeyA
import RegQueryValueA
import wsprintfW

global DllEntry
global DllGetClassObject
global DllCanUnloadNow
global DllRegisterServer
global DllUnregisterServer

; TEST_BUILD (nasm -f elf64 -DTEST_BUILD): the same code as a Linux object,
; with internal procedures exported for the call-engine tests.
%ifdef TEST_BUILD
global DoCall, ParseHex, MakeCallback, CallbackEntry, hHeap
%endif

;=============================================================================
;  Local frame layouts
;=============================================================================

struc DC                        ; DoCall
    .out      resb OUTAREA
    .pOut     resq 1
endstruc

struc PA                        ; PrepArg
    .out      resb OUTAREA
    .cb       resq 1
endstruc

struc SR                        ; SetRegValue
    .out      resb OUTAREA
    .hKey     resq 1
endstruc

struc UR                        ; DllUnregisterServer
    .out      resb OUTAREA
    .buf      resb 64
    .cb       resq 1
endstruc

struc DR                        ; DoRegister
    .out      resb OUTAREA
    .vArg0    resb VARIANT_SIZE     ; DLL name, hex code or script function
    .vFn      resb VARIANT_SIZE
    .vOpt     resb VARIANT_SIZE
    .ansiName resb 136
    .types    resb 40
    .cArgs    resq 1
    .idx      resq 1
    .hMod     resq 1
    .pProc    resq 1
    .nArgs    resq 1
    .conv     resq 1
    .rett     resq 1
    .result   resq 1
    .bstrFn   resq 1
    .mode     resq 1
    .optStart resq 1
    .minArgs  resq 1
    .addr     resq 1
    .vArgs    resq 1                ; valid letter sets for this mode
    .vRet     resq 1
    .vConv    resq 1
endstruc

struc AI                        ; ArgInt64
    .out      resb OUTAREA
    .v        resb VARIANT_SIZE
endstruc

struc ME                        ; MakeExecutable
    .out      resb OUTAREA
    .old      resq 1
endstruc

struc CE                        ; CallbackEntry
    .out      resb OUTAREA
    .xmm      resq 4                ; XMM0-XMM3 as received
    ; .vars and .res are cleared together
    .vars     resb VARIANT_SIZE*MAX_ARGS
    .res      resb VARIANT_SIZE
    .dp       resq 3                ; DISPPARAMS
    .ret      resq 1
endstruc

struc WI                        ; WrapInvoke
    .out      resb OUTAREA
    ; the next four fields are cleared together (WI_ZERO_QWORDS)
    .tmpVars  resb VARIANT_SIZE*MAX_ARGS   ; scratch VARIANTs
    .slots    resq MAX_ARGS                ; raw argument values
    .bufs     resq MAX_ARGS                ; heap buffers ('s', 'r', 'n')
    .srcs     resq MAX_ARGS                ; script VARIANTs (for write-back)
    .res      resq 3                       ; RAX, XMM0, LastError
    .nArgs    resq 1
    .idx      resq 1
    .hr       resq 1
    .status   resq 1
    .msg      resw 192
endstruc
%define WI_ZERO_QWORDS ((VARIANT_SIZE*MAX_ARGS + 24*MAX_ARGS) / 8)

;=============================================================================
section .text
;=============================================================================

;-----------------------------------------------------------------------------
;  DoCall(proc, slots, nSlots, pOut) -> EAX = 0, or the exception code
;
;  Calls proc with nSlots 64-bit arguments taken from slots[]. Writes
;  pOut[0] = RAX, pOut[1] = XMM0 (raw bits), pOut[2] = GetLastError.
;  Each argument occupies one 8-byte slot (x64 never splits arguments);
;  a float is passed as its 32-bit pattern in the low half of the slot.
;
;  Arguments 1-4 are loaded into both the integer and the XMM register of
;  their position. A callee reads the one its prototype names, and varargs
;  callees (which expect floating-point values in both) are covered too.
;  Copies of all arguments also sit in the stack area, so the shadow space
;  holds what a varargs callee would spill there anyway.
;
;  If the callee raises an exception that nothing below handles,
;  DoCallHandler unwinds back here (running the callee's termination
;  handlers) and DoCall returns the exception code.
;-----------------------------------------------------------------------------
proc DoCall, DC_size, DoCallHandler
    mov r12, rcx                ; proc
    mov r13, rdx                ; slots
    mov r14, r8                 ; nSlots
    mov [rbp+DC.pOut], r9
    invoke SetLastError, 0

    ; Stack area: max(nSlots, 4) * 8 bytes, rounded up to 16
    mov rax, r14
    cmp rax, 4
    jae .size_ok
    mov eax, 4
.size_ok:
    lea rax, [rax*8+15]
    and rax, -16
    sub rsp, rax

    xor ecx, ecx
.copy:
    cmp rcx, r14
    jae .copied
    mov rax, [r13+rcx*8]
    mov [rsp+rcx*8], rax
    inc rcx
    jmp .copy
.copied:
    mov rcx, [rsp]
    mov rdx, [rsp+8]
    mov r8,  [rsp+16]
    mov r9,  [rsp+24]
    movq xmm0, rcx
    movq xmm1, rdx
    movq xmm2, r8
    movq xmm3, r9
.callsite:
    call r12
.after_call:
    mov rsp, rbp
    mov r15, [rbp+DC.pOut]
    mov [r15], rax
    movq [r15+8], xmm0
    invoke GetLastError
    mov r15, [rbp+DC.pOut]
    mov [r15+16], rax
    xor eax, eax
    return

.recover:                       ; RtlUnwindEx resumes here, RAX = code
    mov rsp, rbp
    return
endproc

;-----------------------------------------------------------------------------
;  DoCallHandler: language-specific exception handler of DoCall.
;  (ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext)
;  Handles exceptions that escape the function called at DoCall.callsite
;  (except stack overflow, which cannot be resumed safely): unwinds to
;  DoCall.recover with the exception code in RAX. Everything else is
;  passed on.
;-----------------------------------------------------------------------------
proc DoCallHandler, OUTAREA
    mov r12, rcx                ; EXCEPTION_RECORD*
    mov r13, rdx                ; EstablisherFrame
    mov r14, r9                 ; DISPATCHER_CONTEXT*
    test dword [r12+4], EXCEPTION_UNWIND_FLAGS
    jnz .search
    cmp dword [r12], STATUS_STACK_OVERFLOW
    je .search
    mov rax, [r14+DC_CONTROLPC]
    lea rcx, [rel DoCall.callsite]
    cmp rax, rcx
    jb .search
    lea rcx, [rel DoCall.after_call]
    cmp rax, rcx
    ja .search
    mov ebx, [r12]              ; exception code, zero-extended
    mov rsi, [r14+DC_CONTEXTRECORD]
    mov rdi, [r14+DC_HISTORYTABLE]
    invoke RtlUnwindEx, r13, DoCall.recover, r12, rbx, rsi, rdi
    ; RtlUnwindEx does not return
.search:
    mov eax, ExceptionContinueSearch
    return
endproc

;-----------------------------------------------------------------------------
;  DllEntry: remembers the module handle and the process heap
;-----------------------------------------------------------------------------
proc DllEntry, OUTAREA
    cmp edx, DLL_PROCESS_ATTACH
    jne .done
    mov [hInstance], rcx
    mov r12, rcx
    invoke DisableThreadLibraryCalls, r12
    invoke GetProcessHeap
    mov [hHeap], rax
.done:
    mov eax, 1
    return
endproc

;=============================================================================
;  Helpers
;=============================================================================

; GuidEqual(pA, pB) -> EAX = 1 if equal
proc GuidEqual, OUTAREA
    mov rax, [rcx]
    cmp rax, [rdx]
    jne .no
    mov rax, [rcx+8]
    cmp rax, [rdx+8]
    jne .no
    mov eax, 1
    return
.no:
    xor eax, eax
    return
endproc

; IsInSet(ch, pSet) -> EAX = 1 if ASCII ch is in the zero-terminated set
proc IsInSet, OUTAREA
    cmp rcx, 0x7F
    ja .no
.loop:
    mov al, [rdx]
    test al, al
    jz .no
    cmp al, cl
    je .yes
    inc rdx
    jmp .loop
.yes:
    mov eax, 1
    return
.no:
    xor eax, eax
    return
endproc

; CopyLetters(pSrcW, pDst, maxLen, pValid) -> RAX = count, or -1
; Lower-cases A-Z, skips spaces, validates against pValid, 0-terminates.
proc CopyLetters, OUTAREA
    mov rsi, rcx
    mov rdi, rdx
    mov r12, r8
    mov r13, r9
    xor ebx, ebx
.loop:
    movzx eax, word [rsi]
    test eax, eax
    jz .end
    cmp eax, ' '
    je .skip
    cmp eax, 'A'
    jb .check
    cmp eax, 'Z'
    ja .check
    or eax, 0x20
.check:
    cmp rbx, r12
    jae .bad
    mov [rdi+rbx], al
    mov r14, rax
    invoke IsInSet, r14, r13
    test eax, eax
    jz .bad
    inc rbx
.skip:
    add rsi, 2
    jmp .loop
.end:
    mov byte [rdi+rbx], 0
    mov rax, rbx
    return
.bad:
    mov rax, -1
    return
endproc

; AnsiToBstr(pA, codePage) -> RAX = new BSTR, or 0
proc AnsiToBstr, OUTAREA
    mov r12, rcx
    mov r15, rdx
    test r12, r12
    jz .fail
    invoke MultiByteToWideChar, r15, 0, r12, -1, 0, 0
    test eax, eax
    jz .fail
    mov r13d, eax               ; characters including the terminator
    lea r14d, [rax-1]
    invoke SysAllocStringLen, 0, r14
    test rax, rax
    jz .fail
    mov rbx, rax
    invoke MultiByteToWideChar, r15, 0, r12, -1, rbx, r13
    mov rax, rbx
    return
.fail:
    xor eax, eax
    return
endproc

; FindFunc(pThis, pName) -> RAX = table index, or -1 (case-insensitive)
proc FindFunc, OUTAREA
    mov r12, rcx
    mov r13, rdx
    test r13, r13
    jz .none
    mov rdi, [r12+OBJ_TABLE]
    xor esi, esi
.loop:
    cmp rsi, [r12+OBJ_COUNT]
    jae .none
    invoke lstrcmpiW, rdi, r13
    test eax, eax
    jz .found
    add rdi, FN_SIZE
    inc rsi
    jmp .loop
.found:
    mov rax, rsi
    return
.none:
    mov rax, -1
    return
endproc

; GetStrArg(pDP, idx, pDst) -> RAX = BSTR of argument idx (0 = leftmost)
; pDst receives a VARIANT that owns the BSTR (caller clears it).
proc GetStrArg, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov rbx, r8
    invoke VariantInit, rbx
    mov eax, [r12+DP_CARGS]
    sub rax, r13
    dec rax                     ; rgvarg is stored right to left
    imul rax, rax, VARIANT_SIZE
    add rax, [r12+DP_RGVARG]
    mov r14, rax
    invoke VariantCopyInd, rbx, r14
    test eax, eax
    jnz .fail
    invoke VariantChangeType, rbx, rbx, 0, VT_BSTR
    test eax, eax
    jnz .fail
    mov rax, [rbx+8]
    return
.fail:
    xor eax, eax
    return
endproc

; StoreVariant(pv, vt, value)
; Stores a result into a script variable (after VT_BYREF|VT_VARIANT was
; followed). Handles a plain VARIANT and VT_BYREF|VT_BSTR. A BSTR that
; cannot be stored is freed.
proc StoreVariant, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    movzx eax, word [r12]
    cmp eax, VT_BYREF_BSTR
    jne .notbstrref
    cmp r13, VT_BSTR
    jne .drop
    mov rbx, [r12+8]
    test rbx, rbx
    jz .drop
    invoke SysFreeString, [rbx]
    mov [rbx], r14
    return
.notbstrref:
    test eax, VT_BYREF
    jnz .drop
    invoke VariantClear, r12
    mov [r12], r13              ; vt, reserved fields = 0
    mov [r12+8], r14
    return
.drop:
    cmp r13, VT_BSTR
    jne .ret
    invoke SysFreeString, r14
.ret:
    return
endproc

;=============================================================================
;  Argument marshalling
;=============================================================================

;-----------------------------------------------------------------------------
;  PrepArg(pSrc, pDst, letter, pBuf, pSlot) -> RAX = 1, or -1 on mismatch
;
;  pSrc   script VARIANT          pDst  scratch VARIANT (caller clears)
;  letter type letter from i=     pBuf  receives a heap block, if any
;  pSlot  receives the 64-bit argument value
;-----------------------------------------------------------------------------
proc PrepArg, PA_size
    mov rsi, rcx
    mov rdi, rdx
    mov r12, r8
    mov r13, r9
    mov rbx, [ARG(4)]
    invoke VariantCopyInd, rdi, rsi
    test eax, eax
    jnz .bad
    mov eax, r12d
    cmp al, 'd'
    je .double
    cmp al, 'f'
    je .float
    cmp al, 's'
    je .astr
    cmp al, 'r'
    je .astr
    cmp al, 'w'
    je .wstr
    cmp al, 'a'
    je .disp
    cmp al, 'k'
    je .unk
    cmp al, 'n'
    je .byrefnum
    cmp al, 'h'
    je .int64
    cmp al, 'p'
    je .int64
    cmp al, 'q'
    je .int64

    ; 32-bit integers c t l u: signed first, then unsigned
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_I4
    test eax, eax
    jz .i4
    invoke VariantChangeType, rdi, rdi, 0, VT_UI4
    test eax, eax
    jnz .bad
    mov eax, [rdi+8]            ; zero-extended
    jmp .store
.i4:
    movsxd rax, dword [rdi+8]
.store:
    mov [rbx], rax
    mov eax, 1
    return
.zero:
    mov qword [rbx], 0
    mov eax, 1
    return

.int64:                         ; h p q: pointer-sized / 64-bit
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_I8
    test eax, eax
    jz .q
    invoke VariantChangeType, rdi, rdi, 0, VT_UI8
    test eax, eax
    jnz .bad
.q:
    mov rax, [rdi+8]
    jmp .store

.double:
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_R8
    test eax, eax
    jnz .bad
    mov rax, [rdi+8]
    jmp .store

.float:                         ; 32-bit pattern in the low half
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_R4
    test eax, eax
    jnz .bad
    mov eax, [rdi+8]
    jmp .store

.wstr:
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_BSTR
    test eax, eax
    jnz .bad
    mov rax, [rdi+8]
    jmp .store

.disp:
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_DISPATCH
    test eax, eax
    jnz .bad
    mov rax, [rdi+8]
    jmp .store

.unk:
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_UNKNOWN
    test eax, eax
    jnz .bad
    mov rax, [rdi+8]
    jmp .store

.byrefnum:                      ; 'n': pointer to a DWORD cell, in/out
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, 8
    test rax, rax
    jz .bad
    mov [r13], rax
    mov [rbx], rax
    mov r14, rax
    cmp word [rdi], VT_NULL
    jbe .ndone
    invoke VariantChangeType, rdi, rdi, 0, VT_I4
    test eax, eax
    jz .nval
    invoke VariantChangeType, rdi, rdi, 0, VT_UI4
    test eax, eax
    jnz .bad
.nval:
    mov eax, [rdi+8]
    mov [r14], eax
.ndone:
    mov eax, 1
    return

.astr:                          ; 's' and 'r': ANSI copy in a heap buffer
    cmp word [rdi], VT_NULL
    jbe .zero
    invoke VariantChangeType, rdi, rdi, 0, VT_BSTR
    test eax, eax
    jnz .bad
    mov rsi, [rdi+8]
    test rsi, rsi
    jz .zero                    ; NULL BSTR (vbNullString) -> NULL
    invoke SysStringLen, rsi
    mov eax, eax
    lea rax, [rax*2+2]          ; 2 bytes per character + terminator
    mov [rbp+PA.cb], rax
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, [rbp+PA.cb]
    test rax, rax
    jz .bad
    mov [r13], rax
    mov [rbx], rax
    mov r14, rax
    invoke WideCharToMultiByte, CP_ACP, 0, rsi, -1, r14, [rbp+PA.cb], 0, 0
    mov eax, 1
    return

.bad:
    mov rax, -1
    return
endproc

;=============================================================================
;  DynamicWrapper: IUnknown
;=============================================================================

proc WrapQueryInterface, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    test r14, r14
    jz .pointer
    mov qword [r14], 0
    invoke GuidEqual, r13, IID_IUnknown
    test eax, eax
    jnz .ok
    invoke GuidEqual, r13, IID_IDispatch
    test eax, eax
    jz .nointerface
.ok:
    mov [r14], r12
    invoke WrapAddRef, r12
    xor eax, eax
    return
.nointerface:
    mov eax, E_NOINTERFACE
    return
.pointer:
    mov eax, E_POINTER
    return
endproc

proc WrapAddRef, OUTAREA
    mov eax, 1
    lock xadd [rcx+OBJ_REF], eax
    inc eax
    return
endproc

proc WrapRelease, OUTAREA
    mov r12, rcx
    mov eax, -1
    lock xadd [r12+OBJ_REF], eax
    dec eax
    jnz .done
    xor esi, esi                ; last reference: unload the DLLs
.loop:
    cmp rsi, [r12+OBJ_COUNT]
    jae .free
    imul rax, rsi, FN_SIZE
    add rax, [r12+OBJ_TABLE]
    mov rdi, [rax+FN_HMOD]
    test rdi, rdi
    jz .next
    invoke FreeLibrary, rdi
.next:
    inc rsi
    jmp .loop
.free:
    xor esi, esi                ; code and callback blocks
.blocks:
    cmp rsi, [r12+OBJ_NBLOCKS]
    jae .blocksdone
    mov rax, rsi
    shl rax, 4
    add rax, [r12+OBJ_BLOCKS]
    mov rbx, [rax]
    mov rdi, [rax+8]
    invoke VirtualFree, rbx, 0, MEM_RELEASE
    test rdi, rdi
    jz .nextblock
    mov rcx, rdi                ; release the script function
    mov rax, [rcx]
    call [rax+16]
.nextblock:
    inc rsi
    jmp .blocks
.blocksdone:
    invoke HeapFree, [hHeap], 0, [r12+OBJ_BLOCKS]
    invoke HeapFree, [hHeap], 0, [r12+OBJ_TABLE]
    invoke HeapFree, [hHeap], 0, r12
    lock dec dword [gObjCount]
    xor eax, eax
.done:
    return
endproc

;=============================================================================
;  DynamicWrapper: IDispatch
;=============================================================================

proc WrapGetTypeInfoCount, OUTAREA
    test rdx, rdx
    jz .pointer
    mov dword [rdx], 0
    xor eax, eax
    return
.pointer:
    mov eax, E_POINTER
    return
endproc

proc WrapGetTypeInfo, OUTAREA
    test r9, r9
    jz .done
    mov qword [r9], 0
.done:
    mov eax, DISP_E_BADINDEX
    return
endproc

; GetIDsOfNames(this, riid, rgszNames, cNames, lcid, rgDispId)
proc WrapGetIDsOfNames, OUTAREA
    mov r12, rcx
    mov rsi, r8
    mov r13d, r9d
    mov rdi, [ARG(5)]
    test r13d, r13d
    jz .ok
    xor ebx, ebx
.fill:
    mov dword [rdi+rbx*4], -1
    inc ebx
    cmp ebx, r13d
    jb .fill
    lea rbx, [NameTable]        ; built-in members first
.builtin:
    mov rax, [rbx]
    test rax, rax
    jz .lookup
    invoke lstrcmpiW, [rsi], rax
    test eax, eax
    jz .hit
    add rbx, 16
    jmp .builtin
.hit:
    mov eax, [rbx+8]
    mov [rdi], eax
    jmp .names
.lookup:
    invoke FindFunc, r12, [rsi]
    cmp rax, -1
    je .unknown
    add eax, DISPID_FIRSTFN
    mov [rdi], eax
.names:
    cmp r13d, 1                 ; named parameters are not supported
    ja .unknown
.ok:
    xor eax, eax
    return
.unknown:
    mov eax, DISP_E_UNKNOWNNAME
    return
endproc

;=============================================================================
;  Arguments, numbers, machine code and callbacks
;=============================================================================

; ArgVariant(pDP, idx) -> RAX = argument idx (0 = leftmost), with
; VT_BYREF|VT_VARIANT followed to the script variable
proc ArgVariant, OUTAREA
    mov eax, [rcx+DP_CARGS]
    sub rax, rdx
    dec rax
    imul rax, rax, VARIANT_SIZE
    add rax, [rcx+DP_RGVARG]
.deref:
    cmp word [rax], VT_BYREF_VARIANT
    jne .done
    mov rax, [rax+8]
    jmp .deref
.done:
    return
endproc

; ArgInt64(pDP, idx, pOut) -> EAX = 0 and [pOut] = value, or -1 (mismatch)
; Accepts anything that converts to a signed or unsigned 64-bit integer;
; Empty and Null give 0.
proc ArgInt64, AI_size
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    lea rbx, [rbp+AI.v]
    invoke VariantInit, rbx
    invoke ArgVariant, r12, r13
    mov rsi, rax
    invoke VariantCopyInd, rbx, rsi
    test eax, eax
    jnz .bad
    xor eax, eax
    cmp word [rbx], VT_NULL
    jbe .store
    invoke VariantChangeType, rbx, rbx, 0, VT_I8
    test eax, eax
    jz .ok
    invoke VariantChangeType, rbx, rbx, 0, VT_UI8
    test eax, eax
    jnz .bad
.ok:
    mov rax, [rbx+8]
.store:
    mov [r14], rax
    invoke VariantClear, rbx
    xor eax, eax
    return
.bad:
    invoke VariantClear, rbx
    mov eax, -1
    return
endproc

; SetNumber(pVar, value): Long if value fits in 32 bits, else Double.
; pVar may be NULL.
proc SetNumber, OUTAREA
    test rcx, rcx
    jz .done
    xor eax, eax
    mov [rcx], rax
    mov [rcx+8], rax
    mov [rcx+16], rax
    movsxd rax, edx
    cmp rax, rdx
    jne .big
    mov word [rcx], VT_I4
    mov [rcx+8], edx
    return
.big:
    cvtsi2sd xmm0, rdx
    mov word [rcx], VT_R8
    movq [rcx+8], xmm0
.done:
    return
endproc

;-----------------------------------------------------------------------------
;  ParseHex(pText, pDest) -> RAX = bytes, or -1 if the text is invalid
;  Hex digits, optionally separated by spaces, tabs or line breaks.
;  "( ... )" is a comment, and ";" starts a comment that ends at the next
;  line feed. pDest = NULL only counts.
;-----------------------------------------------------------------------------
proc ParseHex, OUTAREA
    mov rsi, rcx
    mov rdi, rdx
    xor ebx, ebx                ; hex digits seen
    xor r12d, r12d              ; high nibble of the current byte
.loop:
    movzx eax, word [rsi]
    add rsi, 2
    test eax, eax
    jz .end
    cmp eax, '('
    je .paren
    cmp eax, ';'
    je .semi
    cmp eax, ' '
    je .loop
    cmp eax, 9
    je .loop
    cmp eax, 10
    je .loop
    cmp eax, 13
    je .loop
    lea ecx, [rax-'0']
    cmp ecx, 9
    jbe .digit
    or eax, 0x20
    lea ecx, [rax-'a']
    cmp ecx, 5
    ja .bad
    add ecx, 10
.digit:
    test rdi, rdi
    jz .count
    test ebx, 1
    jnz .low
    shl ecx, 4
    mov r12d, ecx
    jmp .count
.low:
    or ecx, r12d
    mov rax, rbx
    shr rax, 1
    mov [rdi+rax], cl
.count:
    inc rbx
    jmp .loop
.paren:
    movzx eax, word [rsi]
    add rsi, 2
    test eax, eax
    jz .bad
    cmp eax, ')'
    jne .paren
    jmp .loop
.semi:
    movzx eax, word [rsi]
    test eax, eax
    jz .end
    add rsi, 2
    cmp eax, 10
    jne .semi
    jmp .loop
.end:
    test ebx, 1
    jnz .bad
    mov rax, rbx
    shr rax, 1
    return
.bad:
    mov rax, -1
    return
endproc

; AddBlock(pThis, address, pDispatch) -> EAX = 1, or 0 if the list is full
proc AddBlock, OUTAREA
    mov rax, [rcx+OBJ_NBLOCKS]
    cmp rax, MAX_BLOCKS
    jae .full
    mov r10, [rcx+OBJ_BLOCKS]
    shl rax, 4
    mov [r10+rax], rdx
    mov [r10+rax+8], r8
    inc qword [rcx+OBJ_NBLOCKS]
    mov eax, 1
    return
.full:
    xor eax, eax
    return
endproc

; MakeExecutable(address, size) -> EAX nonzero on success
; Turns written memory into read+execute (never writable and executable).
proc MakeExecutable, ME_size
    mov r12, rcx
    mov r13, rdx
    lea r10, [rbp+ME.old]
    invoke VirtualProtect, r12, r13, PAGE_EXECUTE_READ, r10
    mov ebx, eax
    invoke FlushInstructionCache, -1, r12, r13
    mov eax, ebx
    return
endproc

; AddCode(pThis, hexText) -> RAX = address of the code, or 0
proc AddCode, OUTAREA
    mov r12, rcx
    mov r13, rdx
    invoke ParseHex, r13, 0
    test rax, rax
    jle .fail
    mov r14, rax
    invoke VirtualAlloc, 0, r14, MEM_COMMIT_RESERVE, PAGE_READWRITE
    test rax, rax
    jz .fail
    mov rbx, rax
    invoke ParseHex, r13, rbx
    invoke MakeExecutable, rbx, r14
    test eax, eax
    jz .free
    invoke AddBlock, r12, rbx, 0
    test eax, eax
    jz .free
    mov rax, rbx
    return
.free:
    invoke VirtualFree, rbx, 0, MEM_RELEASE
.fail:
    xor eax, eax
    return
endproc

;-----------------------------------------------------------------------------
;  MakeCallback(pThis, pDispatch, pTypes, nArgs, retLetter) -> RAX = thunk
;
;  Block layout (one page, read+execute after setup):
;     0  48 B8 <ctx>        mov rax, ctx
;    10  49 BB <entry>      mov r11, CallbackEntry
;    20  41 FF E3           jmp r11
;    32  context: IDispatch*, nArgs, r= letter, i= letters
;  The block holds one reference to the script function until the
;  object is released.
;-----------------------------------------------------------------------------
proc MakeCallback, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    mov r15, r9
    invoke VirtualAlloc, 0, CB_ALLOC, MEM_COMMIT_RESERVE, PAGE_READWRITE
    test rax, rax
    jz .fail
    mov rbx, rax
    mov [rbx+CB_CTX+CTX_DISP], r13
    mov [rbx+CB_CTX+CTX_NARGS], r15
    mov rax, [ARG(4)]
    mov [rbx+CB_CTX+CTX_RET], rax
    lea rdi, [rbx+CB_CTX+CTX_TYPES]
    mov rsi, r14
    mov ecx, MAX_ARGS+1
    rep movsb
    mov word [rbx], 0xB848
    lea rax, [rbx+CB_CTX]
    mov [rbx+2], rax
    mov word [rbx+10], 0xBB49
    lea rax, [rel CallbackEntry]
    mov [rbx+12], rax
    mov byte [rbx+20], 0x41
    mov word [rbx+21], 0xE3FF
    invoke MakeExecutable, rbx, CB_ALLOC
    test eax, eax
    jz .free
    invoke AddBlock, r12, rbx, r13
    test eax, eax
    jz .free
    mov rcx, r13                ; AddRef: the block keeps the function
    mov rax, [rcx]
    call [rax+8]
    mov rax, rbx
    return
.free:
    invoke VirtualFree, rbx, 0, MEM_RELEASE
.fail:
    xor eax, eax
    return
endproc

; NativeToVariant(pVar, letter, value): one callback argument -> VARIANT
; (pVar is zeroed by the caller)
proc NativeToVariant, OUTAREA
    mov rbx, rcx
    mov r12, rdx
    mov r13, r8
    mov eax, r12d
    cmp al, 'd'
    je .double
    cmp al, 'f'
    je .float
    cmp al, 's'
    je .astr
    cmp al, 'w'
    je .wstr
    cmp al, 'a'
    je .disp
    cmp al, 'k'
    je .unk
    cmp al, 'c'
    je .char
    cmp al, 't'
    je .short
    cmp al, 'l'
    je .long
    cmp al, 'u'
    je .uint
    jmp .number                 ; h p q: 64-bit
.char:
    movsx r13, r13b
    jmp .number
.short:
    movsx r13, r13w
    jmp .number
.long:
    movsxd r13, r13d
    jmp .number
.uint:
    mov r13d, r13d
.number:
    invoke SetNumber, rbx, r13
    return
.double:
    mov word [rbx], VT_R8
    mov [rbx+8], r13
    return
.float:
    movd xmm0, r13d
    cvtss2sd xmm0, xmm0
    mov word [rbx], VT_R8
    movq [rbx+8], xmm0
    return
.astr:
    invoke AnsiToBstr, r13, CP_ACP
    mov word [rbx], VT_BSTR
    mov [rbx+8], rax
    return
.wstr:
    invoke SysAllocString, r13
    mov word [rbx], VT_BSTR
    mov [rbx+8], rax
    return
.disp:
    mov word [rbx], VT_DISPATCH
    jmp .iface
.unk:
    mov word [rbx], VT_UNKNOWN
.iface:
    mov [rbx+8], r13
    test r13, r13
    jz .done
    mov rcx, r13                ; the VARIANT owns a reference
    mov rax, [rcx]
    call [rax+8]
.done:
    return
endproc

;-----------------------------------------------------------------------------
;  CallbackEntry: reached from a callback thunk with RAX = context.
;  Arguments arrive as for any x64 function: RCX, RDX, R8, R9 or XMM0-3
;  (by position and type), the rest on the stack. They are converted to
;  VARIANTs and the script function is called with
;  IDispatch::Invoke(DISPID_VALUE, DISPATCH_METHOD). Its result is
;  returned in RAX and XMM0.
;-----------------------------------------------------------------------------
proc CallbackEntry, CE_size
    mov r12, rax
    mov [ARG(0)], rcx           ; home space -> all arguments in one row
    mov [ARG(1)], rdx
    mov [ARG(2)], r8
    mov [ARG(3)], r9
    movq [rbp+CE.xmm], xmm0
    movq [rbp+CE.xmm+8], xmm1
    movq [rbp+CE.xmm+16], xmm2
    movq [rbp+CE.xmm+24], xmm3
    lea rdi, [rbp+CE.vars]
    mov ecx, (VARIANT_SIZE*MAX_ARGS+VARIANT_SIZE)/8
    xor eax, eax
    rep stosq
    mov qword [rbp+CE.ret], 0
    mov r13, [r12+CTX_NARGS]

    xor esi, esi
.arg:
    cmp rsi, r13
    jae .call
    movzx r14d, byte [r12+CTX_TYPES+rsi]
    lea rax, [ARG(0)]
    mov r15, [rax+rsi*8]
    cmp rsi, 4
    jae .have
    cmp r14b, 'd'
    je .fp
    cmp r14b, 'f'
    jne .have
.fp:
    mov r15, [rbp+CE.xmm+rsi*8]
.have:
    mov rax, r13                ; rgvarg is right to left
    sub rax, rsi
    dec rax
    imul rax, rax, VARIANT_SIZE
    lea rbx, [rbp+rax+CE.vars]
    invoke NativeToVariant, rbx, r14, r15
    inc rsi
    jmp .arg

.call:
    lea rax, [rbp+CE.vars]
    mov [rbp+CE.dp], rax
    mov qword [rbp+CE.dp+8], 0
    mov [rbp+CE.dp+16], r13d
    mov dword [rbp+CE.dp+20], 0
    mov rbx, [r12+CTX_DISP]
    mov r10, [rbx]
    lea r11, [rbp+CE.dp]
    lea rsi, [rbp+CE.res]
    invoke [r10+48], rbx, 0, IID_NULL, 0, DISPATCH_METHOD, r11, rsi, 0, 0

    movzx eax, byte [r12+CTX_RET]
    test eax, eax
    jz .cleanup
    lea rbx, [rbp+CE.res]
    cmp word [rbx], VT_NULL
    jbe .cleanup
    cmp al, 'd'
    je .rdouble
    cmp al, 'f'
    je .rfloat
    invoke VariantChangeType, rbx, rbx, 0, VT_I8
    test eax, eax
    jz .rint
    invoke VariantChangeType, rbx, rbx, 0, VT_UI8
    test eax, eax
    jnz .cleanup
.rint:
    mov rax, [rbx+8]
    mov [rbp+CE.ret], rax
    jmp .cleanup
.rdouble:
    invoke VariantChangeType, rbx, rbx, 0, VT_R8
    test eax, eax
    jnz .cleanup
    mov rax, [rbx+8]
    mov [rbp+CE.ret], rax
    jmp .cleanup
.rfloat:
    invoke VariantChangeType, rbx, rbx, 0, VT_R4
    test eax, eax
    jnz .cleanup
    mov eax, [rbx+8]
    mov [rbp+CE.ret], rax

.cleanup:
    xor esi, esi
.clear:
    cmp rsi, r13
    jae .clearres
    imul rax, rsi, VARIANT_SIZE
    lea rdi, [rbp+rax+CE.vars]
    invoke VariantClear, rdi
    inc rsi
    jmp .clear
.clearres:
    lea rdi, [rbp+CE.res]
    invoke VariantClear, rdi
    mov rax, [rbp+CE.ret]
    movq xmm0, rax
    return
endproc

;-----------------------------------------------------------------------------
;  DoRegister(pThis, pDP, pVarRes, mode)
;    MODE_REGISTER  Register(dll, name [, i=] [, f=] [, r=])         -> Boolean
;    MODE_ADDR      RegisterAddr(address, name [, ...])              -> Boolean
;    MODE_CODE      RegisterCode(hex [, name [, ...]])               -> address
;    MODE_CALLBACK  RegisterCallback(function [, i=] [, r=] [, f=])  -> address
;-----------------------------------------------------------------------------
proc DoRegister, DR_size
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    mov [rbp+DR.mode], r9
    xor eax, eax
    mov [rbp+DR.result], rax
    mov [rbp+DR.hMod], rax
    mov [rbp+DR.pProc], rax
    mov [rbp+DR.nArgs], rax
    mov [rbp+DR.rett], rax
    mov [rbp+DR.addr], rax
    mov byte [rbp+DR.types], 0
    mov qword [rbp+DR.conv], 's'
    lea r10, [rbp+DR.vArg0]
    invoke VariantInit, r10
    lea r10, [rbp+DR.vFn]
    invoke VariantInit, r10
    lea r10, [rbp+DR.vOpt]
    invoke VariantInit, r10

    ; argument counts and letter sets per mode
    mov qword [rbp+DR.minArgs], 2
    mov qword [rbp+DR.optStart], 2
    lea rax, [szValidArg]
    mov [rbp+DR.vArgs], rax
    lea rax, [szValidRet]
    mov [rbp+DR.vRet], rax
    lea rax, [szValidConv]
    mov [rbp+DR.vConv], rax
    cmp qword [rbp+DR.mode], MODE_CODE
    jne .notcode
    mov qword [rbp+DR.minArgs], 1
.notcode:
    cmp qword [rbp+DR.mode], MODE_CALLBACK
    jne .counts
    mov qword [rbp+DR.minArgs], 1
    mov qword [rbp+DR.optStart], 1
    lea rax, [szValidCbArg]
    mov [rbp+DR.vArgs], rax
    lea rax, [szValidCbRet]
    mov [rbp+DR.vRet], rax
    lea rax, [szValidCbConv]
    mov [rbp+DR.vConv], rax
.counts:
    cmp dword [r13+DP_CNAMED], 0
    jne .badcount
    mov eax, [r13+DP_CARGS]
    mov [rbp+DR.cArgs], rax
    cmp rax, [rbp+DR.minArgs]
    jb .badcount
    mov rcx, [rbp+DR.optStart]
    add rcx, 3
    cmp rax, rcx
    ja .badcount

    ; ---- argument 0 ----
    mov rax, [rbp+DR.mode]
    cmp rax, MODE_ADDR
    je .arg0addr
    cmp rax, MODE_CALLBACK
    je .arg0func
    lea r10, [rbp+DR.vArg0]     ; DLL name or hex code
    invoke GetStrArg, r13, 0, r10
    test rax, rax
    jz .finish
    jmp .arg0done
.arg0addr:
    lea r10, [rbp+DR.pProc]
    invoke ArgInt64, r13, 0, r10
    test eax, eax
    jnz .finish
    cmp qword [rbp+DR.pProc], 0
    je .finish
    jmp .arg0done
.arg0func:
    invoke ArgVariant, r13, 0
    mov rsi, rax
    lea rbx, [rbp+DR.vArg0]
    invoke VariantCopyInd, rbx, rsi
    test eax, eax
    jnz .finish
    invoke VariantChangeType, rbx, rbx, 0, VT_DISPATCH
    test eax, eax
    jnz .finish
    cmp qword [rbp+DR.vArg0+8], 0
    je .finish
.arg0done:

    ; RegisterCode(hex) alone: just place the code
    cmp qword [rbp+DR.mode], MODE_CODE
    jne .name
    cmp qword [rbp+DR.cArgs], 1
    jne .name
    invoke AddCode, r12, [rbp+DR.vArg0+8]
    mov [rbp+DR.addr], rax
    jmp .finish

    ; ---- argument 1: the method name ----
.name:
    cmp qword [rbp+DR.mode], MODE_CALLBACK
    je .options
    lea r10, [rbp+DR.vFn]
    invoke GetStrArg, r13, 1, r10
    test rax, rax
    jz .finish
    mov [rbp+DR.bstrFn], rax
    mov r15, rax
    invoke SysStringLen, r15
    mov eax, eax
    test eax, eax
    jz .finish
    cmp eax, FN_NAMECH-1
    ja .finish

    ; ---- "i=...", "f=...", "r=..." in any order ----
.options:
    mov rax, [rbp+DR.optStart]
    mov [rbp+DR.idx], rax
.optloop:
    mov rax, [rbp+DR.idx]
    cmp rax, [rbp+DR.cArgs]
    jae .optdone
    lea r10, [rbp+DR.vOpt]
    invoke VariantClear, r10
    lea r10, [rbp+DR.vOpt]
    invoke GetStrArg, r13, [rbp+DR.idx], r10
    test rax, rax
    jz .finish
    mov rsi, rax
    invoke SysStringLen, rsi
    cmp eax, 2
    jb .finish
    cmp word [rsi+2], '='
    jne .finish
    movzx eax, word [rsi]
    or eax, 0x20
    add rsi, 4
    cmp eax, 'i'
    je .opt_i
    cmp eax, 'f'
    je .opt_f
    cmp eax, 'r'
    je .opt_r
    jmp .finish
.opt_i:
    lea rdi, [rbp+DR.types]
    invoke CopyLetters, rsi, rdi, MAX_ARGS, [rbp+DR.vArgs]
    cmp rax, -1
    je .finish
    mov [rbp+DR.nArgs], rax
    jmp .optnext
.opt_f:
    lea rdi, [rbp+DR.ansiName]  ; scratch
    invoke CopyLetters, rsi, rdi, 1, [rbp+DR.vConv]
    cmp rax, -1
    je .finish
    test rax, rax
    jz .optnext
    movzx eax, byte [rdi]
    mov [rbp+DR.conv], rax
    jmp .optnext
.opt_r:
    lea rdi, [rbp+DR.ansiName]
    invoke CopyLetters, rsi, rdi, 1, [rbp+DR.vRet]
    cmp rax, -1
    je .finish
    test rax, rax
    jz .optnext
    movzx eax, byte [rdi]
    mov [rbp+DR.rett], rax
.optnext:
    inc qword [rbp+DR.idx]
    jmp .optloop
.optdone:

    ; ---- the function's address ----
    mov rax, [rbp+DR.mode]
    cmp rax, MODE_CALLBACK
    je .callback
    cmp rax, MODE_ADDR
    je .register                ; address already in pProc
    cmp rax, MODE_CODE
    je .code
    invoke LoadLibraryW, [rbp+DR.vArg0+8]
    test rax, rax
    jz .finish
    mov [rbp+DR.hMod], rax
    lea rdi, [rbp+DR.ansiName]
    invoke WideCharToMultiByte, CP_ACP, 0, [rbp+DR.bstrFn], -1, rdi, 128, 0, 0
    test eax, eax
    jz .finish
    invoke GetProcAddress, [rbp+DR.hMod], rdi
    test rax, rax
    jnz .gotproc
    invoke lstrlenA, rdi        ; try the ANSI name: MessageBox -> MessageBoxA
    mov eax, eax
    mov word [rdi+rax], 'A'
    invoke GetProcAddress, [rbp+DR.hMod], rdi
    test rax, rax
    jz .finish
.gotproc:
    mov [rbp+DR.pProc], rax
    jmp .register
.code:
    invoke AddCode, r12, [rbp+DR.vArg0+8]
    test rax, rax
    jz .finish
    mov [rbp+DR.pProc], rax

    ; ---- add or replace the method ----
.register:
    invoke FindFunc, r12, [rbp+DR.bstrFn]
    cmp rax, -1
    jne .reuse
    mov rax, [r12+OBJ_COUNT]
    cmp rax, MAX_FUNCS
    jae .finish
    inc qword [r12+OBJ_COUNT]
    imul rdi, rax, FN_SIZE
    add rdi, [r12+OBJ_TABLE]
    jmp .fill
.reuse:
    imul rdi, rax, FN_SIZE
    add rdi, [r12+OBJ_TABLE]
    mov rbx, [rdi+FN_HMOD]
    test rbx, rbx
    jz .fill
    invoke FreeLibrary, rbx
.fill:
    invoke lstrcpynW, rdi, [rbp+DR.bstrFn], FN_NAMECH
    mov rax, [rbp+DR.pProc]
    mov [rdi+FN_PROC], rax
    mov [rbp+DR.addr], rax
    mov rax, [rbp+DR.hMod]
    mov [rdi+FN_HMOD], rax
    mov qword [rbp+DR.hMod], 0  ; now owned by the table
    mov rax, [rbp+DR.nArgs]
    mov [rdi+FN_NARGS], rax
    mov rax, [rbp+DR.conv]
    mov [rdi+FN_CONV], rax
    mov rax, [rbp+DR.rett]
    mov [rdi+FN_RET], rax
    lea rsi, [rbp+DR.types]
    add rdi, FN_TYPES
    mov ecx, MAX_ARGS+1
    rep movsb
    mov qword [rbp+DR.result], -1
    jmp .finish

.callback:
    lea r10, [rbp+DR.types]
    invoke MakeCallback, r12, [rbp+DR.vArg0+8], r10, [rbp+DR.nArgs], [rbp+DR.rett]
    mov [rbp+DR.addr], rax

.finish:
    mov rbx, [rbp+DR.hMod]
    test rbx, rbx
    jz .clean
    invoke FreeLibrary, rbx
.clean:
    lea r10, [rbp+DR.vArg0]
    invoke VariantClear, r10
    lea r10, [rbp+DR.vFn]
    invoke VariantClear, r10
    lea r10, [rbp+DR.vOpt]
    invoke VariantClear, r10
    test r14, r14
    jz .ret
    cmp qword [rbp+DR.mode], MODE_CODE
    jae .resaddr
    mov qword [r14], VT_BOOL
    mov rax, [rbp+DR.result]
    mov [r14+8], rax
    mov qword [r14+16], 0
    jmp .ret
.resaddr:                       ; RegisterCode, RegisterCallback: address or 0
    invoke SetNumber, r14, [rbp+DR.addr]
.ret:
    xor eax, eax
    return
.badcount:
    mov eax, DISP_E_BADPARAMCOUNT
    return
endproc

;-----------------------------------------------------------------------------
;  WrapInvoke(this, dispid, riid, lcid, wFlags, pDP, pVarRes, pExcepInfo,
;             puArgErr)
;-----------------------------------------------------------------------------
proc WrapInvoke, WI_size
    mov r12, rcx                ; this
    mov r13d, edx               ; dispid
    cmp r13d, DISPID_FIRSTFN
    jae .function
    cmp r13d, DISPID_REGISTER
    je .register
    cmp r13d, DISPID_REGADDR
    je .regaddr
    cmp r13d, DISPID_REGCODE
    je .regcode
    cmp r13d, DISPID_REGCALLBACK
    je .regcallback
    cmp r13d, DISPID_LASTERROR
    je .lasterror
    cmp r13d, DISPID_BITNESS
    je .bitness
    cmp r13d, DISPID_MEMALLOC
    je .memalloc
    cmp r13d, DISPID_MEMFREE
    je .memfree
    cmp r13d, DISPID_STRGET
    je .strget
    jmp .notfound

.register:
    invoke DoRegister, r12, [ARG(5)], [ARG(6)], MODE_REGISTER
    return
.regaddr:
    invoke DoRegister, r12, [ARG(5)], [ARG(6)], MODE_ADDR
    return
.regcode:
    invoke DoRegister, r12, [ARG(5)], [ARG(6)], MODE_CODE
    return
.regcallback:
    invoke DoRegister, r12, [ARG(5)], [ARG(6)], MODE_CALLBACK
    return

.bitness:
    invoke SetNumber, [ARG(6)], 64
    xor eax, eax
    return

.memalloc:                      ; MemAlloc(bytes [, zero]): always zeroed
    mov r14, [ARG(5)]
    mov eax, [r14+DP_CARGS]
    cmp eax, 1
    jb .badcount
    cmp eax, 2
    ja .badcount
    lea r10, [rbp+WI.res]
    invoke ArgInt64, r14, 0, r10
    test eax, eax
    jnz .mismatch
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, [rbp+WI.res]
    invoke SetNumber, [ARG(6)], rax
    xor eax, eax
    return

.memfree:                       ; MemFree(address)
    mov r14, [ARG(5)]
    cmp dword [r14+DP_CARGS], 1
    jne .badcount
    lea r10, [rbp+WI.res]
    invoke ArgInt64, r14, 0, r10
    test eax, eax
    jnz .mismatch
    mov rbx, [rbp+WI.res]
    test rbx, rbx
    jz .memfreed
    invoke HeapFree, [hHeap], 0, rbx
.memfreed:
    xor eax, eax
    return

.strget:                        ; StrGet(address [, "w" | "s" | "z"])
    mov r14, [ARG(5)]
    mov eax, [r14+DP_CARGS]
    cmp eax, 1
    jb .badcount
    cmp eax, 2
    ja .badcount
    lea r10, [rbp+WI.res]
    invoke ArgInt64, r14, 0, r10
    test eax, eax
    jnz .mismatch
    mov r15d, 'w'
    cmp dword [r14+DP_CARGS], 2
    jb .sgread
    lea rbx, [rbp+WI.tmpVars]
    invoke GetStrArg, r14, 1, rbx
    test rax, rax
    jz .sgclear
    movzx r15d, word [rax]
    or r15d, 0x20
.sgclear:
    invoke VariantClear, rbx
.sgread:
    mov rsi, [rbp+WI.res]
    xor eax, eax
    test rsi, rsi
    jz .sgset
    cmp r15d, 'w'
    je .sgwide
    mov r10d, CP_ACP
    cmp r15d, 'z'
    jne .sgansi
    mov r10d, CP_OEMCP
.sgansi:
    invoke AnsiToBstr, rsi, r10
    jmp .sgset
.sgwide:
    invoke SysAllocString, rsi
.sgset:
    mov rdi, [ARG(6)]
    test rdi, rdi
    jz .sgdrop
    mov qword [rdi], VT_BSTR
    mov [rdi+8], rax
    mov qword [rdi+16], 0
    xor eax, eax
    return
.sgdrop:
    invoke SysFreeString, rax
    xor eax, eax
    return
.mismatch:
    mov eax, DISP_E_TYPEMISMATCH
    return

.lasterror:
    mov rdi, [ARG(6)]
    test rdi, rdi
    jz .lastok
    mov qword [rdi], VT_I4
    mov eax, [r12+OBJ_LASTERR]
    mov [rdi+8], rax
    mov qword [rdi+16], 0
.lastok:
    xor eax, eax
    return

.function:
    sub r13, DISPID_FIRSTFN
    cmp r13, [r12+OBJ_COUNT]
    jae .notfound
    imul rbx, r13, FN_SIZE
    add rbx, [r12+OBJ_TABLE]    ; RBX = table entry
    mov r14, [ARG(5)]           ; R14 = DISPPARAMS
    cmp dword [r14+DP_CNAMED], 0
    jne .nonamed
    mov eax, [r14+DP_CARGS]
    cmp rax, [rbx+FN_NARGS]
    jne .badcount
    mov [rbp+WI.nArgs], rax

    lea rdi, [rbp+WI.tmpVars]
    mov ecx, WI_ZERO_QWORDS
    xor eax, eax
    rep stosq
    mov dword [rbp+WI.hr], S_OK
    mov qword [rbp+WI.idx], 0

    ; ---- marshal the arguments ----
.argloop:
    mov rsi, [rbp+WI.idx]
    cmp rsi, [rbp+WI.nArgs]
    jae .argsdone
    mov rax, [rbp+WI.nArgs]
    sub rax, rsi
    dec rax
    imul rax, rax, VARIANT_SIZE
    add rax, [r14+DP_RGVARG]    ; &rgvarg[nArgs-1-idx]
.deref:
    cmp word [rax], VT_BYREF_VARIANT
    jne .derefd
    mov rax, [rax+8]
    jmp .deref
.derefd:
    mov [rbp+WI.srcs+rsi*8], rax
    mov rdi, rax
    imul r8, rsi, VARIANT_SIZE
    lea r15, [rbp+r8+WI.tmpVars]
    movzx r10d, byte [rbx+FN_TYPES+rsi]
    lea r11, [rbp+WI.bufs+rsi*8]
    lea rax, [rbp+WI.slots+rsi*8]
    invoke PrepArg, rdi, r15, r10, r11, rax
    cmp rax, -1
    je .typemismatch
    inc qword [rbp+WI.idx]
    jmp .argloop

    ; ---- call ----
.argsdone:
    lea r10, [rbp+WI.slots]
    lea r11, [rbp+WI.res]
    invoke DoCall, [rbx+FN_PROC], r10, [rbp+WI.nArgs], r11
    test eax, eax
    jnz .exception
    mov eax, [rbp+WI.res+16]
    mov [r12+OBJ_LASTERR], eax

    ; ---- write back 'r' strings and 'n' numbers ----
    xor esi, esi
.wbloop:
    cmp rsi, [rbp+WI.nArgs]
    jae .result
    mov rdi, [rbp+WI.bufs+rsi*8]
    test rdi, rdi
    jz .wbnext
    mov al, [rbx+FN_TYPES+rsi]
    cmp al, 'r'
    je .wbstr
    cmp al, 'n'
    jne .wbnext
    mov eax, [rdi]              ; DWORD, zero-extended
    test eax, eax
    js .wbbig
    mov r15, rax
    mov r10d, VT_I4
    jmp .wbstore
.wbbig:
    cvtsi2sd xmm0, rax
    movq r15, xmm0
    mov r10d, VT_R8
.wbstore:
    invoke StoreVariant, [rbp+WI.srcs+rsi*8], r10, r15
    jmp .wbnext
.wbstr:
    invoke AnsiToBstr, rdi, CP_ACP
    mov r15, rax
    invoke StoreVariant, [rbp+WI.srcs+rsi*8], VT_BSTR, r15
.wbnext:
    inc rsi
    jmp .wbloop

    ; ---- result ----
.result:
    mov rdi, [ARG(6)]
    test rdi, rdi
    jz .cleanup
    xor eax, eax
    mov [rdi], rax
    mov [rdi+8], rax
    mov [rdi+16], rax
    movzx eax, byte [rbx+FN_RET]
    mov rcx, [rbp+WI.res]       ; raw RAX
    test eax, eax
    jz .cleanup
    cmp al, 'd'
    je .r_double
    cmp al, 'f'
    je .r_float
    cmp al, 's'
    je .r_astr
    cmp al, 'w'
    je .r_wstr
    cmp al, 'a'
    je .r_disp
    cmp al, 'k'
    je .r_unk
    cmp al, 'c'
    je .r_char
    cmp al, 't'
    je .r_short
    cmp al, 'u'
    je .r_uint
    cmp al, 'l'
    je .r_i4
    ; h p q: 64-bit -> Long if it fits, else Double
    movsxd rax, ecx
    cmp rax, rcx
    je .r_i4
    cvtsi2sd xmm0, rcx
    jmp .r_r8
.r_char:
    movsx ecx, cl
    jmp .r_i4
.r_short:
    movsx ecx, cx
    jmp .r_i4
.r_uint:
    mov ecx, ecx
    test ecx, ecx
    jns .r_i4
    cvtsi2sd xmm0, rcx
    jmp .r_r8
.r_i4:
    mov word [rdi], VT_I4
    mov [rdi+8], ecx
    jmp .cleanup
.r_double:
    movq xmm0, [rbp+WI.res+8]
    jmp .r_r8
.r_float:
    movd xmm1, dword [rbp+WI.res+8]
    cvtss2sd xmm0, xmm1
.r_r8:
    mov word [rdi], VT_R8
    movq [rdi+8], xmm0
    jmp .cleanup
.r_astr:
    invoke AnsiToBstr, rcx, CP_ACP
    mov word [rdi], VT_BSTR
    mov [rdi+8], rax
    jmp .cleanup
.r_wstr:
    invoke SysAllocString, rcx
    mov word [rdi], VT_BSTR
    mov [rdi+8], rax
    jmp .cleanup
.r_disp:
    mov word [rdi], VT_DISPATCH
    mov [rdi+8], rcx
    jmp .cleanup
.r_unk:
    mov word [rdi], VT_UNKNOWN
    mov [rdi+8], rcx

    ; ---- cleanup ----
.cleanup:
    xor esi, esi
.cloop:
    cmp rsi, MAX_ARGS
    jae .done
    imul rax, rsi, VARIANT_SIZE
    lea rdi, [rbp+rax+WI.tmpVars]
    invoke VariantClear, rdi
    mov rdi, [rbp+WI.bufs+rsi*8]
    test rdi, rdi
    jz .cnext
    invoke HeapFree, [hHeap], 0, rdi
.cnext:
    inc rsi
    jmp .cloop
.done:
    mov eax, [rbp+WI.hr]
    return

    ; ---- the called function raised an exception ----
.exception:
    mov eax, eax
    mov [rbp+WI.status], rax
    mov dword [rbp+WI.hr], DISP_E_EXCEPTION
    mov r15, [ARG(7)]           ; EXCEPINFO*
    test r15, r15
    jz .cleanup
    mov rdi, r15
    mov ecx, EI_SIZE/8
    xor eax, eax
    rep stosq
    mov eax, [rbp+WI.status]
    mov [r15+EI_SCODE], eax     ; Err.Number = exception code
    invoke SysAllocString, wszSource
    mov [r15+EI_SOURCE], rax
    lea r10, [rbp+WI.msg]
    invoke wsprintfW, r10, wszExcFmt, [rbp+WI.status], rbx
    lea r10, [rbp+WI.msg]
    invoke SysAllocString, r10
    mov [r15+EI_DESC], rax
    jmp .cleanup

.typemismatch:
    mov rax, [ARG(8)]
    test rax, rax
    jz .tm2
    mov rcx, [rbp+WI.nArgs]
    sub rcx, [rbp+WI.idx]
    dec rcx
    mov [rax], ecx
.tm2:
    mov dword [rbp+WI.hr], DISP_E_TYPEMISMATCH
    jmp .cleanup
.notfound:
    mov eax, DISP_E_MEMBERNOTFOUND
    return
.badcount:
    mov eax, DISP_E_BADPARAMCOUNT
    return
.nonamed:
    mov eax, DISP_E_NONAMEDARGS
    return
endproc

;=============================================================================
;  Class factory
;=============================================================================

proc CFQueryInterface, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    test r14, r14
    jz .pointer
    mov qword [r14], 0
    invoke GuidEqual, r13, IID_IUnknown
    test eax, eax
    jnz .ok
    invoke GuidEqual, r13, IID_IClassFactory
    test eax, eax
    jz .nointerface
.ok:
    mov [r14], r12
    lock inc dword [gLockCount]
    xor eax, eax
    return
.nointerface:
    mov eax, E_NOINTERFACE
    return
.pointer:
    mov eax, E_POINTER
    return
endproc

proc CFAddRef, OUTAREA
    lock inc dword [gLockCount]
    mov eax, 2
    return
endproc

proc CFRelease, OUTAREA
    lock dec dword [gLockCount]
    mov eax, 1
    return
endproc

proc CFCreateInstance, OUTAREA
    mov r13, r8                 ; riid
    mov r14, r9                 ; ppv
    test r14, r14
    jz .pointer
    mov qword [r14], 0
    test rdx, rdx
    jnz .noagg
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, OBJ_SIZE
    test rax, rax
    jz .nomem
    mov rbx, rax
    lea rax, [WrapVtbl]
    mov [rbx+OBJ_VTBL], rax
    mov dword [rbx+OBJ_REF], 1
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, TABLE_BYTES
    test rax, rax
    jz .notable
    mov [rbx+OBJ_TABLE], rax
    invoke HeapAlloc, [hHeap], HEAP_ZERO_MEMORY, MAX_BLOCKS*BLOCK_SIZE
    test rax, rax
    jz .noblocks
    mov [rbx+OBJ_BLOCKS], rax
    lock inc dword [gObjCount]
    invoke WrapQueryInterface, rbx, r13, r14
    mov esi, eax
    invoke WrapRelease, rbx     ; drop the creation reference
    mov eax, esi
    return
.noblocks:
    invoke HeapFree, [hHeap], 0, [rbx+OBJ_TABLE]
.notable:
    invoke HeapFree, [hHeap], 0, rbx
.nomem:
    mov eax, E_OUTOFMEMORY
    return
.noagg:
    mov eax, CLASS_E_NOAGGREGATION
    return
.pointer:
    mov eax, E_POINTER
    return
endproc

proc CFLockServer, OUTAREA
    test edx, edx
    jz .unlock
    lock inc dword [gLockCount]
    xor eax, eax
    return
.unlock:
    lock dec dword [gLockCount]
    xor eax, eax
    return
endproc

;=============================================================================
;  Exported COM server functions
;=============================================================================

proc DllGetClassObject, OUTAREA
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    test r14, r14
    jz .pointer
    mov qword [r14], 0
    invoke GuidEqual, r12, CLSID_DynamicWrapper
    test eax, eax
    jz .noclass
    invoke CFQueryInterface, ClassFactory, r13, r14
    return
.noclass:
    mov eax, CLASS_E_CLASSNOTAVAILABLE
    return
.pointer:
    mov eax, E_POINTER
    return
endproc

proc DllCanUnloadNow, OUTAREA
    mov eax, [gObjCount]
    or eax, [gLockCount]
    jnz .busy
    xor eax, eax
    return
.busy:
    mov eax, S_FALSE
    return
endproc

; SetRegValue(pSubKey, pName, pData) -> EAX = Win32 error (0 = ok)
proc SetRegValue, SR_size
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    lea r10, [rbp+SR.hKey]
    invoke RegCreateKeyExA, HKEY_CLASSES_ROOT, r12, 0, 0, 0, KEY_WRITE, 0, r10, 0
    test eax, eax
    jnz .done
    invoke lstrlenA, r14
    lea r15d, [rax+1]
    invoke RegSetValueExA, [rbp+SR.hKey], r13, 0, REG_SZ, r14, r15
    mov esi, eax
    invoke RegCloseKey, [rbp+SR.hKey]
    mov eax, esi
.done:
    return
endproc

proc DllRegisterServer, OUTAREA
    invoke GetModuleFileNameA, [hInstance], szModulePath, 260
    test eax, eax
    jz .fail
    invoke SetRegValue, szClsidKey, 0, szFriendly
    test eax, eax
    jnz .fail
    invoke SetRegValue, szInprocKey, 0, szModulePath
    test eax, eax
    jnz .fail
    invoke SetRegValue, szInprocKey, szThreading, szApartment
    test eax, eax
    jnz .fail
    invoke SetRegValue, szProgIDKey, 0, szProgID
    test eax, eax
    jnz .fail
    invoke SetRegValue, szProgID, 0, szFriendly
    test eax, eax
    jnz .fail
    invoke SetRegValue, szProgIDClsid, 0, szClsidStr
    test eax, eax
    jnz .fail
    xor eax, eax
    return
.fail:
    invoke DllUnregisterServer
    mov eax, SELFREG_E_CLASS
    return
endproc

; Removes the CLSID keys; removes the shared ProgID only if it is ours.
proc DllUnregisterServer, UR_size
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szInprocKey
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgIDKey
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szClsidKey
    mov dword [rbp+UR.cb], 64
    lea r10, [rbp+UR.buf]
    lea r11, [rbp+UR.cb]
    invoke RegQueryValueA, HKEY_CLASSES_ROOT, szProgIDClsid, r10, r11
    test eax, eax
    jnz .done
    lea r10, [rbp+UR.buf]
    invoke lstrcmpiA, r10, szClsidStr
    test eax, eax
    jnz .done
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgIDClsid
    invoke RegDeleteKeyA, HKEY_CLASSES_ROOT, szProgID
.done:
    xor eax, eax
    return
endproc

;=============================================================================
section .data
;=============================================================================

align 8
hInstance    dq 0
hHeap        dq 0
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

align 8
WrapVtbl     dq WrapQueryInterface, WrapAddRef, WrapRelease
             dq WrapGetTypeInfoCount, WrapGetTypeInfo
             dq WrapGetIDsOfNames, WrapInvoke
CFVtbl       dq CFQueryInterface, CFAddRef, CFRelease
             dq CFCreateInstance, CFLockServer
ClassFactory dq CFVtbl

wszRegister  dw __utf16__('Register'), 0
wszLastError dw __utf16__('LastError'), 0
wszBitness   dw __utf16__('Bitness'), 0
wszMemAlloc  dw __utf16__('MemAlloc'), 0
wszMemFree   dw __utf16__('MemFree'), 0
wszStrGet    dw __utf16__('StrGet'), 0
wszRegAddr   dw __utf16__('RegisterAddr'), 0
wszRegCode   dw __utf16__('RegisterCode'), 0
wszRegCback  dw __utf16__('RegisterCallback'), 0

align 8
NameTable    dq wszRegister, DISPID_REGISTER
             dq wszLastError, DISPID_LASTERROR
             dq wszBitness, DISPID_BITNESS
             dq wszMemAlloc, DISPID_MEMALLOC
             dq wszMemFree, DISPID_MEMFREE
             dq wszStrGet, DISPID_STRGET
             dq wszRegAddr, DISPID_REGADDR
             dq wszRegCode, DISPID_REGCODE
             dq wszRegCback, DISPID_REGCALLBACK
             dq 0, 0

IID_NULL     times 16 db 0
wszSource    dw __utf16__('DynamicWrapper'), 0
wszExcFmt    dw __utf16__('Exception 0x%08X in %s. The call was aborted.'), 0

szValidArg   db 'acdfhklnpqrstuw',0     ; i=
szValidRet   db 'acdfhklpqstuw',0       ; r=
szValidConv  db 'scmv',0                ; f= (accepted; x64 has one convention)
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

