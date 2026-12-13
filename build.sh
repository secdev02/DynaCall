#!/usr/bin/env bash
# ---------------------------------------------------------------------------
#  build.sh - builds bin/x86/DynaCall.dll and bin/x64/DynaCall.dll
#
#  Needs NASM (2.14+) and LLVM (lld-link, llvm-dlltool). Runs on Linux and in
#  Git Bash on Windows. Override tool paths with environment variables:
#      NASM="/c/Users/me/AppData/Local/bin/NASM/nasm.exe" ./build.sh
# ---------------------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")"
export MSYS2_ARG_CONV_EXCL='*'          # Git Bash: do not rewrite -def:... paths

NASM=${NASM:-nasm}
LLD_LINK=${LLD_LINK:-lld-link}
DLLTOOL=${DLLTOOL:-llvm-dlltool}

# Windows functions the DLL imports: DLL, name, x86 argument bytes (c = cdecl).
# Import libraries are generated from this list, so no Windows SDK is needed.
IMPORTS='
kernel32 DisableThreadLibraryCalls 4
kernel32 GetProcessHeap            0
kernel32 HeapAlloc                 12
kernel32 HeapFree                  12
kernel32 LoadLibraryW              4
kernel32 FreeLibrary               4
kernel32 GetProcAddress            8
kernel32 GetModuleFileNameA        12
kernel32 InterlockedIncrement      4
kernel32 InterlockedDecrement      4
kernel32 MultiByteToWideChar       24
kernel32 WideCharToMultiByte       32
kernel32 SetLastError              4
kernel32 GetLastError              0
kernel32 RtlUnwind                 16
kernel32 RtlUnwindEx               24
kernel32 VirtualAlloc              16
kernel32 VirtualFree               12
kernel32 VirtualProtect            16
kernel32 FlushInstructionCache     12
kernel32 lstrcmpiW                 8
kernel32 lstrcmpiA                 8
kernel32 lstrcpynW                 12
kernel32 lstrlenA                  4
oleaut32 SysAllocString            4
oleaut32 SysAllocStringLen         8
oleaut32 SysFreeString             4
oleaut32 SysStringLen              4
oleaut32 VariantInit               4
oleaut32 VariantClear              4
oleaut32 VariantCopyInd            8
oleaut32 VariantChangeType         16
advapi32 RegCreateKeyExA           36
advapi32 RegSetValueExA            24
advapi32 RegCloseKey               4
advapi32 RegDeleteKeyA             8
advapi32 RegQueryValueA            16
user32   wsprintfW                 c
'

build() {
    local arch=$1 format=$2 machine=$3 extra=${4:-}
    local obj=bin/obj/$arch
    mkdir -p "$obj" "bin/$arch"
    for dll in kernel32 oleaut32 advapi32 user32; do
        {
            echo "LIBRARY $dll.dll"
            echo "EXPORTS"
            echo "$IMPORTS" | awk -v dll=$dll -v arch=$arch '
                $1 == dll { if (arch == "x86" && $3 != "c") print $2 "@" $3; else print $2 }'
        } > "$obj/$dll.def"
        # -k: x86 names are imported without their @n suffix
        "$DLLTOOL" -m $machine -k -d "$obj/$dll.def" -l "$obj/$dll.lib"
    done
    "$NASM" -f $format -Wall "src/$arch.asm" -o "$obj/DynaCall.obj"
    "$LLD_LINK" -nologo -dll -machine:$arch -entry:DllEntry -nodefaultlib -Brepro \
        -def:DynaCall.def -out:"bin/$arch/DynaCall.dll" $extra \
        "$obj/DynaCall.obj" "$obj"/*.lib
    rm -f "bin/$arch/DynaCall.lib" "bin/$arch/DynaCall.exp"
    cp DynaCall.manifest "bin/$arch/"
    echo "Built bin/$arch/DynaCall.dll"
}

build x86 win32 i386        -safeseh
build x64 win64 i386:x86-64
