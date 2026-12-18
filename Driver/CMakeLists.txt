cmake_minimum_required(VERSION 3.22)
project(Driver)

set(CMAKE_CXX_EXTENSIONS OFF)

# crosswdk supplies the WDK library paths and include directory (the DEBUG
# driver links ntoskrnl.lib for its self-test imports).
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/vendor/")
find_package(CrossWDK REQUIRED)

# Compile-time XOR seed shared by the encoder and runtime decoder.
# scripts/build-postbox.ps1 passes a deterministic per-tree seed computed from
# sorted tracked source content (line endings normalized). Direct CMake builds
# without the script fall back to this fixed value. The low byte must keep bit
# 0x80 set so EncodeName over ASCII names stays high-bit-set and NUL-free.
set(SEED_VALUE "20261017" CACHE STRING "Compile-time string XOR seed")
if(NOT SEED_VALUE MATCHES "^(0[xX][0-9a-fA-F]+|[0-9]+)$")
  message(FATAL_ERROR "SEED_VALUE must be decimal or 0x-prefixed")
endif()
math(EXPR _seed_low "${SEED_VALUE} & 0x80")
if(NOT _seed_low)
  message(FATAL_ERROR "SEED_VALUE low byte must have bit 0x80 set")
endif()

# DEBUG_BUILD enables print() and the self-test verifiers; the default build is
# the stealth release.
option(DEBUG_BUILD "Compile with print() output enabled" OFF)

set(VARIANT_DEFINES)
if(DEBUG_BUILD)
    list(APPEND VARIANT_DEFINES DEBUG)
else()
    list(APPEND VARIANT_DEFINES NDEBUG)
endif()

# The product uses no C++ exceptions; drop CMake's default /EHsc so
# /EHs-c- is the only exception switch on the command line. Release uses
# /O1 /Ob1 instead of CMake's /O2 /Ob2.
foreach(_Cfg CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
             CMAKE_CXX_FLAGS_RELWITHDEBINFO CMAKE_CXX_FLAGS_MINSIZEREL)
  string(REPLACE "/EHsc" "" ${_Cfg} "${${_Cfg}}")
endforeach()
string(REPLACE "/O2" "/O1" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
string(REPLACE "/Ob2" "/Ob1" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")

# One product profile: the one-shot job batch. The loader maps the image, calls
# the entry once, PostboxRunJobs executes the sealed batch inline, and the loader
# frees the image after the entry returns.

# Compile the freestanding driver translation unit with MSVC cl and link it with
# MSVC link.exe. /O1 /Ob1 minimize code size without automatic inlining bloat;
# /Oi- lets the source define memcpy/memset instead of pulling CRT memlib
# objects; /Gy lets /OPT:REF drop unreferenced COMDATs; /Brepro keeps the COFF
# object and linker hash timestamp deterministic. Release links no CRT or WDK
# library; DEBUG links ntoskrnl.lib for the self-test imports. The vendor _start
# wrapper is omitted because the PE entry is DriverEntry directly.
add_library(DriverObject OBJECT main.cpp)
target_compile_definitions(DriverObject
        PRIVATE SEED=${SEED_VALUE} POSTBOX_PROTOCOL_KEY=${SEED_VALUE}
                ${VARIANT_DEFINES} _ITERATOR_DEBUG_LEVEL=0
)
target_compile_options(DriverObject PRIVATE
        /Oi-
        /GR-
        /EHs-c-
        /GS-
        /Gy
        /Brepro
        /Zc:threadSafeInit-
)
target_include_directories(DriverObject SYSTEM PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/vendor/include"
)
set_target_properties(DriverObject PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
)

# The vcvars environment prepends the Visual Studio MSVC toolchain; the hint
# keeps the Preview 14.44 linker selectable when configure runs from it.
find_program(DRIVER_LINK_EXE NAMES link.exe
        HINTS "C:/Program Files/Microsoft Visual Studio/2022/Preview/VC/Tools/MSVC/14.44.35112/bin/Hostx64/x64"
)
if(NOT DRIVER_LINK_EXE)
    message(FATAL_ERROR "MSVC link.exe not found (run configure from a VS x64 environment)")
endif()

# /DRIVER sets NOT_PAGED sections, native version fields, and the checksum;
# /FIXED strips relocations and clears DYNAMIC_BASE. /NOCOFFGRPINFO and
# /EMITVOLATILEMETADATA:NO omit linker POGO section-contribution names and
# volatile metadata so no plaintext symbols remain; /Brepro keeps the link
# deterministic and adds a REPRO debug entry that pe-scrub-driver.py clears.
# /INCLUDE keeps the APC entry and the writable .data anchor from /OPT:REF.
set(DRIVER_ENTRY "DriverEntry")
set(DRIVER_OUT "${CMAKE_BINARY_DIR}/Driver.sys")
set(DRIVER_MAP "${CMAKE_BINARY_DIR}/Driver.map")
set(DRIVER_LINK_INPUTS $<TARGET_OBJECTS:DriverObject>)
if(DEBUG_BUILD)
    list(APPEND DRIVER_LINK_INPUTS "$<TARGET_FILE:WDK::NTOSKRNL>")
endif()
add_custom_command(
        OUTPUT "${DRIVER_OUT}" "${DRIVER_MAP}"
        COMMAND "${DRIVER_LINK_EXE}" /NOLOGO ${DRIVER_LINK_INPUTS}
                "/OUT:${DRIVER_OUT}" "/MAP:${DRIVER_MAP}"
                /DRIVER /SUBSYSTEM:NATIVE,10.0 /FIXED /NODEFAULTLIB
                "/ENTRY:${DRIVER_ENTRY}"
                /INCLUDE:PostboxApcEntry /INCLUDE:PostboxViewData
                /OPT:REF /OPT:ICF /NOCOFFGRPINFO /EMITVOLATILEMETADATA:NO
                /Brepro /DEBUG:NONE /MANIFEST:NO /PDB:NONE
                /STACK:0x4000,0x1000
        DEPENDS DriverObject
        WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
        COMMAND_EXPAND_LISTS
        VERBATIM
)
add_custom_target(Driver ALL DEPENDS "${DRIVER_OUT}")
