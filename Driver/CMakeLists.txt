cmake_minimum_required(VERSION 3.22)
project(Driver)

# Language standard: 23 comes from wdk_add_driver (CXX_STANDARD 23 + REQUIRED).
set(CMAKE_CXX_EXTENSIONS OFF)

# crosswdk supplies the WDK compile flags, libraries, and include directory.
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

# DEBUG_BUILD enables print(); the default build is the stealth release.
option(DEBUG_BUILD "Compile with print() output enabled" OFF)

set(VARIANT_DEFINES)
if(DEBUG_BUILD)
    list(APPEND VARIANT_DEFINES DEBUG)
else()
    list(APPEND VARIANT_DEFINES NDEBUG)
endif()

# One product profile: the one-shot job batch. The loader maps the image, calls
# the entry once, PostboxRunJobs executes the sealed batch inline, and the loader
# frees the image after the entry returns.

# Compile the freestanding driver translation unit as a COFF object with clang
# and link it with MSVC link.exe. link.exe cannot consume LLVM bitcode, so this
# path is non-LTO; the vendor _start wrapper is omitted because the PE entry is
# DriverEntry directly (run_static_initializers is never called on this path).
add_library(DriverObject OBJECT main.cpp)
target_compile_definitions(DriverObject
        PRIVATE SEED=${SEED_VALUE} ${VARIANT_DEFINES} _ITERATOR_DEBUG_LEVEL=0
)
target_compile_options(DriverObject PRIVATE
        ${WDK_COMPILE_FLAGS}
        -Os
        -ffunction-sections
        -fdata-sections
        -fno-unwind-tables
        -fno-asynchronous-unwind-tables
        -g0
        -fno-ident
        -falign-functions=1
        -falign-loops=1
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
set(DRIVER_ENTRY "_Z11DriverEntryPN3win13DRIVER_OBJECTEPNS_14UNICODE_STRINGE")
set(DRIVER_OUT "${CMAKE_BINARY_DIR}/Driver.sys")
set(DRIVER_MAP "${CMAKE_BINARY_DIR}/Driver.map")
add_custom_command(
        OUTPUT "${DRIVER_OUT}" "${DRIVER_MAP}"
        COMMAND "${DRIVER_LINK_EXE}" /NOLOGO $<TARGET_OBJECTS:DriverObject>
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
