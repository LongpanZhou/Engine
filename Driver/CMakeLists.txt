cmake_minimum_required(VERSION 3.22)
project(Driver)

# Language standard: 23 comes from wdk_add_driver (CXX_STANDARD 23 + REQUIRED).
set(CMAKE_CXX_EXTENSIONS OFF)

# crosswdk supplies the WDK libraries, kernel build flags, and linker entry point.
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

set(DRIVER_SOURCES main.cpp)
wdk_add_driver(Driver ${DRIVER_SOURCES})

list(REMOVE_DUPLICATES VARIANT_DEFINES)
target_compile_definitions(Driver
        PRIVATE SEED=${SEED_VALUE} ${VARIANT_DEFINES} _ITERATOR_DEBUG_LEVEL=0
)

# Size/codegen flags. The vendor already supplies -O3; -Os replaces it.
target_compile_options(Driver PRIVATE
        -Os
        -flto
        -ffunction-sections
        -fdata-sections
        -fno-unwind-tables
        -fno-asynchronous-unwind-tables
        -g0
        -fno-ident
        -falign-functions=1
        -falign-loops=1
)

target_link_options(Driver PRIVATE
        -Wl,--subsystem,native
        # Native driver version fields and no Terminal Server aware flag match
        # MSVC /DRIVER output; DYNAMIC_BASE is cleared after link.
        -Wl,--major-os-version=10
        -Wl,--minor-os-version=0
        -Wl,--major-subsystem-version=10
        -Wl,--minor-subsystem-version=0
        -Wl,--disable-tsaware
        -Wl,--gc-sections
        -Wl,--icf=all
        -Wl,--strip-all
        # Use DriverEntry directly as the PE entry point instead of CrossWDK's
        # _start ctor-walk wrapper; placed after its -Wl,-e,_start option.
        -Wl,-e,_Z11DriverEntryPN3win13DRIVER_OBJECTEPNS_14UNICODE_STRINGE
        "-Wl,-Map=${CMAKE_BINARY_DIR}/Driver.map"
        -flto
)
