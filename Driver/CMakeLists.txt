cmake_minimum_required(VERSION 3.22)
project(Driver)

# Language standard: 23 comes from wdk_add_driver (CXX_STANDARD 23 + REQUIRED).
set(CMAKE_CXX_EXTENSIONS OFF)

# crosswdk supplies the WDK libraries, kernel build flags, and linker entry point.
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/vendor/")
find_package(CrossWDK REQUIRED)

# Fixed seed: the compile-time encoder and runtime decoder must agree.
set(SEED_VALUE 20261017)
file(WRITE "${CMAKE_CURRENT_SOURCE_DIR}/seed.h"
     "#pragma once\n#define SEED ${SEED_VALUE}\n")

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
        -Wl,--gc-sections
        -Wl,--icf=all
        -Wl,--strip-all
        "-Wl,-Map=${CMAKE_BINARY_DIR}/Driver.map"
        -flto
)
