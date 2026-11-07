cmake_minimum_required(VERSION 3.22)
project(PostboxClient)

set(CMAKE_CXX_STANDARD 23)

# The legacy shared-memory default channel client is gone. The product client is
# the Postbox-only build; the loader is built from the repository root.
option(MINI_CRT "Build the client with the custom entry point and mini runtime" OFF)
option(POSTBOX_PRODUCT "Build the client in product mode (no protocol argv)" OFF)

if(MSVC)
    add_executable(PostboxClient PostboxOnly.cpp PostboxClient.cpp
                   ../../mapload/controller/crt_shim.cpp)

    target_compile_options(PostboxClient PRIVATE /utf-8 /O2)
    target_compile_definitions(PostboxClient PRIVATE NMI_PROBE POSTBOX_ONLY_BUILD)

    if(MINI_CRT)
        foreach(_Cfg CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
                     CMAKE_CXX_FLAGS_RELWITHDEBINFO CMAKE_CXX_FLAGS_MINSIZEREL)
            string(REPLACE "/EHsc" "" ${_Cfg} "${${_Cfg}}")
        endforeach()
        target_sources(PostboxClient PRIVATE
            ../../mapload/controller/mini_crt.cpp
            ../../mapload/controller/mini_crt_imports.cpp
            ../../mapload/controller/mini_crt_io.cpp
            ../../mapload/controller/mini_crt_abort.cpp)
        # The runtime defines mem*/str*, which the compiler otherwise treats as
        # un-definable intrinsics under /O2.
        set_source_files_properties(
            ../../mapload/controller/mini_crt.cpp
            ../../mapload/controller/mini_crt_io.cpp
            PROPERTIES COMPILE_OPTIONS "/Oi-")
        target_compile_definitions(PostboxClient PRIVATE _HAS_EXCEPTIONS=0)
        target_compile_options(PostboxClient PRIVATE
            /EHs-c- /GS- /Zc:threadSafeInit- /D_CRT_SECURE_NO_WARNINGS)
        target_link_options(PostboxClient PRIVATE
            /ENTRY:KfEntry /SUBSYSTEM:WINDOWS
            /NODEFAULTLIB:libucrt /NODEFAULTLIB:ucrt
            /NODEFAULTLIB:msvcrt /NODEFAULTLIB:msvcprt)
    endif()
else()
    add_executable(PostboxClient PostboxClient.cpp
                   client_plain_shim.cpp
                   ../../mapload/controller/crt_shim.cpp)

    target_compile_options(PostboxClient PRIVATE
            -O3                       # Optimize for speed
            -march=native             # Use native CPU features
            -flto                     # Enable Link-Time Optimization
            -ffunction-sections       # Allow linker to drop unused functions
            -fdata-sections           # Same for data
            -g0                       # Strip debug info
    )

    target_link_options(PostboxClient PRIVATE
            -static-libstdc++         # Statically link libstdc++
            -static-libgcc            # Statically link libgcc
            -flto                     # LTO at link time
            -Wl,--gc-sections         # Remove unused sections
            -s                        # Strip all symbols
    )
endif()

if(POSTBOX_PRODUCT)
    target_compile_definitions(PostboxClient PRIVATE POSTBOX_PRODUCT)
endif()
