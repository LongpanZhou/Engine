cmake_minimum_required(VERSION 3.24)
project(mapload LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(KF_SRC ${CMAKE_CURRENT_SOURCE_DIR}/../KernelForge)

# Favor code size in the loader Release build; /O1 replaces the default /O2.
if(MSVC)
  string(REPLACE "/O2" "/O1" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
endif()

# Provider drivers are an external signed package under mapload/resources.
# They are not embedded as RCDATA; ResolveDriverPath resolves them by path and
# pinned hash. The loader no longer stages a per-run copy under ProgramFiles.

add_executable(mapload
  main.cpp
  provider/ptewin.cpp
  provider/pa_rtl.cpp
  provider/forge_stub.cpp
  provider/table.cpp
  mapper/kmap.cpp
  mapper/orphan_sweep.cpp
  mapper/runner.cpp
  controller/hvci_check.cpp
  controller/privilege.cpp
  controller/log.cpp
  controller/config.cpp
  controller/crt_shim.cpp
)

option(MAPLOAD_JOB_ONLY "Build the job-only product loader (no KernelForge/non-job paths)" ON)
option(MAPLOAD_VEH_TEST "Build test variant that raises a fatal exception after mapping" OFF)
option(MAPLOAD_KILL_TEST "Build test variant that pauses after mapping for hard-kill cleanup validation" OFF)
option(MAPLOAD_PREARM_TEST "Build test variant that pauses before cleanup arming for pre-arm fallback validation" OFF)

target_compile_options(mapload PRIVATE /utf-8)
if(MSVC)
  target_compile_options(mapload PRIVATE /Brepro /GR-)
endif()

# No debug directory payloads/RSDS/PDB path, no incremental thunks/ILT,
# deterministic linker output. /Brepro sets the deterministic content-hash
# COFF timestamp; pe-scrub.py clears the REPRO debug entry it records.
# /NOCOFFGRPINFO and /EMITVOLATILEMETADATA:NO omit linker POGO
# section-contribution names and volatile metadata so no plaintext symbols
# reach the image. The loader uses no manifest resources, so suppress the
# linker-generated default manifest (avoids an empty .rsrc section after
# scrubbing).
if(MSVC)
  target_link_options(mapload PRIVATE
    /DEBUG:NONE /Brepro /INCREMENTAL:NO /OPT:REF /OPT:ICF /MANIFEST:NO
    /NOCOFFGRPINFO /EMITVOLATILEMETADATA:NO)
endif()

# The driver FNV-1a is computed after the driver build and passed here by
# scripts/build-postbox.ps1. A manual loader build must supply it too: a stale
# default would silently refuse the tree's own driver.
set(POSTBOX_BUILD_HASH "" CACHE STRING "Postbox driver FNV-1a build hash")
if(NOT POSTBOX_BUILD_HASH)
  message(FATAL_ERROR "POSTBOX_BUILD_HASH is required (use scripts/build-postbox.ps1)")
endif()
# Protocol tags and masks are derived from the same per-tree key as the driver
# build. Direct builds without the script use the driver's default SEED_VALUE.
set(POSTBOX_PROTOCOL_KEY "20261017" CACHE STRING "Postbox protocol tag/mask key")
if(NOT POSTBOX_PROTOCOL_KEY MATCHES "^(0[xX][0-9a-fA-F]+|[0-9]+)$")
  message(FATAL_ERROR "POSTBOX_PROTOCOL_KEY must be decimal or 0x-prefixed")
endif()
# RVA of the driver's KAPC normal-routine entry, read from the driver linker map.
# Embedding it lets the job loader drop the named export from Driver.sys.
set(POSTBOX_APC_THUNK_RVA "" CACHE STRING "Postbox APC entry RVA from Driver.map")
if(NOT POSTBOX_APC_THUNK_RVA)
  message(FATAL_ERROR "POSTBOX_APC_THUNK_RVA is required (use scripts/build-postbox.ps1)")
endif()
target_compile_definitions(mapload PRIVATE
  POSTBOX_BUILD_HASH=${POSTBOX_BUILD_HASH}
  POSTBOX_APC_THUNK_RVA=${POSTBOX_APC_THUNK_RVA}
  POSTBOX_PROTOCOL_KEY=${POSTBOX_PROTOCOL_KEY})
if(MAPLOAD_JOB_ONLY)
  target_compile_definitions(mapload PRIVATE MAPLOAD_JOB_ONLY=1)
endif()
if(MAPLOAD_VEH_TEST)
  target_compile_definitions(mapload PRIVATE MAPLOAD_VEH_TEST=1)
endif()
if(MAPLOAD_KILL_TEST)
  target_compile_definitions(mapload PRIVATE MAPLOAD_KILL_TEST=1)
endif()
if(MAPLOAD_PREARM_TEST)
  target_compile_definitions(mapload PRIVATE MAPLOAD_PREARM_TEST=1)
endif()

# GUI is the product default: the 19041 console loader hits 0x3B in
# KiRestoreDebugRegisterState/KiSystemServiceExit on the job hold path. The GUI
# loader avoids the console-init path; stdout redirection still works,
# interactive console output does not.
option(MAPLOAD_GUI "Build mapload as a GUI-subsystem process (no console window)" ON)
if(MAPLOAD_GUI AND NOT MINI_CRT)
  target_link_options(mapload PRIVATE /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup)
endif()

# Custom entry point + mini runtime: no UCRT/VCRUNTIME import libraries.
# Requires CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded (static STL code) so the
# standard library is linked in and only our runtime resolves its C symbols.
option(MINI_CRT "Link with the custom entry point and mini runtime" OFF)
if(MINI_CRT)
  # Remove CMake's default /EHsc so the mini-CRT's disabled-EH switch is the
  # only one on the command line (avoids MSVC D9025 override notices).
  foreach(_Cfg CMAKE_CXX_FLAGS CMAKE_CXX_FLAGS_DEBUG CMAKE_CXX_FLAGS_RELEASE
               CMAKE_CXX_FLAGS_RELWITHDEBINFO CMAKE_CXX_FLAGS_MINSIZEREL)
    string(REPLACE "/EHsc" "" ${_Cfg} "${${_Cfg}}")
  endforeach()
  target_sources(mapload PRIVATE controller/mini_crt.cpp
                                controller/mini_crt_imports.cpp
                                controller/mini_crt_io.cpp
                                controller/mini_crt_abort.cpp)
  # Allow the runtime to define mem*/str* (the compiler otherwise treats
  # them as un-definable intrinsics under /O2).
  set_source_files_properties(controller/mini_crt.cpp controller/mini_crt_io.cpp
    PROPERTIES COMPILE_OPTIONS "/Oi-")
  target_compile_definitions(mapload PRIVATE _HAS_EXCEPTIONS=0)
  target_compile_options(mapload PRIVATE
    /EHs-c- /GS- /Zc:threadSafeInit- /D_CRT_SECURE_NO_WARNINGS)
  # Keep the static compiler runtime (libcmt/libcpmt/libvcruntime) for
  # type_info/GS/EH helpers, but drop the dynamic/UCRT import libraries. The
  # C surface the loader uses is supplied by mini_crt*.cpp.
  target_link_options(mapload PRIVATE
    /ENTRY:KfEntry /SUBSYSTEM:WINDOWS
    /NODEFAULTLIB:libucrt /NODEFAULTLIB:ucrt
    /NODEFAULTLIB:msvcrt /NODEFAULTLIB:msvcprt)
endif()

target_include_directories(mapload PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/provider
  ${CMAKE_CURRENT_SOURCE_DIR}/mapper
  ${CMAKE_CURRENT_SOURCE_DIR}/controller
  ${KF_SRC}/include
)

# The job-only product loader does not link KernelForge: KfInit/KfCallAddr/
# KfHeap*/KfMem* and the generic non-job paths are compiled out. A non-job
# development build (-DMAPLOAD_JOB_ONLY=OFF) links kforge_static as before.
if(NOT MAPLOAD_JOB_ONLY)
  target_sources(mapload PRIVATE mapper/map.cpp)
  target_link_libraries(mapload PRIVATE kforge_static)
endif()
