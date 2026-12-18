// ---------------------------------------------------------------------------
// mapload/controller/log.cpp - stdout logging (no file tee).
// ---------------------------------------------------------------------------
#include <windows.h>
#include <cstdarg>
#include <cstring>
#include <cstdio>
#include <string>
#include "controller.h"
#include "pure.h"
#include "inhouse_file.h"

namespace mapload {

static bool g_quiet = false;       // --quiet suppresses stdout
static char g_root[MAX_PATH] = "";    // workspace root (owns out\build\<preset>)

// walk up from the exe dir until the "out" ancestor that owns "build" is
// found (cmake layout out\build\<preset>\mapload\mapload.exe); depth-independent.
// The walk is controller/pure.h FindWorkspaceRootFromExe; the Win32 directory
// predicate is supplied here.
static void FindWorkspaceRoot(void)
{
    if (g_root[0]) return;
    char exe[MAX_PATH] = {};
    if (!ModuleFileNameA(exe, MAX_PATH))
        exe[0] = 0;
#ifdef MAPLOAD_JOB_ONLY
    // Product job loader resolves package paths from its own directory; do not
    // walk ancestor directories or probe for a build tree.
    if (char* sep = std::strrchr(exe, '\\')) *sep = 0;
    strcpy_s(g_root, exe);
#else
    const std::string root = FindWorkspaceRootFromExe(
        exe, [](const std::string& path) {
            const DWORD at = inh::GetFileAttributesA(path.c_str());
            return at != INVALID_FILE_ATTRIBUTES &&
                   (at & FILE_ATTRIBUTE_DIRECTORY) != 0;
        });
    strcpy_s(g_root, root.c_str());
#endif
}

void WorkspaceRoot(char* out, size_t outlen)
{
    FindWorkspaceRoot();
    strcpy_s(out, outlen, g_root);
}

void LogSetQuiet(bool quiet)
{
    g_quiet = quiet;
}

__declspec(noinline) void DecodeLogFmt(char* out, const uint8_t* in, size_t n)
{
    const volatile uint8_t* p = in;
    for (size_t i = 0; i < n; ++i)
        out[i] = static_cast<char>(p[i] ^ obf::Mask(i));
}

void Log(const char* fmt, ...)
{
    if (g_quiet) return;

    va_list a1;
    va_start(a1, fmt);
    vprintf(fmt, a1);
    va_end(a1);
    printf("\n");
}

} // namespace mapload
