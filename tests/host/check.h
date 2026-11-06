#pragma once

#include <cstdio>

inline unsigned g_Pass = 0;
inline unsigned g_Fail = 0;

inline void Report(bool ok, const char* file, unsigned line, const char* expr)
{
    if (ok)
    {
        ++g_Pass;
        return;
    }
    ++g_Fail;
    std::printf("[FAIL] %s:%u: %s\n", file, line, expr);
}

#define CHECK(Cond) Report((Cond), __FILE__, __LINE__, #Cond)

// Shared summary tail: same line format and exit code for every suite.
inline int Summary(const char* suite)
{
    std::printf("\n==== %s: %u passed, %u failed ====\n", suite, g_Pass, g_Fail);
    return g_Fail ? 1 : 0;
}
