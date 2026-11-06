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
