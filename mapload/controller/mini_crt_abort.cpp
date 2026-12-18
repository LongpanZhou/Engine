// ---------------------------------------------------------------------------
// mini_crt_abort.cpp - fail-fast stubs for MINI_CRT. This TU intentionally
// has no headers so the UCRT dllimport declarations of these symbols do not
// conflict with the definitions.
// ---------------------------------------------------------------------------
extern "C" void exit(int);

extern "C" void _invoke_watson(const wchar_t*, const wchar_t*, unsigned int,
                               unsigned long long)
{
    exit(static_cast<int>(0xC0000409u));
}
