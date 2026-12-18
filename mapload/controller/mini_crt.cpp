// ---------------------------------------------------------------------------
// mini_crt.cpp - loader-only replacement for the MSVC/UCRT startup, heap,
// string and exit surface. Enabled with -DMINI_CRT=ON.
// ---------------------------------------------------------------------------
#include "mini_peb.h"
// The string/memory wrappers below must not be optimized back into calls to
// themselves (for example, a loop recognized as memcpy). The loader/client
// startup path is not performance-sensitive, so keep this TU unoptimized.
#if defined(_MSC_VER)
#pragma optimize("", off)
#endif

#include "inhouse_crt_string.h"
#include "inhouse_heap.h"

using namespace mapload;

extern "C" {

void* malloc(MiniSize Size)
{
    return inh::HeapAlloc(Size);
}

void* calloc(MiniSize Count, MiniSize Size)
{
    return inh::HeapCalloc(Count, Size);
}

void free(void* Memory);

void* realloc(void* Memory, MiniSize Size)
{
    return inh::HeapReAlloc(Memory, Size);
}

void free(void* Memory)
{
    inh::HeapFree(Memory);
}

void* memcpy(void* Dst, const void* Src, MiniSize Size)
{
    return inh::MemCopy(Dst, Src, Size);
}

void* memmove(void* Dst, const void* Src, MiniSize Size)
{
    return inh::MemMove(Dst, Src, Size);
}

void* memset(void* Dst, int Value, MiniSize Size)
{
    return inh::MemSet(Dst, Value, Size);
}

int memcmp(const void* A, const void* B, MiniSize Size)
{
    return inh::MemCmp(A, B, Size);
}

void* memchr(const void* Memory, int Value, MiniSize Size)
{
    return inh::MemChr(Memory, Value, Size);
}

MiniSize strlen(const char* Text)
{
    return inh::StrLen(Text);
}

int strcmp(const char* A, const char* B)
{
    return inh::StrCmp(A, B);
}

int strncmp(const char* A, const char* B, MiniSize Size)
{
    return inh::StrNCmp(A, B, Size);
}

char* strrchr(const char* Text, int Character)
{
    return inh::StrRChr(Text, Character);
}

int strcpy_s(char* Dst, MiniSize Size, const char* Src)
{
    return inh::StrCpyS(Dst, Size, Src);
}

int strcat_s(char* Dst, MiniSize Size, const char* Src)
{
    return inh::StrCatS(Dst, Size, Src);
}

int _stricmp(const char* A, const char* B)
{
    return inh::StrICmp(A, B);
}

int _strnicmp(const char* A, const char* B, MiniSize Size)
{
    return inh::StrNICmp(A, B, Size);
}

MiniSize wcslen(const wchar_t* Text)
{
    return inh::WcsLen(Text);
}

int wcsncmp(const wchar_t* A, const wchar_t* B, MiniSize Size)
{
    return inh::WcsNCmp(A, B, Size);
}

int isdigit(int Character)
{
    return inh::IsDigit(Character);
}

int isxdigit(int Character)
{
    return inh::IsXDigit(Character);
}

unsigned long long _strtoui64(const char* Text, char** End, int Base)
{
    if (!Text) return 0;
    if (Base == 0)
    {
        if (Text[0] == '0' && (Text[1] == 'x' || Text[1] == 'X'))
        {
            Base = 16;
            Text += 2;
        }
        else if (Text[0] == '0')
        {
            Base = 8;
        }
        else
        {
            Base = 10;
        }
    }

    unsigned long long Value = 0;
    bool Any = false;
    for (;; ++Text)
    {
        const char C = *Text;
        int Digit = -1;
        if (C >= '0' && C <= '9') Digit = C - '0';
        else if (C >= 'a' && C <= 'z') Digit = C - 'a' + 10;
        else if (C >= 'A' && C <= 'Z') Digit = C - 'A' + 10;
        if (Digit < 0 || Digit >= Base) break;
        Value = Value * Base + Digit;
        Any = true;
    }
    if (End) *End = const_cast<char*>(Text);
    return Any ? Value : 0;
}

long atol(const char* Text)
{
    return static_cast<long>(_strtoui64(Text, nullptr, 10));
}
int _callnewh(MiniSize) { return 0; }
int _set_new_mode(int Mode) { (void) Mode; return 0; }

using InitFn = void (__cdecl*)(void);

void _initterm(InitFn* First, InitFn* Last)
{
    if (!First || !Last) return;
    for (InitFn* Current = First; Current < Last; ++Current)
        if (*Current) (*Current)();
}

int _initterm_e(InitFn* First, InitFn* Last)
{
    _initterm(First, Last);
    return 0;
}

static void (*g_Atexit[256])(void);
static unsigned g_AtexitCount = 0;

int atexit(void (*Function)(void))
{
    if (!Function || g_AtexitCount >= 256) return -1;
    g_Atexit[g_AtexitCount++] = Function;
    return 0;
}

int _crt_atexit(void (*Function)(void)) { return atexit(Function); }
int _crt_at_quick_exit(void (*Function)(void)) { return atexit(Function); }
int _initialize_onexit_table(void*) { return 0; }

int _register_onexit_function(void*, void (*Function)(void))
{
    return atexit(Function);
}

int _execute_onexit_table(void*) { return 0; }

static void RunAtexit()
{
    while (g_AtexitCount)
    {
        void (*Function)(void) = g_Atexit[--g_AtexitCount];
        g_Atexit[g_AtexitCount] = nullptr;
        if (Function) Function();
    }
}

void exit(int Status)
{
    RunAtexit();
    // U-21: terminate through the in-house NtTerminateProcess syscall stub; no
    // RtlExitUserProcess resolution.
    using Fn = long (*)(MiniHandle, long);
    static Fn Function = nullptr;
    if (!Function) Function = MINI_PROC_OBF(Fn, "NtTerminateProcess");
    if (Function)
        Function(reinterpret_cast<MiniHandle>(static_cast<intptr_t>(-1)),
                 Status);
    for (;;) __debugbreak();
}

void _exit(int Status) { exit(Status); }
void _cexit() { RunAtexit(); }
void _c_exit() { RunAtexit(); }
void abort() { exit(3); }
void terminate() { exit(3); }



void _set_app_type(int) {}
int _configure_narrow_argv(int) { return 0; }
int _initialize_narrow_environment() { return 0; }
char*** _get_initial_narrow_environment() { return nullptr; }
int* __p___argc() { static int Argc = 0; return &Argc; }
char*** __p___argv() { static char** Argv = nullptr; return &Argv; }
int* __p__commode() { static int Commode = 0; return &Commode; }
int _set_fmode(int) { return 0; }
int _configthreadlocale(int) { return 0; }
void __setusermatherr(void*) {}
int _register_thread_local_exe_atexit_callback(void (*)(void)) { return 0; }
int _seh_filter_dll(unsigned long, void*) { return 1; }
int _seh_filter_exe(unsigned long, void*) { return 1; }

} // extern "C"

void* operator new(MiniSize Size) { return malloc(Size); }
void* operator new[](MiniSize Size) { return malloc(Size); }
void operator delete(void* Memory) noexcept { free(Memory); }
void operator delete[](void* Memory) noexcept { free(Memory); }
void operator delete(void* Memory, MiniSize) noexcept { free(Memory); }
void operator delete[](void* Memory, MiniSize) noexcept { free(Memory); }

// ---------------------------------------------------------------------------
// Command line from the PEB and the custom entry point
// ---------------------------------------------------------------------------

static void ParseCommandLine(const wchar_t* CommandLine, int* Argc,
                             char** Argv, int MaxArgs, char* Buffer,
                             MiniSize BufferSize)
{
    *Argc = 0;
    if (!CommandLine) return;

    MiniSize Out = 0;
    const wchar_t* P = CommandLine;
    while (*P && *Argc < MaxArgs)
    {
        while (*P == L' ' || *P == L'\t') ++P;
        if (!*P) break;

        Argv[(*Argc)++] = Buffer + Out;
        bool InQuotes = false;
        while (*P)
        {
            if (*P == L'"')
            {
                InQuotes = !InQuotes;
                ++P;
                continue;
            }
            if (!InQuotes && (*P == L' ' || *P == L'\t')) break;

            if (Out + 1 >= BufferSize) break;
            const wchar_t C = *P++;
            Buffer[Out++] = (C >= 0x20 && C < 0x7F)
                ? static_cast<char>(C) : '?';
        }
        if (Out + 1 >= BufferSize) break;
        Buffer[Out++] = 0;
        while (*P == L' ' || *P == L'\t') ++P;
    }
    Buffer[Out < BufferSize ? Out : BufferSize - 1] = 0;
}

extern "C" int main(int argc, char** argv);

extern "C" void KfEntry()
{
    extern InitFn __xi_a[], __xi_z[], __xc_a[], __xc_z[];
    _initterm(__xi_a, __xi_z);
    _initterm(__xc_a, __xc_z);

    static char ArgumentBuffer[32768];
    static char* Arguments[256];
    int Argc = 0;
    ParseCommandLine(MiniCommandLine(), &Argc, Arguments, 256, ArgumentBuffer,
                     sizeof(ArgumentBuffer));

    exit(main(Argc, Arguments));
}
