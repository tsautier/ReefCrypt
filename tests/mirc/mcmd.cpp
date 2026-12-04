// mcmd <window-title-substring> <command...>        run a command as if typed in the editbox
// mcmd -e <window-title-substring> <expression...>  evaluate identifiers and print the result
// Uses mIRC's SendMessage API (WM_MCOMMAND / WM_MEVALUATE) with the shared memory "mIRC<index>"
// (index 77 by default, MCMD_INDEX overrides it so concurrent runs do not share a mapping).
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static const UINT WM_MCOMMAND = WM_USER + 200;
static const UINT WM_MEVALUATE = WM_USER + 201;
static const WORD USEFUL_RETURN_CODES = 16;
static int MAP_INDEX = 77;   // override with the MCMD_INDEX environment variable

struct Find { const char* needle; HWND found; };

static BOOL CALLBACK EnumProc(HWND h, LPARAM lp)
{
    auto* f = reinterpret_cast<Find*>(lp);
    char cls[64] = {}, title[512] = {};
    GetClassNameA(h, cls, sizeof cls);
    GetWindowTextA(h, title, sizeof title);
    if (strcmp(cls, "mIRC") != 0) return TRUE;
    if (strncmp(f->needle, "pid:", 4) == 0) {
        DWORD pid = 0;
        GetWindowThreadProcessId(h, &pid);
        if (pid == strtoul(f->needle + 4, nullptr, 10)) { f->found = h; return FALSE; }
        return TRUE;
    }
    if (strstr(title, f->needle)) { f->found = h; return FALSE; }
    return TRUE;
}

int main(int argc, char** argv)
{
    if (const char* idx = getenv("MCMD_INDEX")) MAP_INDEX = atoi(idx);
    bool eval = argc > 1 && strcmp(argv[1], "-e") == 0;
    int first = eval ? 2 : 1;
    if (argc < first + 2) { fprintf(stderr, "usage: mcmd [-e] <title-substring> <text>\n"); return 2; }
    Find f{ argv[first], nullptr };
    EnumWindows(EnumProc, reinterpret_cast<LPARAM>(&f));
    if (!f.found) { fprintf(stderr, "mIRC window '%s' not found\n", argv[first]); return 1; }

    std::string text;
    for (int i = first + 1; i < argc; ++i) { if (i > first + 1) text += ' '; text += argv[i]; }
    if (text.size() >= 8191) { fprintf(stderr, "too long\n"); return 2; }

    char name[16];
    sprintf_s(name, "mIRC%d", MAP_INDEX);
    HANDLE map = CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 8192, name);
    if (!map) { fprintf(stderr, "CreateFileMapping failed %lu\n", GetLastError()); return 1; }
    char* view = static_cast<char*>(MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0));
    if (!view) { CloseHandle(map); return 1; }
    strcpy_s(view, 8192, text.c_str());

    WORD method = eval ? 0 : 1;
    LRESULT r = SendMessageA(f.found, eval ? WM_MEVALUATE : WM_MCOMMAND,
        MAKEWPARAM(method | USEFUL_RETURN_CODES, 0), MAP_INDEX);
    if (r == 0 && eval) printf("%s\n", view);
    else if (r == 0) printf("ok\n");
    else fprintf(stderr, "mIRC error code %lld\n", static_cast<long long>(r));
    UnmapViewOfFile(view);
    CloseHandle(map);
    return r == 0 ? 0 : 1;
}
