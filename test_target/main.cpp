// VEH Debugger 테스트 타겟
// Sleep에 브레이크포인트를 걸어서 테스트
#include <windows.h>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <intrin.h>

volatile int g_counter = 0;
volatile int g_trace_memory = 0;
// Memory search/scan fixtures: a unique byte marker and a value that grows every loop.
volatile unsigned char g_search_marker[16] = {
	0x5A, 0x3C, 0x96, 0xE1, 0x7D, 0x42, 0xB8, 0x0F, 0xC6, 0x29, 0x73, 0xAE, 0x14, 0xD5, 0x68, 0x9B};
volatile int g_scan_value = 1000;

// veh_display_type fixture: base class, bitfields, float, nested struct, enum, array, pointer.
enum class TypeFixtureMode : int { Idle = 1, Busy = 7 };
struct TypeFixtureBase { int baseId; };
struct TypeFixtureInner { short x; short y; };
struct TypeFixture : TypeFixtureBase {
	unsigned flagA : 3;
	unsigned flagB : 5;
	float ratio;
	TypeFixtureInner inner;
	TypeFixtureMode mode;
	char tag[4];
	void* self;
};
TypeFixture g_type_fixture = {{42}, 5, 17, 1.5f, {-3, 9}, TypeFixtureMode::Busy, {'a', 'b', 'c', '\0'}, nullptr};
void* volatile g_trace_executable = nullptr;

__declspec(noinline) int TraceCoverageTarget(volatile int value) {
	int result = value;
	for (int i = 0; i < 4; ++i) {
		if ((result + i) & 1)
			result += i + 3;
		else
			result ^= i + 7;
		g_trace_memory = result;
	}
	return result;
}

__declspec(noinline) DWORD TraceFunctionScopeTarget(volatile int value) {
	// The imported API deliberately leaves the function's decoded range.  A
	// function-scoped trace must filter that execution and resume at this call's
	// return address before stopping at this function's own return.
	return GetCurrentThreadId() ^ static_cast<DWORD>(value);
}

__declspec(noinline) int TraceIndirectTargetA(int value) { return value + 11; }
__declspec(noinline) int TraceIndirectTargetB(int value) { return value ^ 0x35; }

__declspec(noinline) int TraceIndirectCoverageTarget(volatile int value) {
	int (__cdecl * volatile target)(int) = (value & 1) ? TraceIndirectTargetA : TraceIndirectTargetB;
	return target(value);
}

__declspec(noinline) void TraceExecutableWriteTarget() {
	auto* code = static_cast<volatile unsigned char*>(g_trace_executable);
	*code = 0xC3; // ret, valid in both x86 and x64 mode
	reinterpret_cast<void(*)()>(g_trace_executable)();
}

__declspec(noinline) int TraceExceptionCoverageTarget() {
	volatile int result = 0;
	__ud2();
	result = 7;
	return result;
}

LONG CALLBACK TraceCoverageExceptionHandler(PEXCEPTION_POINTERS info) {
	if (!info || info->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION)
		return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
	info->ContextRecord->Rip += 2;
#else
	info->ContextRecord->Eip += 2;
#endif
	return EXCEPTION_CONTINUE_EXECUTION;
}

void WorkFunction() {
	int localCounter = g_counter;
	double pi = 3.14159265;
	const char* msg = "hello";
	g_counter++;
	localCounter = g_counter;
	printf("[%d] Working... pi=%.2f msg=%s\n", localCounter, pi, msg);
}

// Overlapping instructions (valid x86 and x64): a linear sweep decodes +2 as
// "mov eax, imm32" (B8 31 C0 90 90), but execution jumps from +0 to +3 and runs
// xor eax,eax / nop / nop / ret, so +3/+5/+6 are executed off the sweep.
static const unsigned char kTraceOverlapCode[] = {0xEB, 0x01, 0xB8, 0x31, 0xC0, 0x90, 0x90, 0xC3};

__declspec(noinline) int TraceOverlapTarget() {
	auto* code = static_cast<unsigned char*>(g_trace_executable) + 0x100;
	return reinterpret_cast<int (*)()>(code)();
}

// Indirect jump into the middle of a linearly swept block: the nops before the
// target sit in the same static block but never execute.
#ifdef _WIN64
// +0 lea rax,[rip+7] (rax = +14) | +7 jmp rax | +9 nop x5 | +14 nop | +15 ret
static const unsigned char kTraceMidBlockCode[] = {
	0x48, 0x8D, 0x05, 0x07, 0x00, 0x00, 0x00, 0xFF, 0xE0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3};
constexpr unsigned kTraceMidBlockTarget = 14;
#else
// +0 call +5 | +5 pop eax | +6 add eax,11 (eax = +16) | +9 jmp eax | +11 nop x5 | +16 nop | +17 ret
static const unsigned char kTraceMidBlockCode[] = {
	0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x83, 0xC0, 0x0B, 0xFF, 0xE0,
	0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3};
constexpr unsigned kTraceMidBlockTarget = 16;
#endif

__declspec(noinline) int TraceMidBlockTarget() {
	auto* code = static_cast<unsigned char*>(g_trace_executable) + 0x200;
	return reinterpret_cast<int (*)()>(code)();
}

// Code that leaves its range without a call. At +0x300 a thunk returns into the API (a protected
// import call), which returns to the instruction after the thunk call. At +0x380 a tail jump
// hands the function's return to the API.
static void WriteTraceExternalExitCode(unsigned char* base) {
	const auto api = reinterpret_cast<uintptr_t>(&GetCurrentThreadId);
#ifdef _WIN64
	// +0 sub rsp,28h | +4 call +14 | +9 add rsp,28h | +13 ret | +14 mov rax,api | +24 push rax | +25 ret
	const unsigned char thunk[] = {0x48, 0x83, 0xEC, 0x28, 0xE8, 0x05, 0x00, 0x00, 0x00,
		0x48, 0x83, 0xC4, 0x28, 0xC3, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0xC3};
	const unsigned thunkApi = 16;
	// +0 mov rax,api | +10 jmp rax
	const unsigned char tail[] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
	const unsigned tailApi = 2;
#else
	// +0 call +6 | +5 ret | +6 push api | +11 ret
	const unsigned char thunk[] = {0xE8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x68, 0, 0, 0, 0, 0xC3};
	const unsigned thunkApi = 7;
	// +0 mov eax,api | +5 jmp eax
	const unsigned char tail[] = {0xB8, 0, 0, 0, 0, 0xFF, 0xE0};
	const unsigned tailApi = 1;
#endif
	memcpy(base + 0x300, thunk, sizeof(thunk));
	memcpy(base + 0x300 + thunkApi, &api, sizeof(api));
	memcpy(base + 0x380, tail, sizeof(tail));
	memcpy(base + 0x380 + tailApi, &api, sizeof(api));
}

__declspec(noinline) DWORD TraceExternalExitTarget() {
	auto* code = static_cast<unsigned char*>(g_trace_executable) + 0x300;
	return reinterpret_cast<DWORD (*)()>(code)();
}

__declspec(noinline) DWORD TraceExternalTailTarget() {
	auto* code = static_cast<unsigned char*>(g_trace_executable) + 0x380;
	return reinterpret_cast<DWORD (*)()>(code)();
}

// A function-scoped trace follows Sleep down to its system call (on WoW64, ntdll's transition to 64-bit code).
__declspec(noinline) DWORD TraceSystemCallTarget() {
	Sleep(0);
	return GetCurrentThreadId();
}

__declspec(noinline) void SymbolReloadMarker(int phase) {
    volatile int observed = phase;
    (void)observed;
}

// Test-owned worker: the harness supplies a bounded executable buffer and owns
// the containing target process. No background helper process or persistent file.
extern "C" __declspec(dllexport) DWORD __cdecl PageWatchStart(void* entry) {
    DWORD tid=0;
    HANDLE thread=CreateThread(nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(entry),nullptr,0,&tid);
    if(thread)CloseHandle(thread);
    return thread?tid:0;
}

int main(int argc, char* argv[]) {
	printf("=== VEH Debugger Test Target ===\n");
	printf("PID: %u\n", GetCurrentProcessId());
	printf("Sleep address: 0x%p\n", (void*)&Sleep);

	// --crash: 2초 후 ACCESS_VIOLATION 발생 (exception 테스트용)
	if (argc > 1 && strcmp(argv[1], "--crash") == 0) {
		printf("Crash mode: will trigger ACCESS_VIOLATION in 2 seconds...\n");
		Sleep(2000);
		volatile int* p = nullptr;
		*p = 42;  // ACCESS_VIOLATION
		return 1; // unreachable
	}

    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--symbol-lookup") == 0) {
        char path[MAX_PATH]{};
        const DWORD pathLength = GetModuleFileNameA(nullptr, path, MAX_PATH);
        if (!pathLength || pathLength >= MAX_PATH) return 3;
        char* slash = strrchr(path, '\\');
        if (!slash) return 3;
        *(slash + 1) = 0;
        const char* symbolProbes[] = {"symbol_lookup_a.dll", "symbol_lookup_b.dll", "symbol_lookup_a_extra.dll"};
        for (const auto* name : symbolProbes) {
            char full[MAX_PATH]{};
            if (sprintf_s(full, "%s%s", path, name) < 0 || !LoadLibraryA(full)) return 3;
        }
    }
    for (int i = 1; i < argc; ++i) if (strcmp(argv[i], "--symbol-reload") == 0) {
        char path[MAX_PATH]{};
        const DWORD length = GetModuleFileNameA(nullptr, path, MAX_PATH);
        if (!length || length >= MAX_PATH) return 3;
        auto* slash = strrchr(path, '\\');
        if (!slash) return 3;
        *(slash + 1) = 0;
        char full[MAX_PATH]{};
        if (sprintf_s(full, "%ssymbol_lookup_reload.dll", path) < 0) return 3;
        for (int phase = 0; phase < 2; ++phase) {
            const auto module = LoadLibraryA(full);
            if (!module) return 3;
            SymbolReloadMarker(phase * 2 + 1);
            if (!FreeLibrary(module)) return 3;
            SymbolReloadMarker(phase * 2 + 2);
        }
    }
	printf("Press Ctrl+C to exit.\n\n");
	g_type_fixture.self = &g_type_fixture;
	g_trace_executable = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
		PAGE_EXECUTE_READWRITE);
	if (!g_trace_executable) return 2;
	*static_cast<unsigned char*>(g_trace_executable) = 0xC3;
	memcpy(static_cast<unsigned char*>(g_trace_executable) + 0x100, kTraceOverlapCode, sizeof(kTraceOverlapCode));
	memcpy(static_cast<unsigned char*>(g_trace_executable) + 0x200, kTraceMidBlockCode, sizeof(kTraceMidBlockCode));
	WriteTraceExternalExitCode(static_cast<unsigned char*>(g_trace_executable));
	(void)kTraceMidBlockTarget;
	bool traceExceptionMode = argc > 1 && strcmp(argv[1], "--trace-exception") == 0;
	// --interval <ms>: main loop period (default 1000); tests shorten it instead of sleeping longer
	DWORD interval = 1000;
	for (int i = 1; i + 1 < argc; ++i)
		if (strcmp(argv[i], "--interval") == 0)
			interval = static_cast<DWORD>(atoi(argv[i + 1]));
	if (traceExceptionMode)
		AddVectoredExceptionHandler(0, TraceCoverageExceptionHandler);

	while (true) {
		if (traceExceptionMode)
			g_counter += TraceExceptionCoverageTarget();
		else
			g_counter = TraceCoverageTarget(g_counter);
		g_counter ^= static_cast<int>(TraceFunctionScopeTarget(g_counter));
		g_counter = TraceIndirectCoverageTarget(g_counter);
		TraceExecutableWriteTarget();
		WorkFunction();
		TraceOverlapTarget();
		TraceMidBlockTarget();
		g_counter ^= static_cast<int>(TraceExternalExitTarget() ^ TraceExternalTailTarget());
		g_counter ^= static_cast<int>(TraceSystemCallTarget());
		g_scan_value += 1 + (g_search_marker[0] >> 7);  // +1; the read keeps the marker alive
		SleepEx(interval, TRUE);  // alertable wait — APC 인젝션 테스트 가능
	}

	return 0;
}
