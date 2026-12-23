#include "injector.h"
#include "attach_wait.h"
#include "logger.h"
#include "preload_import.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <limits>
#include <mutex>
#include <set>
#include <thread>

// NtCreateThreadEx 타입 정의
#ifndef NTSTATUS
typedef LONG NTSTATUS;
#endif
#ifndef NTAPI
#define NTAPI __stdcall
#endif

typedef NTSTATUS(NTAPI* NtCreateThreadEx_t)(
	PHANDLE ThreadHandle,
	ACCESS_MASK DesiredAccess,
	PVOID ObjectAttributes,
	HANDLE ProcessHandle,
	PVOID StartRoutine,
	PVOID Argument,
	ULONG CreateFlags,
	SIZE_T ZeroBits,
	SIZE_T StackSize,
	SIZE_T MaximumStackSize,
	PVOID AttributeList
);

namespace veh {

bool AttachWait::Parse(const nlohmann::json& args, const char* pidKey, bool local, std::string& error) {
	const bool hasName = args.contains("processName");
	if (!hasName && !args.contains("attachTimeoutMs") && !args.contains("attachPollIntervalMs"))
		return true;
	if (!local) {
		error = hasName ? "Process-name attach is supported only by the local VEH debugger" :
			"attachTimeoutMs and attachPollIntervalMs belong to processName attach with the local VEH debugger; omit them here";
		return false;
	}
	if (!hasName || !args["processName"].is_string() || args.contains(pidKey)) {
		error = "Process-name attach requires processName and omits " + std::string(pidKey);
		return false;
	}
	const auto& name = args["processName"].get_ref<const std::string&>();
	if (name.empty() || name.find_first_of("/\\:") != std::string::npos ||
		name.find('\0') != std::string::npos) {
		error = "processName must be an executable filename";
		return false;
	}
	processName = std::filesystem::u8path(name).wstring();

	const auto parseMilliseconds = [&](const char* key, int& result) {
		const auto it = args.find(key);
		if (it == args.end()) return true;
		if (it->is_number_integer() && *it > 0 && *it <= (std::numeric_limits<int>::max)()) {
			result = it->get<int>();
			return true;
		}
		error = std::string(key) + " must be a positive integer in milliseconds";
		return false;
	};
	return parseMilliseconds("attachTimeoutMs", timeoutMs) &&
		parseMilliseconds("attachPollIntervalMs", intervalMs);
}

static bool FindNamedProcesses(const std::wstring& name, std::vector<DWORD>& pids, std::string& error) {
	HANDLE raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (raw == INVALID_HANDLE_VALUE) {
		error = "Could not enumerate local processes (Win32 error " + std::to_string(GetLastError()) + ")";
		return false;
	}
	AttachProcessHandle snapshot(raw, &CloseHandle);
	PROCESSENTRY32W entry{};
	entry.dwSize = sizeof(entry);
	if (!Process32FirstW(snapshot.get(), &entry)) {
		error = "Could not read local process list (Win32 error " + std::to_string(GetLastError()) + ")";
		return false;
	}
	pids.clear();
	do {
		if (CompareStringOrdinal(entry.szExeFile, -1, name.c_str(), -1, TRUE) == CSTR_EQUAL)
			pids.push_back(entry.th32ProcessID);
	} while (Process32NextW(snapshot.get(), &entry));
	const DWORD code = GetLastError();
	if (code != ERROR_NO_MORE_FILES) {
		error = "Could not complete local process scan (Win32 error " + std::to_string(code) + ")";
		return false;
	}
	return true;
}

static bool IsAttachLoaderReady(DWORD pid) {
	HANDLE raw = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
	if (raw == INVALID_HANDLE_VALUE) return false;
	AttachProcessHandle snapshot(raw, &CloseHandle);
	MODULEENTRY32W module{};
	module.dwSize = sizeof(module);
	if (!Module32FirstW(snapshot.get(), &module)) return false;
	do {
		if (CompareStringOrdinal(module.szModule, -1, L"kernel32.dll", -1, TRUE) == CSTR_EQUAL)
			return true;
	} while (Module32NextW(snapshot.get(), &module));
	return false;
}

AttachProcessHandle WaitForAttachProcess(const AttachWait& options, std::string& error) {
	using Clock = std::chrono::steady_clock;
	const auto deadline = Clock::now() + std::chrono::milliseconds(options.timeoutMs);
	const auto interval = std::chrono::milliseconds(options.intervalMs);
	std::vector<DWORD> existing;
	if (!FindNamedProcesses(options.processName, existing, error))
		return {nullptr, &CloseHandle};
	LOG_INFO("Waiting for a process by executable name");

	std::vector<DWORD> candidates;
	while (Clock::now() < deadline) {
		if (!FindNamedProcesses(options.processName, candidates, error)) break;
		candidates.erase(std::remove_if(candidates.begin(), candidates.end(), [&](DWORD pid) {
			return std::find(existing.begin(), existing.end(), pid) != existing.end();
		}), candidates.end());
		if (Clock::now() >= deadline) break;
		if (candidates.size() > 1) {
			error = "Multiple new processes match processName. Specify a PID to select one.";
			break;
		}

		if (!candidates.empty()) {
			const DWORD pid = candidates.front();
			AttachProcessHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid),
				&CloseHandle);
			if (process) {
				wchar_t image[32768];
				DWORD length = _countof(image);
				if (QueryFullProcessImageNameW(process.get(), 0, image, &length)) {
					const wchar_t* filename = wcsrchr(image, L'\\');
					if (CompareStringOrdinal(filename ? filename + 1 : image, -1,
						options.processName.c_str(), -1, TRUE) == CSTR_EQUAL &&
						IsAttachLoaderReady(pid) && WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT &&
						Clock::now() < deadline)
						return process;
				} else if (WaitForSingleObject(process.get(), 0) == WAIT_TIMEOUT) {
					error = "Could not verify the executable name for PID " + std::to_string(pid);
					break;
				}
			} else {
				const DWORD code = GetLastError();
				if (code != ERROR_INVALID_PARAMETER) {
					error = "OpenProcess failed for PID " + std::to_string(pid) +
						" (Win32 error " + std::to_string(code) + ")";
					break;
				}
			}
		}
		std::this_thread::sleep_until((std::min)(deadline, Clock::now() + interval));
	}

	if (error.empty())
		error = "Timed out waiting for a new attach-ready process after " + std::to_string(options.timeoutMs) + " ms";
	return {nullptr, &CloseHandle};
}

InjectionMethod ParseInjectionMethod(const std::string& str) {
	if (str == "createRemoteThread") return InjectionMethod::CreateRemoteThread;
	if (str == "ntCreateThreadEx")   return InjectionMethod::NtCreateThreadEx;
	if (str == "threadHijack")       return InjectionMethod::ThreadHijack;
	if (str == "queueUserApc")       return InjectionMethod::QueueUserAPC;
	if (str == "importTable")        return InjectionMethod::ImportTable;
	return InjectionMethod::Auto;
}

// --- 공통 헬퍼 ---

bool Injector::EnableDebugPrivilege() {
	HANDLE token = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
		return false;

	LUID luid;
	if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
		CloseHandle(token);
		return false;
	}

	TOKEN_PRIVILEGES tp = {};
	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

	bool result = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
	CloseHandle(token);
	return result && GetLastError() == ERROR_SUCCESS;
}

LPVOID Injector::AllocRemoteString(HANDLE process, const std::string& str) {
	size_t size = str.size() + 1;
	LPVOID remote = VirtualAllocEx(process, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!remote) {
		LOG_ERROR("VirtualAllocEx failed: %u", GetLastError());
		return nullptr;
	}
	if (!WriteProcessMemory(process, remote, str.c_str(), size, nullptr)) {
		LOG_ERROR("WriteProcessMemory failed: %u", GetLastError());
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		return nullptr;
	}
	return remote;
}

void Injector::FreeRemoteString(HANDLE process, LPVOID remoteMem) {
	if (remoteMem) VirtualFreeEx(process, remoteMem, 0, MEM_RELEASE);
}

static void SetInjectionError(std::string* error, const std::string& message) {
	if (error) *error = message;
}

static std::string FileNamePart(const std::string& path) {
	auto pos = path.find_last_of("\\/");
	return pos == std::string::npos ? path : path.substr(pos + 1);
}

// GetExitCodeThread is only a DWORD even when LoadLibraryA returns a 64-bit HMODULE.
// Match the low 32 bits against the target's module list instead of treating every
// non-zero value as success (or rejecting a valid x64 base solely by its high bits).
static bool HasLoadedModuleAtThreadExitCode(HANDLE process, const std::string& dllPath,
	DWORD exitCode) {
	DWORD pid = GetProcessId(process);
	if (pid == 0) return false;

	// ERROR_BAD_LENGTH: the target's loader changed the module list mid-snapshot; the
	// documented remedy is to retry. Bounded so a dead target cannot spin forever.
	HANDLE snapshot = INVALID_HANDLE_VALUE;
	for (int attempt = 0; attempt < 64; ++attempt) {
		snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
		if (snapshot != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
	}
	if (snapshot == INVALID_HANDLE_VALUE) {
		LOG_ERROR("Module snapshot failed for PID %lu: %lu", pid, GetLastError());
		return false;
	}

	const std::string requestedName = FileNamePart(dllPath);
	MODULEENTRY32W me = {};
	me.dwSize = sizeof(me);
	bool found = false;
	if (Module32FirstW(snapshot, &me)) {
		do {
			DWORD moduleLow = static_cast<DWORD>(reinterpret_cast<uintptr_t>(me.modBaseAddr));
			char moduleName[MAX_PATH] = {};
			WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, moduleName,
				static_cast<int>(sizeof(moduleName)), nullptr, nullptr);
			if (moduleLow == exitCode && _stricmp(moduleName, requestedName.c_str()) == 0) {
				found = true;
				break;
			}
		} while (Module32NextW(snapshot, &me));
	}
	CloseHandle(snapshot);
	return found;
}

static bool LooksLikeNtStatusOrException(DWORD value) {
	// NTSTATUS severity 3 (error), plus the common warning-severity exception range
	// containing STATUS_BREAKPOINT / STATUS_SINGLE_STEP.
	return (value & 0xC0000000u) == 0xC0000000u ||
		(value & 0xFFFF0000u) == 0x80000000u;
}

static bool CompleteLoadLibraryThread(HANDLE process, HANDLE thread,
	const std::string& dllPath, const char* tag, std::string* error) {
	DWORD waitResult = WaitForSingleObject(thread, 5000);
	if (waitResult != WAIT_OBJECT_0) {
		char message[160];
		if (waitResult == WAIT_TIMEOUT) {
			snprintf(message, sizeof(message), "LoadLibrary thread timed out after 5000 ms");
		} else {
			snprintf(message, sizeof(message), "waiting for LoadLibrary thread failed (error %lu)", GetLastError());
		}
		LOG_ERROR("[%s] %s", tag, message);
		SetInjectionError(error, message);
		return false;
	}

	DWORD exitCode = 0;
	if (!GetExitCodeThread(thread, &exitCode)) {
		char message[160];
		snprintf(message, sizeof(message), "GetExitCodeThread failed (error %lu)", GetLastError());
		LOG_ERROR("[%s] %s", tag, message);
		SetInjectionError(error, message);
		return false;
	}

	if (exitCode == 0) {
		LOG_ERROR("[%s] LoadLibrary returned NULL", tag);
		SetInjectionError(error, "LoadLibrary returned NULL");
		return false;
	}
	if (exitCode == STILL_ACTIVE) {
		LOG_ERROR("[%s] LoadLibrary thread still active after signaled wait", tag);
		SetInjectionError(error, "LoadLibrary thread returned STILL_ACTIVE");
		return false;
	}

	if (!HasLoadedModuleAtThreadExitCode(process, dllPath, exitCode)) {
		char message[192];
		if (LooksLikeNtStatusOrException(exitCode)) {
			snprintf(message, sizeof(message),
				"LoadLibrary thread failed with NTSTATUS/exception 0x%08lX", exitCode);
		} else {
			snprintf(message, sizeof(message),
				"LoadLibrary returned invalid module handle 0x%08lX (DLL not present at that base)", exitCode);
		}
		LOG_ERROR("[%s] %s", tag, message);
		SetInjectionError(error, message);
		return false;
	}

	LOG_INFO("[%s] Success (module: 0x%08lX)", tag, exitCode);
	return true;
}

// --- WoW64 원격 LoadLibraryA 주소 찾기 ---

FARPROC Injector::GetRemoteLoadLibraryA(HANDLE process) {
	// WoW64 프로세스의 32비트 kernel32에서 LoadLibraryA 주소를 찾는다.
	// 방법: EnumProcessModulesEx(LIST_MODULES_32BIT) → kernel32 base → export table 파싱

	HMODULE modules[1024];
	DWORD needed = 0;
	if (!EnumProcessModulesEx(process, modules, sizeof(modules), &needed, LIST_MODULES_32BIT)) {
		LOG_ERROR("[WoW64] EnumProcessModulesEx failed: %u", GetLastError());
		return nullptr;
	}

	HMODULE kernel32Base = nullptr;
	DWORD count = needed / sizeof(HMODULE);
	for (DWORD i = 0; i < count; i++) {
		char modName[MAX_PATH] = {};
		if (GetModuleBaseNameA(process, modules[i], modName, sizeof(modName))) {
			if (_stricmp(modName, "kernel32.dll") == 0) {
				kernel32Base = modules[i];
				break;
			}
		}
	}

	if (!kernel32Base) {
		LOG_ERROR("[WoW64] 32-bit kernel32.dll not found in target");
		return nullptr;
	}

	LOG_DEBUG("[WoW64] 32-bit kernel32 base: 0x%p", kernel32Base);

	// Read DOS header + validate magic
	IMAGE_DOS_HEADER dosHeader;
	if (!ReadProcessMemory(process, kernel32Base, &dosHeader, sizeof(dosHeader), nullptr)) {
		LOG_ERROR("[WoW64] Failed to read DOS header");
		return nullptr;
	}
	if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
		LOG_ERROR("[WoW64] Invalid DOS signature: 0x%04X", dosHeader.e_magic);
		return nullptr;
	}

	// Read PE header (32-bit) + validate signature
	IMAGE_NT_HEADERS32 ntHeaders;
	if (!ReadProcessMemory(process, (BYTE*)kernel32Base + dosHeader.e_lfanew,
		&ntHeaders, sizeof(ntHeaders), nullptr)) {
		LOG_ERROR("[WoW64] Failed to read NT headers");
		return nullptr;
	}
	if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) {
		LOG_ERROR("[WoW64] Invalid NT signature: 0x%08X", ntHeaders.Signature);
		return nullptr;
	}

	// Export directory
	DWORD exportRva = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
	if (!exportRva) {
		LOG_ERROR("[WoW64] No export directory");
		return nullptr;
	}

	IMAGE_EXPORT_DIRECTORY exportDir;
	if (!ReadProcessMemory(process, (BYTE*)kernel32Base + exportRva,
		&exportDir, sizeof(exportDir), nullptr)) {
		LOG_ERROR("[WoW64] Failed to read export directory");
		return nullptr;
	}

	// Sanity check export counts
	if (exportDir.NumberOfNames > 100000 || exportDir.NumberOfFunctions > 100000) {
		LOG_ERROR("[WoW64] Suspicious export count: names=%u funcs=%u",
			exportDir.NumberOfNames, exportDir.NumberOfFunctions);
		return nullptr;
	}

	// Read name RVAs, ordinals, function RVAs
	std::vector<DWORD> nameRvas(exportDir.NumberOfNames);
	std::vector<WORD> ordinals(exportDir.NumberOfNames);
	std::vector<DWORD> funcRvas(exportDir.NumberOfFunctions);

	if (!ReadProcessMemory(process, (BYTE*)kernel32Base + exportDir.AddressOfNames,
		nameRvas.data(), nameRvas.size() * sizeof(DWORD), nullptr) ||
		!ReadProcessMemory(process, (BYTE*)kernel32Base + exportDir.AddressOfNameOrdinals,
		ordinals.data(), ordinals.size() * sizeof(WORD), nullptr) ||
		!ReadProcessMemory(process, (BYTE*)kernel32Base + exportDir.AddressOfFunctions,
		funcRvas.data(), funcRvas.size() * sizeof(DWORD), nullptr)) {
		LOG_ERROR("[WoW64] Failed to read export tables");
		return nullptr;
	}

	for (DWORD i = 0; i < exportDir.NumberOfNames; i++) {
		char funcName[64] = {};
		ReadProcessMemory(process, (BYTE*)kernel32Base + nameRvas[i],
			funcName, sizeof(funcName) - 1, nullptr);
		if (strcmp(funcName, "LoadLibraryA") == 0) {
			WORD ord = ordinals[i];
			if (ord >= exportDir.NumberOfFunctions) continue;
			FARPROC addr = (FARPROC)((BYTE*)kernel32Base + funcRvas[ord]);
			LOG_INFO("[WoW64] LoadLibraryA at 0x%p", addr);
			return addr;
		}
	}

	LOG_ERROR("[WoW64] LoadLibraryA not found in export table");
	return nullptr;
}

// WoW64 LoadLibraryA를 기존 x86 프로세스에서 resolve (CREATE_SUSPENDED 타겟은 32비트 모듈 미로드)
// 폴백: SysWOW64\cmd.exe를 잠깐 띄워서 resolve
FARPROC Injector::ResolveWow64LoadLibraryA() {
	// 1단계: 실행 중인 WoW64 프로세스에서 찾기
	HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snap != INVALID_HANDLE_VALUE) {
		PROCESSENTRY32W pe = {};
		pe.dwSize = sizeof(pe);
		if (Process32FirstW(snap, &pe)) {
			do {
				if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) continue;
				if (pe.th32ProcessID == GetCurrentProcessId()) continue;

				HANDLE proc = OpenProcess(
					PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
				if (!proc) continue;

				BOOL isWow64 = FALSE;
				::IsWow64Process(proc, &isWow64);
				if (isWow64) {
					LOG_INFO("[WoW64] Resolving LoadLibraryA from existing process PID=%u (%ls)",
						pe.th32ProcessID, pe.szExeFile);
					FARPROC addr = GetRemoteLoadLibraryA(proc);
					CloseHandle(proc);
					if (addr) {
						CloseHandle(snap);
						return addr;
					}
				} else {
					CloseHandle(proc);
				}
			} while (Process32NextW(snap, &pe));
		}
		CloseHandle(snap);
	}

	// 2단계: WoW64 프로세스가 없으면 SysWOW64\cmd.exe를 잠깐 띄워서 resolve
	LOG_INFO("[WoW64] No existing WoW64 process found, spawning SysWOW64\\cmd.exe...");
	char cmdPath[MAX_PATH];
	GetSystemWow64DirectoryA(cmdPath, MAX_PATH);
	strcat_s(cmdPath, "\\cmd.exe");

	STARTUPINFOA si = {};
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi = {};
	char cmdLine[] = "cmd.exe /c exit";
	if (!CreateProcessA(cmdPath, cmdLine, nullptr, nullptr, FALSE,
		CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
		LOG_ERROR("[WoW64] Failed to spawn cmd.exe: %u", GetLastError());
		return nullptr;
	}

	// cmd.exe 초기화 대기 (kernel32 로드될 때까지)
	WaitForInputIdle(pi.hProcess, 3000);
	Sleep(100);

	HANDLE proc = OpenProcess(
		PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pi.dwProcessId);
	FARPROC addr = nullptr;
	if (proc) {
		addr = GetRemoteLoadLibraryA(proc);
		CloseHandle(proc);
	}

	TerminateProcess(pi.hProcess, 0);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);

	if (addr) {
		LOG_INFO("[WoW64] LoadLibraryA resolved via cmd.exe: 0x%p", addr);
	} else {
		LOG_ERROR("[WoW64] Failed to resolve LoadLibraryA from cmd.exe");
	}
	return addr;
}

// --- 방식 1: CreateRemoteThread ---

bool Injector::InjectViaCreateRemoteThread(HANDLE process, LPVOID remoteStr, FARPROC loadLib,
	const std::string& dllPath, std::string* error) {

	HANDLE thread = ::CreateRemoteThread(process, nullptr, 0,
		(LPTHREAD_START_ROUTINE)loadLib, remoteStr, 0, nullptr);
	if (!thread) {
		DWORD lastError = GetLastError();
		LOG_ERROR("[CRT] CreateRemoteThread failed: %u", lastError);
		SetInjectionError(error, "CreateRemoteThread failed (error " + std::to_string(lastError) + ")");
		return false;
	}

	bool success = CompleteLoadLibraryThread(process, thread, dllPath, "CRT", error);
	CloseHandle(thread);
	return success;
}

// --- 방식 2: NtCreateThreadEx ---

bool Injector::InjectViaNtCreateThreadEx(HANDLE process, LPVOID remoteStr, FARPROC loadLib,
	const std::string& dllPath, std::string* error) {
	HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
	if (!ntdll) {
		SetInjectionError(error, "ntdll.dll is not loaded");
		return false;
	}

	auto NtCreateThreadEx = (NtCreateThreadEx_t)GetProcAddress(ntdll, "NtCreateThreadEx");
	if (!NtCreateThreadEx) {
		LOG_ERROR("[NtCTE] NtCreateThreadEx not found");
		SetInjectionError(error, "NtCreateThreadEx export not found");
		return false;
	}

	HANDLE thread = nullptr;
	NTSTATUS status = NtCreateThreadEx(
		&thread,
		THREAD_ALL_ACCESS,
		nullptr,
		process,
		(PVOID)loadLib,
		remoteStr,
		0,       // CreateFlags: 0 = 즉시 실행
		0, 0, 0, // ZeroBits, StackSize, MaxStackSize
		nullptr  // AttributeList
	);

	if (status != 0 || !thread) {
		LOG_ERROR("[NtCTE] NtCreateThreadEx failed: NTSTATUS 0x%08X", status);
		char message[128];
		snprintf(message, sizeof(message), "NtCreateThreadEx failed (NTSTATUS 0x%08lX)",
			static_cast<DWORD>(status));
		SetInjectionError(error, message);
		return false;
	}

	bool success = CompleteLoadLibraryThread(process, thread, dllPath, "NtCTE", error);
	CloseHandle(thread);
	return success;
}

// --- 방식 3: Thread Hijacking ---

bool Injector::InjectViaThreadHijack(HANDLE process, uint32_t pid, LPVOID remoteStr, bool isWow64,
	std::string* error) {
	// 타겟의 첫 번째 스레드를 찾아서 하이재킹
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snapshot == INVALID_HANDLE_VALUE) return false;

	THREADENTRY32 te = {};
	te.dwSize = sizeof(te);
	DWORD targetTid = 0;

	if (Thread32First(snapshot, &te)) {
		do {
			if (te.th32OwnerProcessID == pid) {
				targetTid = te.th32ThreadID;
				break;
			}
		} while (Thread32Next(snapshot, &te));
	}
	CloseHandle(snapshot);

	if (targetTid == 0) {
		LOG_ERROR("[Hijack] No thread found in PID %u", pid);
		SetInjectionError(error, "thread hijack found no target thread");
		return false;
	}

	HANDLE thread = OpenThread(
		THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
		FALSE, targetTid);
	if (!thread) {
		LOG_ERROR("[Hijack] OpenThread failed for TID %u: %u", targetTid, GetLastError());
		SetInjectionError(error, "thread hijack could not open target thread");
		return false;
	}

	// 스레드 일시 중지
	SuspendThread(thread);

	// 셸코드 생성 + 컨텍스트 조작
	LPVOID shellMem = nullptr;
	size_t shellSize = 0;
	bool loaded = false;

#ifdef _WIN64
	if (isWow64) {
		// WoW64 타겟: 32비트 컨텍스트 사용
		WOW64_CONTEXT wctx = {};
		wctx.ContextFlags = WOW64_CONTEXT_FULL;
		if (!Wow64GetThreadContext(thread, &wctx)) {
			LOG_ERROR("[Hijack] Wow64GetThreadContext failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}

		// WoW64 프로세스의 32비트 LoadLibraryA 주소
		FARPROC loadLib = GetRemoteLoadLibraryA(process);
		if (!loadLib) {
			LOG_INFO("[Hijack] Target modules not initialized, resolving from other WoW64 process...");
			loadLib = ResolveWow64LoadLibraryA();
		}
		if (!loadLib) {
			LOG_ERROR("[Hijack] Failed to find 32-bit LoadLibraryA");
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}

		// 32비트 범위 검증 (WoW64 주소 공간은 4GB 이내여야 함)
		if ((uintptr_t)remoteStr > 0xFFFFFFFF || (uintptr_t)loadLib > 0xFFFFFFFF) {
			LOG_ERROR("[Hijack] WoW64: address above 4GB (remoteStr=0x%p loadLib=0x%p)", remoteStr, loadLib);
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}

		// x86 셸코드 (32비트 WoW64 프로세스용)
		uint8_t shellcode[] = {
			0x68, 0,0,0,0,           // push remoteStr
			0xB8, 0,0,0,0,           // mov eax, loadLib
			0xFF, 0xD0,              // call eax
			0x68, 0,0,0,0,           // push originalEip
			0xC3,                    // ret
		};
		*(uint32_t*)(shellcode + 1)  = (uint32_t)(uintptr_t)remoteStr;
		*(uint32_t*)(shellcode + 6)  = (uint32_t)(uintptr_t)loadLib;
		*(uint32_t*)(shellcode + 13) = (uint32_t)wctx.Eip;

		shellSize = sizeof(shellcode);
		shellMem = VirtualAllocEx(process, nullptr, shellSize,
			MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!shellMem) {
			LOG_ERROR("[Hijack] VirtualAllocEx for shellcode failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}
		WriteProcessMemory(process, shellMem, shellcode, shellSize, nullptr);
		FlushInstructionCache(process, shellMem, shellSize);

		wctx.Eip = (DWORD)(uintptr_t)shellMem;
		Wow64SetThreadContext(thread, &wctx);

	} else {
		// x64 네이티브 타겟
		CONTEXT ctx = {};
		ctx.ContextFlags = CONTEXT_FULL;
		if (!GetThreadContext(thread, &ctx)) {
			LOG_ERROR("[Hijack] GetThreadContext failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}

		FARPROC loadLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA");

		uint8_t shellcode[] = {
			0x48, 0x83, 0xEC, 0x28,              // sub rsp, 0x28
			0x48, 0xB9, 0,0,0,0,0,0,0,0,        // mov rcx, remoteStr
			0x48, 0xB8, 0,0,0,0,0,0,0,0,        // mov rax, loadLib
			0xFF, 0xD0,                            // call rax
			0x48, 0x83, 0xC4, 0x28,              // add rsp, 0x28
			0x48, 0xB8, 0,0,0,0,0,0,0,0,        // mov rax, originalRip
			0xFF, 0xE0,                            // jmp rax
		};
		*(uint64_t*)(shellcode + 6)  = (uint64_t)remoteStr;
		*(uint64_t*)(shellcode + 16) = (uint64_t)loadLib;
		*(uint64_t*)(shellcode + 30) = (uint64_t)ctx.Rip;

		shellSize = sizeof(shellcode);
		shellMem = VirtualAllocEx(process, nullptr, shellSize,
			MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!shellMem) {
			LOG_ERROR("[Hijack] VirtualAllocEx for shellcode failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}
		WriteProcessMemory(process, shellMem, shellcode, shellSize, nullptr);
		FlushInstructionCache(process, shellMem, shellSize);

		ctx.Rip = (DWORD64)shellMem;
		SetThreadContext(thread, &ctx);
	}
#else
	// 32비트 adapter → 32비트 타겟 (WoW64 불가)
	{
		CONTEXT ctx = {};
		ctx.ContextFlags = CONTEXT_FULL;
		if (!GetThreadContext(thread, &ctx)) {
			LOG_ERROR("[Hijack] GetThreadContext failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}

		FARPROC loadLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA");

		uint8_t shellcode[] = {
			0x68, 0,0,0,0,           // push remoteStr
			0xB8, 0,0,0,0,           // mov eax, loadLib
			0xFF, 0xD0,              // call eax
			0x68, 0,0,0,0,           // push originalEip
			0xC3,                    // ret
		};
		*(uint32_t*)(shellcode + 1)  = (uint32_t)(uintptr_t)remoteStr;
		*(uint32_t*)(shellcode + 6)  = (uint32_t)(uintptr_t)loadLib;
		*(uint32_t*)(shellcode + 13) = (uint32_t)ctx.Eip;

		shellSize = sizeof(shellcode);
		shellMem = VirtualAllocEx(process, nullptr, shellSize,
			MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
		if (!shellMem) {
			LOG_ERROR("[Hijack] VirtualAllocEx for shellcode failed: %u", GetLastError());
			ResumeThread(thread);
			CloseHandle(thread);
			return false;
		}
		WriteProcessMemory(process, shellMem, shellcode, shellSize, nullptr);
		FlushInstructionCache(process, shellMem, shellSize);

		ctx.Eip = (DWORD)shellMem;
		SetThreadContext(thread, &ctx);
	}
#endif

	// 스레드 재개 — LoadLibraryA 실행 후 원래 위치로 복귀
	ResumeThread(thread);
	CloseHandle(thread);

	// LoadLibrary 완료 대기: 모듈 로드를 최대 2초간 100ms 간격으로 폴링
	{
		// remoteStr에서 DLL 경로를 읽어 파일명 추출
		char dllPathBuf[MAX_PATH] = {};
		ReadProcessMemory(process, remoteStr, dllPathBuf, sizeof(dllPathBuf) - 1, nullptr);
		const char* dllFileName = strrchr(dllPathBuf, '\\');
		dllFileName = dllFileName ? (dllFileName + 1) : dllPathBuf;

		for (int i = 0; i < 20; ++i) { // 20 * 100ms = 2초
			Sleep(100);
			HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
			if (snap == INVALID_HANDLE_VALUE) continue;
			MODULEENTRY32W me = {};
			me.dwSize = sizeof(me);
			if (Module32FirstW(snap, &me)) {
				do {
					char narrowName[MAX_PATH];
					WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, narrowName, MAX_PATH, nullptr, nullptr);
					if (_stricmp(narrowName, dllFileName) == 0) {
						loaded = true;
						break;
					}
				} while (Module32NextW(snap, &me));
			}
			CloseHandle(snap);
			if (loaded) break;
		}
		if (!loaded) {
			LOG_WARN("[Hijack] DLL '%s' not detected in module list after 2s", dllFileName);
			SetInjectionError(error, "thread hijack completed without loading the DLL");
		}

		// 셸코드 메모리 해제 (DLL 로드 확인 후에만 -- 미확인 시 아직 실행 중일 수 있음)
		if (loaded) {
			VirtualFreeEx(process, shellMem, 0, MEM_RELEASE);
		} else {
			LOG_WARN("[Hijack] Skipping shellcode free (may still be executing)");
		}
	}

	if (loaded) {
		LOG_INFO("[Hijack] Thread %u hijacked and DLL load verified", targetTid);
	}
	return loaded;
}

// --- 방식 4: QueueUserAPC ---

bool Injector::InjectViaQueueUserAPC(HANDLE process, uint32_t pid, LPVOID remoteStr, FARPROC loadLib,
	std::string* error) {

	// 모든 스레드에 APC를 큐잉 (하나라도 alertable 상태이면 성공)
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snapshot == INVALID_HANDLE_VALUE) return false;

	THREADENTRY32 te = {};
	te.dwSize = sizeof(te);
	int queued = 0;

	if (Thread32First(snapshot, &te)) {
		do {
			if (te.th32OwnerProcessID != pid) continue;

			HANDLE thread = OpenThread(THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
			if (!thread) continue;

			if (QueueUserAPC((PAPCFUNC)loadLib, thread, (ULONG_PTR)remoteStr)) {
				queued++;
				LOG_DEBUG("[APC] Queued to TID %u", te.th32ThreadID);
			}
			CloseHandle(thread);
		} while (Thread32Next(snapshot, &te));
	}
	CloseHandle(snapshot);

	if (queued == 0) {
		LOG_ERROR("[APC] Failed to queue APC to any thread");
		SetInjectionError(error, "failed to queue LoadLibrary APC to any thread");
		return false;
	}

	LOG_INFO("[APC] Queued LoadLibrary APC to %d thread(s)", queued);

	// APC 실행 대기: 모듈 로드를 최대 2초간 100ms 간격으로 폴링
	bool loaded = false;
	{
		char dllPathBuf[MAX_PATH] = {};
		ReadProcessMemory(process, remoteStr, dllPathBuf, sizeof(dllPathBuf) - 1, nullptr);
		const char* dllFileName = strrchr(dllPathBuf, '\\');
		dllFileName = dllFileName ? (dllFileName + 1) : dllPathBuf;

		for (int i = 0; i < 20; ++i) { // 20 * 100ms = 2초
			Sleep(100);
			HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
			if (snap == INVALID_HANDLE_VALUE) continue;
			MODULEENTRY32W me = {};
			me.dwSize = sizeof(me);
			if (Module32FirstW(snap, &me)) {
				do {
					char narrowName[MAX_PATH];
					WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, narrowName, MAX_PATH, nullptr, nullptr);
					if (_stricmp(narrowName, dllFileName) == 0) {
						loaded = true;
						break;
					}
				} while (Module32NextW(snap, &me));
			}
			CloseHandle(snap);
			if (loaded) break;
		}
		if (loaded) {
			LOG_INFO("[APC] DLL '%s' loaded, freeing remote string", dllFileName);
			FreeRemoteString(process, remoteStr);
		} else {
			LOG_WARN("[APC] DLL '%s' not detected in module list after 2s, remote string not freed", dllFileName);
			SetInjectionError(error, "LoadLibrary APC queued but DLL did not load within 2 seconds");
		}
	}

	return loaded;
}

// --- 방식 5: import 표 (launch 전용) ---

// import 이름은 ANSI다. 비ASCII 경로는 8.3 이름으로 바꾸고, 그래도 안 되면 빈 값.
static std::string ImportablePath(const std::string& path) {
	auto ascii = [](const std::string& s) {
		for (unsigned char c : s) if (c >= 0x80) return false;
		return true;
	};
	if (ascii(path)) return path;
	wchar_t wide[MAX_PATH] = {}, shortPath[MAX_PATH] = {};
	char narrow[MAX_PATH] = {};
	if (!MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, wide, MAX_PATH) ||
		!GetShortPathNameW(wide, shortPath, MAX_PATH) ||
		!WideCharToMultiByte(CP_ACP, 0, shortPath, -1, narrow, MAX_PATH, nullptr, nullptr))
		return {};
	return ascii(narrow) ? std::string(narrow) : std::string();
}

static uint64_t AlignUp(uint64_t value, uint64_t alignment) {
	return (value + alignment - 1) & ~(alignment - 1);
}

bool Injector::AddPreloadImport(HANDLE process, const std::string& dllPath, bool restoreImports,
	std::string* error) {
	using NtQueryInformationProcess_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
	auto query = reinterpret_cast<NtQueryInformationProcess_t>(
		GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
	PVOID basicInfo[6] = {};  // PROCESS_BASIC_INFORMATION: [1] = PebBaseAddress
	if (!query || query(process, 0, basicInfo, sizeof(basicInfo), nullptr) != 0) {
		SetInjectionError(error, "NtQueryInformationProcess(ProcessBasicInformation) failed");
		return false;
	}
	// PEB: flags slot, Mutant, ImageBaseAddress, Ldr (pointer-sized in this server's view)
	uintptr_t peb[4] = {};
	if (!ReadProcessMemory(process, basicInfo[1], peb, sizeof(peb), nullptr)) {
		SetInjectionError(error, "reading the target PEB failed");
		return false;
	}
	if (peb[3] != 0) {
		SetInjectionError(error, "importTable needs a process that has not initialized (launch only)");
		return false;
	}

	auto* base = reinterpret_cast<BYTE*>(peb[2]);
	auto read = [&](const BYTE* at, void* out, size_t size) {
		return ReadProcessMemory(process, at, out, size, nullptr) != FALSE;
	};
	IMAGE_DOS_HEADER dos = {};
	DWORD signature = 0;
	WORD optionalMagic = 0;
	if (!read(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
		!read(base + dos.e_lfanew, &signature, sizeof(signature)) || signature != IMAGE_NT_SIGNATURE) {
		SetInjectionError(error, "target image headers are unreadable");
		return false;
	}
	BYTE* optional = base + dos.e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
	read(optional, &optionalMagic, sizeof(optionalMagic));
	const bool pe64 = optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
	if (!pe64 && optionalMagic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
		SetInjectionError(error, "unknown optional header magic");
		return false;
	}
	DWORD sizeOfImage = 0, rvaCount = 0;
	read(optional + offsetof(IMAGE_OPTIONAL_HEADER32, SizeOfImage), &sizeOfImage, sizeof(sizeOfImage));
	read(optional + (pe64 ? offsetof(IMAGE_OPTIONAL_HEADER64, NumberOfRvaAndSizes)
		: offsetof(IMAGE_OPTIONAL_HEADER32, NumberOfRvaAndSizes)), &rvaCount, sizeof(rvaCount));
	if (rvaCount <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
		SetInjectionError(error, "target image has no import directory slot");
		return false;
	}
	BYTE* importField = optional + (pe64 ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)
		: offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)) +
		IMAGE_DIRECTORY_ENTRY_IMPORT * sizeof(IMAGE_DATA_DIRECTORY);
	IMAGE_DATA_DIRECTORY original = {};
	read(importField, &original, sizeof(original));

	std::vector<IMAGE_IMPORT_DESCRIPTOR> descriptors(original.VirtualAddress ?
		original.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR) : 0);
	if (!descriptors.empty() &&
		!read(base + original.VirtualAddress, descriptors.data(), descriptors.size() * sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
		SetInjectionError(error, "reading the target import descriptors failed");
		return false;
	}
	for (size_t i = 0; i < descriptors.size(); ++i) {
		if (descriptors[i].Name == 0 && descriptors[i].FirstThunk == 0) {
			descriptors.resize(i);
			break;
		}
	}

	// Block: header | ours + originals + terminator | ILT[2] | IAT[2] | DLL path
	const size_t thunkSize = pe64 ? sizeof(uint64_t) : sizeof(uint32_t);
	const size_t descOffset = sizeof(PreloadImportHeader);
	const size_t descCount = descriptors.size() + 2;
	const size_t iltOffset = static_cast<size_t>(AlignUp(descOffset + descCount * sizeof(IMAGE_IMPORT_DESCRIPTOR), 8));
	const size_t iatOffset = iltOffset + 2 * thunkSize;
	const size_t nameOffset = iatOffset + 2 * thunkSize;
	std::vector<BYTE> block(nameOffset + dllPath.size() + 1);

	// RVAs are 32-bit: the block must lie above the image and within 4 GiB of its base.
	SYSTEM_INFO systemInfo = {};
	GetSystemInfo(&systemInfo);
	const uint64_t granularity = systemInfo.dwAllocationGranularity;
	const uint64_t imageBase = reinterpret_cast<uintptr_t>(base);
	const uint64_t limit = pe64 ? imageBase + 0xFFFFFFFFull : 0xFFFFFFFFull;
	BYTE* remote = nullptr;
	for (uint64_t at = AlignUp(imageBase + sizeOfImage, granularity); !remote && at + block.size() <= limit;) {
		MEMORY_BASIC_INFORMATION region = {};
		if (!VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(at)), &region, sizeof(region)))
			break;
		const uint64_t regionEnd = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
		if (region.State == MEM_FREE && at + block.size() <= regionEnd)
			remote = static_cast<BYTE*>(VirtualAllocEx(process, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(at)),
				block.size(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
		at = AlignUp(regionEnd, granularity);
	}
	if (!remote) {
		SetInjectionError(error, "no free memory within 4 GiB above the target image");
		return false;
	}

	const DWORD blockRva = static_cast<DWORD>(reinterpret_cast<uintptr_t>(remote) - imageBase);
	const PreloadImportHeader header = {kPreloadImportMagic, restoreImports ? kPreloadRestoreImports : 0u,
		original.VirtualAddress, original.Size};
	memcpy(block.data(), &header, sizeof(header));
	IMAGE_IMPORT_DESCRIPTOR ours = {};
	ours.OriginalFirstThunk = blockRva + static_cast<DWORD>(iltOffset);
	ours.Name = blockRva + static_cast<DWORD>(nameOffset);
	ours.FirstThunk = blockRva + static_cast<DWORD>(iatOffset);
	memcpy(block.data() + descOffset, &ours, sizeof(ours));
	if (!descriptors.empty())
		memcpy(block.data() + descOffset + sizeof(ours), descriptors.data(), descriptors.size() * sizeof(ours));
	const uint64_t ordinal = (pe64 ? IMAGE_ORDINAL_FLAG64 : IMAGE_ORDINAL_FLAG32) | kPreloadExportOrdinal;
	memcpy(block.data() + iltOffset, &ordinal, thunkSize);
	memcpy(block.data() + iatOffset, &ordinal, thunkSize);
	memcpy(block.data() + nameOffset, dllPath.c_str(), dllPath.size() + 1);

	const IMAGE_DATA_DIRECTORY patched = {blockRva + static_cast<DWORD>(descOffset),
		static_cast<DWORD>(descCount * sizeof(IMAGE_IMPORT_DESCRIPTOR))};
	DWORD oldProtect = 0;
	const bool written = WriteProcessMemory(process, remote, block.data(), block.size(), nullptr) &&
		VirtualProtectEx(process, importField, sizeof(patched), PAGE_READWRITE, &oldProtect) &&
		WriteProcessMemory(process, importField, &patched, sizeof(patched), nullptr);
	if (oldProtect) VirtualProtectEx(process, importField, sizeof(patched), oldProtect, &oldProtect);
	if (!written) {
		const DWORD lastError = GetLastError();
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		SetInjectionError(error, "writing the preload import table failed (error " + std::to_string(lastError) + ")");
		return false;
	}
	LOG_INFO("[Import] %zu descriptors moved to RVA 0x%08lX, restore=%d", descriptors.size(), blockRva, restoreImports);
	return true;
}

// --- 메인 인젝션 함수 ---

bool Injector::InjectDll(uint32_t pid, const std::string& requestedDllPath, InjectionMethod method,
	std::string* error, bool restoreImports) {
	if (error) error->clear();
	// The import name and the LoadLibrary string must match so the loader finds the loaded module.
	const std::string dllPath = method == InjectionMethod::ImportTable ?
		ImportablePath(requestedDllPath) : requestedDllPath;
	if (dllPath.empty()) {
		SetInjectionError(error, "importTable needs an ASCII (or 8.3) DLL path");
		return false;
	}
	EnableDebugPrivilege();

	HANDLE process = OpenProcess(
		PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
		PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
		FALSE, pid);
	if (!process) {
		DWORD lastError = GetLastError();
		LOG_ERROR("OpenProcess failed for PID %u: %u", pid, lastError);
		SetInjectionError(error, "OpenProcess failed (error " + std::to_string(lastError) + ")");
		return false;
	}

	LPVOID remoteStr = AllocRemoteString(process, dllPath);
	if (!remoteStr) {
		SetInjectionError(error, "failed to allocate/write the remote DLL path");
		CloseHandle(process);
		return false;
	}

	bool success = false;
	bool isWow64 = IsWow64Process(pid);

	// WoW64 프로세스면 원격 32비트 kernel32의 LoadLibraryA 주소를 찾음
	// 네이티브 프로세스면 로컬 kernel32에서 가져옴
	FARPROC loadLib = nullptr;
	if (isWow64) {
		LOG_INFO("Target is WoW64 (32-bit), resolving 32-bit LoadLibraryA...");
		loadLib = GetRemoteLoadLibraryA(process);
		if (!loadLib) {
			// CREATE_SUSPENDED 상태에서 32비트 모듈 미로드 -- 다른 WoW64 프로세스에서 resolve
			LOG_INFO("Target modules not initialized, resolving from other WoW64 process...");
			loadLib = ResolveWow64LoadLibraryA();
		}
		if (!loadLib) {
			LOG_ERROR("Failed to resolve 32-bit LoadLibraryA for WoW64 target");
			SetInjectionError(error, "failed to resolve 32-bit LoadLibraryA");
			FreeRemoteString(process, remoteStr);
			CloseHandle(process);
			return false;
		}
	} else {
		loadLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA");
	}

	bool keepRemoteString = false;  // APC 내부에서 remoteStr을 자체 관리하므로 추적 필요
	std::vector<std::string> attemptErrors;
	auto recordAttempt = [&](const char* name, bool ok, const std::string& attemptError) {
		if (!ok) attemptErrors.push_back(std::string(name) + ": " +
			(attemptError.empty() ? "injection attempt failed" : attemptError));
		return ok;
	};

	if (method == InjectionMethod::Auto) {
		// 순서대로 시도
		LOG_INFO("Auto injection: trying methods in order...");

		if (!success) {
			LOG_INFO("Trying CreateRemoteThread...");
			std::string why;
			bool attemptOk = InjectViaCreateRemoteThread(process, remoteStr, loadLib, dllPath, &why);
			success = recordAttempt("CreateRemoteThread", attemptOk, why);
		}
		if (!success) {
			LOG_INFO("Trying NtCreateThreadEx...");
			std::string why;
			bool attemptOk = InjectViaNtCreateThreadEx(process, remoteStr, loadLib, dllPath, &why);
			success = recordAttempt("NtCreateThreadEx", attemptOk, why);
		}
		if (!success) {
			LOG_INFO("Trying Thread Hijacking...");
			std::string why;
			bool attemptOk = InjectViaThreadHijack(process, pid, remoteStr, isWow64, &why);
			success = recordAttempt("ThreadHijack", attemptOk, why);
		}
		if (!success) {
			LOG_INFO("Trying QueueUserAPC...");
			keepRemoteString = true;
			std::string why;
			bool attemptOk = InjectViaQueueUserAPC(process, pid, remoteStr, loadLib, &why);
			success = recordAttempt("QueueUserAPC", attemptOk, why);
		}
	} else {
		std::string why;
		switch (method) {
		case InjectionMethod::CreateRemoteThread:
			success = InjectViaCreateRemoteThread(process, remoteStr, loadLib, dllPath, &why);
			break;
		case InjectionMethod::NtCreateThreadEx:
			success = InjectViaNtCreateThreadEx(process, remoteStr, loadLib, dllPath, &why);
			break;
		case InjectionMethod::ThreadHijack:
			success = InjectViaThreadHijack(process, pid, remoteStr, isWow64, &why);
			break;
		case InjectionMethod::QueueUserAPC:
			keepRemoteString = true;
			success = InjectViaQueueUserAPC(process, pid, remoteStr, loadLib, &why);
			break;
		case InjectionMethod::ImportTable:
			// The remote thread only runs process initialization (imports, then DllMains);
			// the loader's own thread-start hooks may hold it, so it is not awaited and
			// its string stays allocated. The DLL's pipe is the load confirmation.
			keepRemoteString = true;
			if ((success = AddPreloadImport(process, dllPath, restoreImports, &why))) {
				HANDLE thread = ::CreateRemoteThread(process, nullptr, 0,
					(LPTHREAD_START_ROUTINE)loadLib, remoteStr, 0, nullptr);
				if (!thread) why = "CreateRemoteThread failed (error " + std::to_string(GetLastError()) + ")";
				else CloseHandle(thread);
				success = thread != nullptr;
			}
			break;
		default:
			break;
		}
		SetInjectionError(error, why);
	}

	if (!success && method == InjectionMethod::Auto && error) {
		error->clear();
		for (size_t i = 0; i < attemptErrors.size(); ++i) {
			if (i != 0) *error += "; ";
			*error += attemptErrors[i];
		}
	}

	// remoteStr 해제:
	// - APC 방식(직접 지정 또는 Auto 폴백)은 내부에서 자체 관리 (found 시 해제, 아니면 유지)
	// - 그 외 방식은 여기서 해제 (성공/실패 무관, LoadLibrary 동기 완료 후이므로 안전)
	if (!keepRemoteString) {
		FreeRemoteString(process, remoteStr);
	}

	CloseHandle(process);
	return success;
}

LaunchResult Injector::LaunchAndInject(
	const std::string& exePath,
	const std::string& args,
	const std::string& workingDir,
	const std::string& dllPath,
	InjectionMethod method,
	bool runAsInvoker,
	const std::vector<std::string>& env,
	bool restoreImports)
{
	STARTUPINFOA si = {};
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi = {};

	std::string cmdLine = "\"" + exePath + "\"";
	if (!args.empty()) cmdLine += " " + args;

	// CreateProcessA의 lpCommandLine은 수정 가능한 버퍼여야 함 (MSDN 계약)
	std::vector<char> cmdBuf(cmdLine.begin(), cmdLine.end());
	cmdBuf.push_back('\0');

	// env/__COMPAT_LAYER은 프로세스 전역 환경을 임시 변경 -> 동시 launch 시 서로
	// 오염되지 않도록 CreateProcess 완료까지 직렬화(정적 뮤텍스, adapter 프로세스이므로 안전).
	static std::mutex g_launchEnvMutex;
	std::lock_guard<std::mutex> envLock(g_launchEnvMutex);

	// runAsInvoker: UAC manifest에 requireAdministrator가 있는 exe를
	// UAC 프롬프트 없이 현재 권한으로 실행 (__COMPAT_LAYER=RunAsInvoker)
	// 현재 프로세스 환경에 임시로 설정 후 CreateProcess가 상속하게 함
	if (runAsInvoker) {
		SetEnvironmentVariableA("__COMPAT_LAYER", "RunAsInvoker");
		LOG_INFO("RunAsInvoker enabled: bypassing UAC elevation prompt");
	}

	// 사용자 지정 환경변수: CreateProcess가 부모 환경(+덮어쓴 값)을 상속하도록
	// 임시 적용. 자식 생성 직후 원래 값으로 복원해 현재 프로세스 오염 방지.
	std::vector<std::pair<std::string, std::string>> savedEnv;  // 원래 있던 키 (값 복원)
	std::vector<std::string> unsetKeys;                          // 원래 없던 키 (복원 시 삭제)
	std::set<std::string> seenKeys;                              // 중복 키 복원 오류 방지
	for (const auto& kv : env) {
		auto eq = kv.find('=');
		if (eq == std::string::npos || eq == 0) continue;
		std::string key = kv.substr(0, eq);
		std::string val = kv.substr(eq + 1);
		if (seenKeys.insert(key).second) {
			// 이 키를 처음 본 경우에만 원래 값을 저장(중복 키가 있어도 최초 원본으로 복원)
			std::vector<char> prior(32768);
			DWORD n = GetEnvironmentVariableA(key.c_str(), prior.data(), (DWORD)prior.size());
			if (n > 0 && n < prior.size()) savedEnv.emplace_back(key, std::string(prior.data(), n));
			else unsetKeys.push_back(key);
		}
		SetEnvironmentVariableA(key.c_str(), val.c_str());
		LOG_INFO("Launch env override: %s", key.c_str());
	}
	auto restoreEnv = [&]() {
		for (auto& kv : savedEnv) SetEnvironmentVariableA(kv.first.c_str(), kv.second.c_str());
		for (auto& k : unsetKeys) SetEnvironmentVariableA(k.c_str(), nullptr);
	};

	// DETACHED_PROCESS: prevent child from inheriting parent's console.
	// Without this, child's printf/cout goes to parent's stdout pipe,
	// corrupting MCP JSON-RPC transport (and potentially DAP transport).
	// If DAP needs to capture child console output in the future,
	// use STARTF_USESTDHANDLES with dedicated pipes instead of removing this flag.
	if (!CreateProcessA(
		exePath.c_str(),
		cmdBuf.data(),
		nullptr, nullptr, FALSE, CREATE_SUSPENDED | DETACHED_PROCESS,
		nullptr,
		workingDir.empty() ? nullptr : workingDir.c_str(),
		&si, &pi))
	{
		DWORD err = GetLastError();
		// 환경변수 정리 (현재 프로세스 오염 방지)
		if (runAsInvoker) SetEnvironmentVariableA("__COMPAT_LAYER", nullptr);
		restoreEnv();
		LOG_ERROR("CreateProcess failed for '%s': %u", exePath.c_str(), err);
		LaunchResult fail;
		fail.error = "CreateProcess failed (error " + std::to_string(err) + ")";
		if (err == ERROR_FILE_NOT_FOUND)
			fail.error += ": executable not found";
		else if (err == ERROR_PATH_NOT_FOUND)
			fail.error += ": path not found";
		else if (err == ERROR_ACCESS_DENIED)
			fail.error += ": access denied";
		else if (err == ERROR_BAD_EXE_FORMAT)
			fail.error += ": not a valid executable (bad PE format)";
		return fail;
	}

	// 환경변수 정리 (현재 프로세스 오염 방지)
	if (runAsInvoker) SetEnvironmentVariableA("__COMPAT_LAYER", nullptr);
	restoreEnv();

	LOG_INFO("Process created (PID: %u, TID: %u) in suspended state",
		pi.dwProcessId, pi.dwThreadId);

	std::string injectionError;
	if (!dllPath.empty() && !InjectDll(pi.dwProcessId, dllPath, method, &injectionError, restoreImports)) {
		LOG_ERROR("DLL injection failed for '%s', terminating process %u", dllPath.c_str(), pi.dwProcessId);
		TerminateProcess(pi.hProcess, 1);
		CloseHandle(pi.hThread);
		CloseHandle(pi.hProcess);
		LaunchResult fail;
		fail.error = "DLL injection failed: " + dllPath;
		if (!injectionError.empty()) fail.error += " (" + injectionError + ")";
		return fail;
	}

	// 메인 스레드는 항상 suspended 상태로 유지 — configurationDone 이후 resume
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	return { pi.dwProcessId, pi.dwThreadId };
}

// NOTE: 현재 사용되지 않음 (의도된 설계).
// Detach 시 DLL은 타겟 프로세스에 남아있어야 재어태치가 가능하다.
// DLL 내부 PipeServer가 Detach 명령으로 디버깅 상태만 정리하고
// 파이프 서버를 유지하므로, 재연결 시 DLL 재주입이 불필요하다.
// 향후 "완전 분리" 옵션이 필요하면 이 함수를 호출하면 된다.
bool Injector::EjectDll(uint32_t pid, const std::string& dllName) {
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
	if (snapshot == INVALID_HANDLE_VALUE) return false;

	MODULEENTRY32W me = {};
	me.dwSize = sizeof(me);
	HMODULE targetModule = nullptr;

	if (Module32FirstW(snapshot, &me)) {
		do {
			char narrowName[MAX_PATH];
			WideCharToMultiByte(CP_ACP, 0, me.szModule, -1, narrowName, MAX_PATH, nullptr, nullptr);
			if (_stricmp(narrowName, dllName.c_str()) == 0) {
				targetModule = me.hModule;
				break;
			}
		} while (Module32NextW(snapshot, &me));
	}
	CloseHandle(snapshot);

	if (!targetModule) return false;

	HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
		FALSE, pid);
	if (!process) return false;

	FARPROC freeLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
	HANDLE thread = ::CreateRemoteThread(process, nullptr, 0,
		(LPTHREAD_START_ROUTINE)freeLib, targetModule, 0, nullptr);
	if (thread) {
		WaitForSingleObject(thread, 3000);
		CloseHandle(thread);
	}

	CloseHandle(process);
	return thread != nullptr;
}

bool Injector::IsWow64Process(uint32_t pid) {
	HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
	if (!process) return false;

	BOOL isWow64 = FALSE;
	typedef BOOL(WINAPI* IsWow64Process_t)(HANDLE, PBOOL);
	auto fn = (IsWow64Process_t)GetProcAddress(
		GetModuleHandleW(L"kernel32.dll"), "IsWow64Process");
	if (fn) fn(process, &isWow64);

	CloseHandle(process);
	return isWow64 != FALSE;
}

std::string Injector::SelectDllForTarget(uint32_t pid, const std::string& dllDir) {
	namespace fs = std::filesystem;

	if (IsWow64Process(pid)) {
		auto path32 = fs::path(dllDir) / "vcruntime_net32.dll";
		if (fs::exists(path32)) {
			LOG_INFO("Target is 32-bit (WoW64), using 32-bit payload");
			return path32.string();
		}
		LOG_WARN("32-bit DLL not found: %s", path32.string().c_str());
	}

	return (fs::path(dllDir) / "vcruntime_net.dll").string();
}

bool Injector::IsExe32Bit(const std::string& exePath) {
	HANDLE hFile = CreateFileA(exePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
		nullptr, OPEN_EXISTING, 0, nullptr);
	if (hFile == INVALID_HANDLE_VALUE) return false;

	bool is32 = false;
	IMAGE_DOS_HEADER dosHeader;
	DWORD bytesRead;
	if (ReadFile(hFile, &dosHeader, sizeof(dosHeader), &bytesRead, nullptr) &&
		bytesRead == sizeof(dosHeader) && dosHeader.e_magic == IMAGE_DOS_SIGNATURE) {
		if (SetFilePointer(hFile, dosHeader.e_lfanew, nullptr, FILE_BEGIN) != INVALID_SET_FILE_POINTER) {
			DWORD ntSig;
			if (ReadFile(hFile, &ntSig, sizeof(ntSig), &bytesRead, nullptr) &&
				bytesRead == sizeof(ntSig) && ntSig == IMAGE_NT_SIGNATURE) {
				IMAGE_FILE_HEADER fileHeader;
				if (ReadFile(hFile, &fileHeader, sizeof(fileHeader), &bytesRead, nullptr) &&
					bytesRead == sizeof(fileHeader)) {
					is32 = (fileHeader.Machine == IMAGE_FILE_MACHINE_I386);
				}
			}
		}
	}
	CloseHandle(hFile);
	return is32;
}

std::string Injector::SelectDllForExe(const std::string& exePath, const std::string& dllDir) {
	namespace fs = std::filesystem;

	if (IsExe32Bit(exePath)) {
		auto path32 = fs::path(dllDir) / "vcruntime_net32.dll";
		if (fs::exists(path32)) {
			LOG_INFO("Target exe is 32-bit, using 32-bit payload");
			return path32.string();
		}
		LOG_WARN("32-bit DLL not found: %s", path32.string().c_str());
	}

	return (fs::path(dllDir) / "vcruntime_net.dll").string();
}

} // namespace veh
