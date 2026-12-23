#pragma once
#include <string>
#include <vector>
#include <map>
#include <optional>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <thread>
#include <memory>
#include "adapter/ipc_transport.h"
#include "adapter/tcp_ipc_transport.h"
#include "adapter/injector.h"
#include "adapter/disassembler.h"
#include "common/ipc_protocol.h"
#include "trace_code_artifact.h"
#include "trace_event_artifact.h"

namespace veh {

// --- Result types (pure C++, no JSON dependency) ---

struct BpResult {
	bool ok = false;
	uint32_t id = 0;
	bool full = false; // the backend has no free breakpoint slot
};

struct HwBpResult {
	bool ok = false;
	uint32_t id = 0;
	uint8_t slot = 0;
	bool full = false; // the backend has no free slot (VEH: DR0-DR3 all used)
};

struct StopEvent {
	bool stopped = false;
	bool timeout = false;
	bool sessionChanged = false;
	std::string reason;   // "breakpoint", "exception", "pause", "step", "exit"
	std::string bpType;   // "software", "hardware", "page", ""
    uint64_t accessedAddress=0;
    uint32_t access=0, pageFlags=0;
    RegisterSet pageRegisters{};
	uint64_t address = 0;
	uint32_t threadId = 0;
	uint32_t breakpointId = 0;
	uint64_t sessionGeneration = 0;
	uint64_t sequence = 0; // local receipt identity; never serialized into IPC
};

struct ContinueResult {
	bool ok = false;
	std::string error; // !ok: exchange failure or backend status
	std::vector<uint32_t> resumedThreadIds;
	std::vector<uint32_t> stillStoppedThreadIds;
};

struct ThreadEntry {
	uint32_t id;
	std::string name;
};

struct StackFrame {
	uint64_t address;
	uint64_t returnAddress;
	uint64_t frameBase;
	uint64_t moduleBase;
	std::string moduleName;
	std::string functionName;
	std::string sourceFile;
	uint32_t line;
};

struct ModuleEntry {
	std::string name;
	std::string path;
	uint64_t baseAddress;
	uint32_t size;
    uint32_t addressBits = 0;
};

struct DisasmInsn {
	uint64_t address;
	std::string bytes;
	std::string mnemonic;
};

struct ShellcodeResult {
	bool ok = false;
	std::string error;
	std::optional<IpcStatus> backendStatus;
	uint32_t exitCode = 0;
	uint64_t allocatedAddress = 0;
	bool crashed = false;
	uint32_t exceptionCode = 0;
	uint64_t exceptionAddress = 0;
};

struct LocalVarEntry {
	std::string name;
	std::string typeName;
	uint64_t address;
	uint32_t size;
	uint32_t flags;
	std::vector<uint8_t> value;
};

struct TraceResult {
	std::string error;
	bool received = false; // the backend answered
	bool ok = false;       // ... with Ok (no calls in the window is still a result)
	uint32_t totalHits = 0;
	uint32_t uniqueCallers = 0;
	struct Caller { uint64_t address; uint32_t hitCount; };
	std::vector<Caller> callers;
};

struct EvalResult {
	bool ok = false;
	std::string value;
	std::string type;
	uint64_t address = 0;       // computed address (for pointer deref)
	std::string tebAddress;     // for segment expressions
	std::string error;
};

// --- Breakpoint tracking (shared by MCP & future batch) ---

struct SwBpInfo {
	uint32_t id;
	uint64_t address;
	std::string condition;
	std::string hitCondition;
	std::string logMessage;
	uint32_t hitCount = 0;
	std::string source;
	uint32_t line = 0;
	std::string functionName;
	bool pending = false;   // deferred: symbol unresolved, retried on module load
};

struct HwBpInfo {
	uint32_t id;
	uint64_t address;
	uint8_t type;
	uint32_t size;
    bool page=false;
	std::string condition;      // 'value != 0', '[0x..]>5' 등. value = 감시 주소의 현재 값
	std::string hitCondition;   // N번째 히트에만 발화 (앞 N-1회 스킵)
	uint32_t hitCount = 0;
};

// --- DebugSession: IPC wrapper with session state ---

class DebugSession {
public:
	DebugSession();
	~DebugSession();

	// --- Lifecycle ---
	// Out-of-process server of the same IPC protocol (see ConnectExternalAgent).
	struct ExternalAgent {
		std::string path;
		std::vector<std::string> args; // appended after --pid/--pipe
		bool guestTarget = false; // guest PIDs/paths never name host objects
        bool vmTarget = false; // VM sessions omit --pid and have no OS target
        bool guestLaunch = false; // registered local backend explicitly opts in
        bool guestLaunchBootstrap = false; // internal: omit PID until owner creates child
        std::optional<RemoteEndpoint> remote; // registered profile only; no inline credentials
	};
	// nullptr agent: inject the VEH DLL. Otherwise start or reuse that agent.
	bool Attach(uint32_t pid, const ExternalAgent* agent = nullptr);

	// What the connected backend reported through GetCapabilities. A peer that
	// predates the command uses legacy assumptions; new commands require explicit reporting.
	struct BackendInfo {
		bool reported = false;
		IpcBackend backend = IpcBackend::VehDll;
		uint32_t flags = kCapStopsThreads;
		uint8_t commands[32] = {};
		std::string name = "veh-dll";
		bool Supports(IpcCommand cmd) const { return !reported || IsCommandSupported(commands, cmd); }
	};
	void QueryBackendInfo();   // after Ready
    bool CompleteBackendAttach(); // after Ready/capabilities, before reporting success
    bool IsGuestTarget() const { return guestTarget_; }
    bool IsVirtualMachineTarget() const { return vmTarget_; }
	uint32_t TargetAddressBits() const { return targetAddressBits_; }
    uint32_t LaunchMainThreadId() const {
        const auto* remote = RemoteWork();
        return remote ? remote->mainThreadId : launchedMainThreadId_;
    }
    bool IsRemoteTarget() const { return ipcTransport_->IsRemote(); }
    const RemoteWorkInfo* RemoteWork() const {
        const auto* tcp = dynamic_cast<const TcpIpcTransport*>(ipcTransport_.get());
        return tcp ? &tcp->Work() : nullptr;
    }
	const BackendInfo& GetBackendInfo() const { return backendInfo_; }
	struct LaunchOptions {
		std::string program;
		std::vector<std::string> args;
		std::vector<std::string> env;   // "KEY=VALUE" 형식, 부모 환경 위에 덮어씀
		bool stopOnEntry = true;
		bool runAsInvoker = false;
		std::string injectionMethod = "auto";
		bool restoreImports = false;    // importTable: DLL이 원래 import 디렉터리를 되돌림
		std::string cwd;                // 작업 디렉토리; 빈 값이면 디버거의 cwd 상속
		const ExternalAgent* agent = nullptr; // out-of-process backend: nothing is injected
	};
	struct LaunchResult {
		bool ok = false;
		uint32_t pid = 0;
		std::string error;
	};
	LaunchResult Launch(const LaunchOptions& opts);
    LaunchResult LaunchGuest(const LaunchOptions& opts);
    void RetainGuestLaunch();
	bool Detach();
    // Explicit local-only retirement after a failed detach; sends no backend command.
    bool AbandonExternalSession(std::string& error);
	// Terminate the target from inside (via DLL). Works even on self-protected targets that
	// deny external OpenProcess(PROCESS_TERMINATE). Tears down the session only once the
	// exit is confirmed; otherwise the session stays attached and error says why.
	bool Terminate(uint32_t exitCode = 0, std::string* error = nullptr);
	bool IsAttached() const { return attached_; }
	uint32_t GetTargetPid() const { return targetPid_; }
	bool IsTargetAlive();
	// Last Attach() failure reason (categorized: suspended / access-denied / injection / pipe).
	const std::string& LastAttachError() const { return lastAttachError_; }
	bool LastDetachBackendConfirmed() const { return lastDetachBackendConfirmed_; }

	// --- Breakpoints ---
	BpResult SetBreakpoint(uint64_t address);
	bool RemoveBreakpoint(uint32_t id);
	// Exact status receipt; unknown/malformed transport results remain unconfirmed.
	std::optional<IpcStatus> RemoveBreakpointStatus(uint32_t id, bool hardware = false,
		std::string* error = nullptr);
	bool RemoveBreakpointByAddress(uint64_t address);
	HwBpResult SetHwBreakpoint(uint64_t address, uint8_t type, uint8_t size);
	bool RemoveHwBreakpoint(uint32_t id);
    BpResult SetPageBreakpoint(uint64_t address,uint32_t size,uint8_t type,std::string& error);

	// Module-load breakpoint: stop when a matching module loads.
	// action: 0 = add pattern, 1 = remove pattern, 2 = clear all.
	bool SetModuleLoadStop(const std::string& name, int action);

	// BP tracking (conditions are MCP/DAP-level, not IPC)
	std::vector<SwBpInfo>& GetSwBreakpoints() { return swBreakpoints_; }
	std::vector<HwBpInfo>& GetHwBreakpoints() { return hwBreakpoints_; }
	std::mutex& GetBpMutex() { return bpMutex_; }

	// --- Execution control ---
	bool Continue(uint32_t threadId = 0, bool passException = false);
	ContinueResult ContinueWithDetails(uint32_t threadId = 0, bool passException = false);
	IpcStatus StepIn(uint32_t threadId); // Ok accepts the request; a stop may interrupt completion
	IpcStatus StepOver(uint32_t threadId);
	IpcStatus StepOut(uint32_t threadId);
	bool Pause(uint32_t threadId, std::string& error); // error: exchange failure or backend status
	uint32_t ResumeMainThread(uint32_t requestedThreadId = 0);

	// Wait for stop event (blocks)
	StopEvent WaitForStop(int timeoutSec = 10, uint64_t expectedGeneration = 0);
	// Consume cached stop event without sending Continue
	std::optional<StopEvent> ConsumeCachedStop();
	std::optional<StopEvent> PeekCachedStop();
	void ConsumeCachedStop(uint64_t sequence);
	bool IsLatestStop(const StopEvent& event);
	// Clear stop state when a new process becomes the active session.
	void ResetStopState();
	uint64_t GetSessionGeneration() const { return sessionGeneration_.load(); }
	// Validate that an event thread still belongs to the active target process.
	bool IsThreadOwnedByTarget(uint32_t threadId) const;

	// --- State queries ---
	std::vector<ThreadEntry> GetThreads(std::string* error = nullptr);
	// List/freeze/thaw; frozen receives the frozen thread ids after the operation
	bool FreezeThread(FreezeOp op, uint32_t threadId, std::vector<uint32_t>& frozen, std::string* error=nullptr);
    bool TerminateThread(uint32_t threadId, std::string& error);
	std::vector<StackFrame> GetStackTrace(uint32_t threadId, uint32_t maxFrames = 20, std::string* error = nullptr);
	std::optional<RegisterSet> GetRegisters(uint32_t threadId); // complete contexts only
	// May be partial (kCapRegisterValidityV1); validMask marks readable fields.
	std::optional<RegisterSet> GetRegisterView(uint32_t threadId, uint64_t& validMask);
	// MXCSR and XMM; none when the backend lacks GetVectorState or the thread cannot be read.
	std::optional<GetVectorStateResponse> GetVectorState(uint32_t threadId);
	bool SetRegister(uint32_t threadId, uint32_t regIndex, uint64_t value, std::string& error);
	bool SetRegisters(uint32_t threadId, const RegisterSet& regs);
	bool IsThreadStopped(uint32_t threadId);
	// A failed or unsupported query is unknown, not a confirmed running state.
	std::optional<bool> QueryThreadStopped(uint32_t threadId, std::string* error = nullptr);
	std::vector<ModuleEntry> GetModules(std::string* error = nullptr);
    bool GetModuleIdentity(uint64_t base, GetModuleIdentityResponse& identity, std::string& error);
	std::string DescribeIpcFailure(const PipeExchangeDiagnostics* diagnostics = nullptr) const;
	std::vector<LocalVarEntry> EnumLocals(uint32_t threadId, uint64_t instrAddr, uint64_t frameBase, std::string* error = nullptr);
	// At most kSymbolizeMaxAddresses; empty on failure
	std::vector<SymbolizeEntry> Symbolize(const std::vector<uint64_t>& addresses);
	// false when the type is unknown or the call failed
	bool DisplayType(const DisplayTypeRequest& request, DisplayTypeResponse& header,
		std::vector<DisplayTypeMember>& members);

	// --- Memory ---
	std::vector<uint8_t> ReadMemory(uint64_t address, uint32_t size);
	// reason: the backend's failure text (kCapFailureReasonV1), empty when none.
	bool WriteMemory(uint64_t address, const uint8_t* data, uint32_t size, std::string* reason = nullptr);
    struct CodePatchResult {
        bool ok = false;
        std::string error;
        std::optional<IpcStatus> backendStatus;
        PatchCodeResponse header{};
        std::vector<uint8_t> original, patched;
    };
    CodePatchResult PatchCode(uint64_t address, const std::vector<uint8_t>& code,
        uint32_t overwriteSize, bool nopFill, uint32_t addressBits);
	uint64_t AllocateMemory(uint32_t size, uint32_t protection, std::string* reason = nullptr);
	bool FreeMemory(uint64_t address, std::string* reason = nullptr);
	struct ProtectMemoryResult {
		bool ok = false;
		uint32_t oldProtection = 0;
		uint32_t errorCode = 0;
		ProtectMemoryMethod method = ProtectMemoryMethod::Api;
		std::string reason;
	};
	ProtectMemoryResult ProtectMemory(uint64_t address, uint64_t size, uint32_t protection,
		ProtectMemoryMethod method);
	ShellcodeResult ExecuteShellcode(const uint8_t* code, uint32_t size, uint32_t timeoutMs);

	struct MemoryMapResult {
		bool ok = false;
		std::vector<MemoryRegionEntry> regions;
		uint64_t nextAddress = 0;  // non-zero when truncated
	};
	MemoryMapResult QueryMemoryMap(uint64_t start, uint64_t end, uint32_t maxRegions, bool includeFree);

	struct MemorySearchResult {
		bool ok = false;
		std::vector<uint64_t> matches;
		uint64_t nextAddress = 0;  // non-zero when truncated
		uint64_t scannedBytes = 0;
		uint32_t regionsScanned = 0;
	};
	// pattern and mask have the same length; mask bits set to 1 are compared
	MemorySearchResult SearchMemory(const SearchMemoryRequest& request,
		const std::vector<uint8_t>& pattern, const std::vector<uint8_t>& mask);

	struct ValueScanResult {
		bool ok = false;
		ValueScanFailure failure = ValueScanFailure::None;
		ValueScanMode mode = ValueScanMode::None;
		ValueScanType valueType = ValueScanType::None;
		uint64_t candidates = 0;
		uint64_t scannedBytes = 0;
		std::vector<ValueScanEntry> entries;
	};
	ValueScanResult ValueScan(const ValueScanRequest& request);
	struct ValueScanResultV2 { bool ok=false; std::string error; ValueScanResponseV2 header{}; std::vector<ValueScanEntry> entries; };
	ValueScanResultV2 ValueScanV2(const ValueScanRequestV2& request);

	// --- Analysis ---
	uint32_t DisassemblyAddressBits(uint64_t address, uint32_t threadId = 0);
	std::vector<DisasmInsn> Disassemble(uint64_t address, uint32_t count, uint32_t addressBits = 0);
	EvalResult Evaluate(const std::string& expression, uint32_t threadId);
	TraceResult TraceCallers(uint64_t address, uint32_t durationMs);

	// Register trace: step internally until register condition met
	struct TraceRegResult {
		std::string error;
		bool ok = false;
		bool found = false;
		uint32_t stepsExecuted = 0;
		uint64_t address = 0;
		uint64_t oldValue = 0;
		uint64_t newValue = 0;
	};
	TraceRegResult TraceRegister(uint32_t threadId, uint32_t regIndex, uint32_t maxSteps,
	                              uint8_t mode, uint64_t compareValue);

	// Memory trace: HW BP to catch writes to an address
	struct TraceMemResult {
		std::string error;
		bool ok = false;
		bool found = false;
		uint32_t threadId = 0;
		uint64_t instructionAddress = 0;
		uint64_t oldValue = 0;
		uint64_t newValue = 0;
	};
	TraceMemResult TraceMemoryWrite(uint64_t address, uint32_t size, uint32_t timeoutMs);
	// Collect mode: every instruction touching the address for durationMs, counted (nothing stops).
	struct TraceCollectResult {
		std::string error;
		bool ok = false;
		uint64_t totalHits = 0;
		uint64_t droppedHits = 0;
		std::vector<TraceMemoryCollectEntry> entries;
	};
	TraceCollectResult TraceMemoryCollect(uint64_t address, uint32_t size, uint32_t durationMs, uint8_t access,
		uint32_t maxEntries);
	// One request of memory_trace_protocol.h. false: `error` says why, with the backend's reason.
	bool MemoryTrace(IpcCommand command, const void* request, uint32_t size, std::vector<uint8_t>& reply, std::string& error);

	// Import resolution: step from thunk until RIP enters a DLL
	struct ImportEntry {
		uint64_t thunkAddress;
		uint64_t targetAddress;
		std::string moduleName;
		std::string functionName;
		bool resolved;
		// Diagnostic info
		uint32_t stepsExecuted = 0;
		uint8_t exceptionsPassed = 0;
		struct TraceEntry { uint64_t address; uint32_t excCode; };
		std::vector<TraceEntry> trace;
	};
	struct ResolveImportsResult {
        bool ok=false;
        std::string error;
        std::vector<ImportEntry> entries;
    };
    ResolveImportsResult ResolveImports(uint32_t threadId, const std::vector<uint64_t>& thunks,
		uint32_t maxStepsPerThunk = 1000, bool followExceptions = false,
		bool systemOnly = false, const std::vector<std::string>& targetModules = {});

	// Trace calls: monitor where call/jmp sites go at runtime
	struct TraceCallEntry {
		uint64_t callSite;
		uint64_t target;
		uint32_t hitCount;
		std::string moduleName;
		std::string functionName;
	};
	struct TraceCallsResult {
		bool ok = false;
		std::string error;
		uint32_t totalHits = 0;
		std::vector<TraceCallEntry> entries;
	};
	TraceCallsResult TraceCalls(const std::vector<uint64_t>& addresses, uint32_t durationMs = 5000,
		bool resolve = false, bool systemOnly = false, uint32_t resolveMaxSteps = 2000);

	struct TraceBasicBlocksResult {
		bool ok = false;
		IpcStatus status = IpcStatus::Error;
		bool controlResponseReceived = false;
		uint32_t controlResponseBytes = 0;
		uint32_t advertisedPayloadBytes = 0;
		uint32_t controlSystemError = ERROR_SUCCESS;
		uint16_t responseHeaderSize = 0;
		uint64_t expectedResponseBytes = 0;
		std::string controlFailure;
		TraceBasicBlocksStartFailure startFailure = TraceBasicBlocksStartFailure::None;
		bool stopped = false;
		bool ipInRange = false;
		bool decodeSucceeded = false;
		uint32_t decodedInstructionCount = 0;
		uint64_t normalizedIp = 0;
		uint64_t normalizedRangeStart = 0;
		uint64_t normalizedRangeEnd = 0;
		bool occurrenceSupported = false;
		TraceOccurrenceWindow occurrenceWindow{};
		uint64_t occurrenceHits = 0;
		bool occurrenceWindowStarted = false;
		bool occurrenceWindowCompleted = false;
		bool functionScopeSupported = false;
		bool stopOnReturn = false;
		bool functionReturned = false;
		uint32_t returnSnapshot = UINT32_MAX;
		uint64_t entryStackPointer = 0;
		uint64_t returnAddress = 0;
		uint64_t externalSteps = 0;
		bool targetWindowSupported = false;
		TraceTargetWindow targetWindow{};
		uint64_t targetOccurrenceHits = 0;
		uint64_t targetTriggerSequence = 0;
		uint64_t targetCaptureStartSequence = 0;
		uint64_t targetCaptureEndSequence = 0;
		bool targetMatched = false;
		uint32_t appliedCollectionFlags = 0;
		bool decodeIncomplete = false;
		uint64_t expandedEventCount = 0;
		TraceBasicBlockStopReason stopReason = TraceBasicBlockStopReason::Completed;
		bool truncated = false;
		uint32_t exceptionsFollowed = 0;
		uint32_t elapsedMs = 0;
		uint64_t stepsExecuted = 0;
		uint64_t finalAddress = 0;
		uint64_t unsupportedMemoryWrites = 0;
		bool memoryWritesTruncated = false;
		uint64_t filteredSteps = 0;
		bool startConditionMet = true;
		uint64_t unsupportedMemoryReads = 0;
		bool memoryReadsTruncated = false;
		bool dependencyIncomplete = false;
		uint32_t threadId = 0;
		bool eventCollectionEnabled = false;
		bool eventsTruncated = false;
		uint64_t eventsDropped = 0;
		uint16_t eventSchemaVersion = 0;
		bool codeCollectionEnabled = false;
		bool codeTruncated = false;
		uint16_t codeSchemaVersion = 0;
		bool memoryEventCollectionEnabled = false;
		bool memoryEventsTruncated = false;
		uint16_t memoryEventSchemaVersion = 0;
		uint64_t memoryEventsDropped = 0;
		bool registerEventCollectionEnabled = false;
		bool registerEventsTruncated = false;
		uint16_t registerEventSchemaVersion = 0;
		uint64_t registerEventsDropped = 0;
		uint32_t finalRegisterDependencies[16]{};
		uint32_t finalFlagsDependencies = 0;
		std::vector<TraceBasicBlockEntry> blocks;
		std::vector<TraceBasicBlockEdgeEntry> edges;
		std::vector<TraceBasicBlockSnapshot> snapshots;
		std::vector<TraceBasicBlockMemoryWriteEntry> memoryWrites;
		std::vector<TraceBasicBlockMemoryReadEntry> memoryReads;
		std::vector<TraceBasicBlockExceptionEntry> exceptionEvents;
		std::vector<TraceBasicBlockEventEntry> events;
		std::vector<TraceBasicBlockMemoryEventEntry> memoryEvents;
		std::vector<TraceBasicBlockRegisterEventEntry> registerEvents;
		std::vector<TraceBasicBlockCodeVersionEntry> codeVersions;
		std::vector<uint8_t> codeBytes;
		TraceCodeArtifactResult codeArtifact;
		TraceEventArtifactResult eventArtifact;
        uint64_t appliedMaxSteps = 0;
		uint64_t decodeCacheBytes = 0;
		uint32_t appliedMaxDecodedInstructions = 0;
        bool hardwareRequested = false;
        hardwaretrace::ResponseV1 hardware{};
	};
	TraceBasicBlocksResult TraceBasicBlocks(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
		uint32_t maxBlocks = 4096, uint32_t maxEdges = 8192, uint64_t maxSteps = 1000000,
		uint32_t timeoutMs = 10000, uint16_t stackBytes = 128, bool followExceptions = true,
		bool collectMemoryWrites = false, uint32_t maxMemoryWrites = 4096,
		bool collectMemoryReads = false, uint32_t maxMemoryReads = 4096,
		bool collectEvents = false, uint32_t maxEvents = 8192,
		bool collectCode = false, uint32_t maxCodeBytes = 262144,
		uint32_t maxCodeVersions = 4096,
		TraceCodeOutputMode codeOutputMode = TraceCodeOutputMode::Inline,
		uint32_t codeChunkBytes = kTraceCodeDefaultChunkBytes,
		const std::string& codeOutputPath = {},
		TraceEventOutputMode eventOutputMode = TraceEventOutputMode::Inline,
		uint64_t maxEventFileBytes = kTraceEventMaxFileBytes,
		const std::string& eventOutputPath = {},
		bool collectMemoryEvents = false, uint32_t maxMemoryEvents = 8192,
		bool collectRegisterEvents = false, uint32_t maxRegisterEvents = 8192,
		const std::vector<TraceDependencySource>& dependencySources = {},
		const TraceCondition& startCondition = {}, const TraceCondition& stopCondition = {},
		const TraceCondition& collectCondition = {},
		const TraceOccurrenceWindow& occurrenceWindow = {},
		bool stopOnReturn = false,
		const TraceTargetWindow& targetWindow = {}, uint32_t collectionFlags = 0,
        uint32_t hardwareKinds = 0, uint32_t maxDecodedInstructions = 0);

	// --- Resolve (PDB) ---
	uint64_t ResolveSourceLine(const std::string& file, uint32_t line);
	uint64_t ResolveFunction(const std::string& name);
    struct SymbolMatches {
        bool ok = false, truncated = false, incomplete = false;
        std::string error;
        std::vector<FindSymbolEntry> matches;
    };
    SymbolMatches FindSymbols(const std::string& name, uint32_t maximum = kFindSymbolsMaxResults, uint64_t moduleBase = 0);

	// --- IPC event handling ---
	using EventCallback = std::function<void(uint32_t eventId, const uint8_t* payload, uint32_t size)>;
	void SetEventCallback(EventCallback cb);

	// Stop event signaling (called from event callback)
	void SignalStop(const std::string& reason, uint64_t addr, uint32_t threadId,
	                uint32_t bpId, const std::string& bpType = "",
                    const PageBreakpointHitEvent* page=nullptr);

	// Process monitor
	void StartProcessMonitor();
	void StopProcessMonitor();

	// Direct access (for advanced use / backward compat)
	IIpcTransport& GetPipeClient() { return *ipcTransport_; }
	HANDLE GetTargetProcess() const { return targetProcess_; }
	IDisassembler* GetDisassembler() { return disassembler_.get(); }

	// Helper
	static bool TryParseRegisterName(const std::string& name);
	static uint64_t ResolveRegisterByName(const std::string& name, const RegisterSet& regs);
	static uint32_t GetRegisterIndex(const std::string& name);

	// Resolve an address expression to a numeric address using cached registers only.
	// Handles: literal (0x1000 / 4096), reg (RAX), reg+off, reg-off, reg+reg, literal+/-literal.
	// Pure -- no IPC / no memory read -- so it is safe to call from the IPC event-callback thread.
	// `regs` may be null (only literal forms then resolve). Returns false if unresolvable.
	static bool ResolveAddrExpr(const std::string& inner, const RegisterSet* regs, uint64_t& out);

private:
	bool ReceiveBackendReply(IpcCommand command, const void* payload, uint32_t size,
		std::vector<uint8_t>& response, const char* operation, std::string& error, int timeoutMs = 3000);
	// The FailureReasonV1 text after a failed reply's legacy prefix; empty when absent or malformed.
	std::string FailureReason(const std::vector<uint8_t>& reply, size_t prefix) const;
	// A bare-status reply (WriteMemory, FreeMemory): true only for an exact Ok.
	bool StatusReply(const std::vector<uint8_t>& reply, std::string* reason) const;
	std::string GetExeDir();
	std::string ResolveDll(const std::string& dir, bool use32);
	std::string GetDllPath(uint32_t pid);
	std::string GetDllPathForExe(const std::string& exePath);

	std::unique_ptr<IIpcTransport> ipcTransport_;
	std::wstring transportPipe_;     // pipe name ipcTransport_ was built for (empty = VEH DLL)
	struct RunningAgent {
		std::string path;
		std::wstring pipe;
		uint32_t processId;
		std::vector<std::string> args;
		bool guestTarget;
        bool vmTarget;
		std::shared_ptr<void> process; // exact CreateProcess handle; never reopen by PID
	};
	std::map<uint32_t, RunningAgent> externalAgents_; // target pid -> agent we started
	BackendInfo backendInfo_;
	void UseTransport(const std::wstring& pipeName, int minimumTimeoutMs = 0);
	bool ConnectExternalAgent(uint32_t pid, const ExternalAgent& agent);
    bool ConnectRemoteWork(uint32_t pid, const ExternalAgent& agent, const LaunchOptions* launch);
    std::string pendingRemoteLaunch_, pendingRemoteRequestId_;
    ULONGLONG pendingRemoteLaunchAt_ = 0;
	void FinishAttach(uint32_t pid);
	std::unique_ptr<IDisassembler> disassembler_ = CreateDisassembler();

	// Session state
	uint32_t targetPid_ = 0;
	HANDLE targetProcess_ = nullptr;
	bool guestTarget_ = false;
    bool vmTarget_ = false;
	bool externalAttachPending_ = false;
	uint32_t targetAddressBits_ = 0;
	std::string lastAttachError_;   // categorized reason for the last Attach() failure
	bool lastDetachBackendConfirmed_ = false;
    bool lastDetachFailed_ = false;
	EventCallback eventCallback_; // replaced only after the previous monitor/listener is stopped
	std::atomic<bool> attached_{false};
	std::atomic<bool> launchedByUs_{false};
	uint32_t launchedMainThreadId_ = 0;
	bool mainThreadResumed_ = false;
    std::wstring pendingGuestLaunch_; // ambiguous creation blocks a fresh nonce/replay

	// Breakpoint tracking
	std::vector<SwBpInfo> swBreakpoints_;
	std::vector<HwBpInfo> hwBreakpoints_;
	std::mutex bpMutex_;

	// Stop event synchronization
	std::mutex stopMutex_;
	std::condition_variable stopCv_;
	bool stopOccurred_ = false;
	StopEvent lastStop_;
	uint64_t stopSeq_ = 0; // stops recorded so far (lastStop_ is the stopSeq_-th)
	std::atomic<uint64_t> sessionGeneration_{0};

	// Process monitor
	std::thread processMonitorThread_;
	HANDLE monitorStopEvent_ = nullptr;
};

} // namespace veh
