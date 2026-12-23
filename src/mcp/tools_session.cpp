#include "mcp_server.h"
#include "tools_common.h"
#include "batch_executor.h"
#include "trace_basic_blocks_tool.h"
#include "assembler.h"
#include "adapter/attach_wait.h"
#include "adapter/disassembler.h"
#include "common/logger.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <optional>
#include <limits>
#include <stdexcept>
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")

namespace veh {

namespace {

static void AddPageStop(json& result,const StopEvent& stop) {
    if(stop.bpType!="page")return;
    result["accessedAddress"]=HexAddr(stop.accessedAddress);
    result["access"]=stop.access==1?"write":stop.access==0?"read":"execute";
    result["coverage"]="best_effort";result["rearmFailed"]=stop.pageFlags!=0;
    result["registersAt"]=stop.pageFlags?"rearm_failure":"before_instruction";
    const auto& r=stop.pageRegisters;
    const uint64_t values[]={r.rax,r.rbx,r.rcx,r.rdx,r.rsi,r.rdi,r.rbp,r.rsp,
        r.r8,r.r9,r.r10,r.r11,r.r12,r.r13,r.r14,r.r15,r.rip,r.rflags};
    const char* names64[]={"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
        "r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags"};
    const char* names32[]={"eax","ebx","ecx","edx","esi","edi","ebp","esp"};
    auto& regs=result["registers"];regs=json::object();
    for(size_t i=0;i<18;++i) {
        if(r.is32bit&&i>=8&&i<16)continue;
        const char* name=r.is32bit?(i<8?names32[i]:i==16?"eip":"eflags"):names64[i];
        regs[name]=HexAddr(r.is32bit?values[i]&UINT32_MAX:values[i]);
    }
}
// Commands a backend may leave out, named after the tools that need them.
struct CommandName {
	IpcCommand cmd;
	const char* name;
};
constexpr CommandName kOptionalCommands[] = {
	{IpcCommand::SetBreakpoint, "breakpoints"}, {IpcCommand::SetHwBreakpoint, "hw_breakpoints"},
	{IpcCommand::SetModuleLoadStop, "module_load_stop"}, {IpcCommand::Continue, "continue"},
	{IpcCommand::StepInto, "step"}, {IpcCommand::Pause, "pause"}, {IpcCommand::FreezeThread, "freeze_thread"},
	{IpcCommand::GetThreads, "threads"}, {IpcCommand::GetStackTrace, "stack_trace"},
	{IpcCommand::GetRegisters, "registers"}, {IpcCommand::SetRegisters, "set_registers"},
	{IpcCommand::GetModules, "modules"}, {IpcCommand::ReadMemory, "read_memory"},
	{IpcCommand::WriteMemory, "write_memory"}, {IpcCommand::ResolveSourceLine, "source_line"},
	{IpcCommand::ResolveFunction, "resolve_function"}, {IpcCommand::EnumLocals, "locals"},
	{IpcCommand::Symbolize, "symbolize"}, {IpcCommand::DisplayType, "display_type"},
	{IpcCommand::TraceCallers, "trace_callers"}, {IpcCommand::QueryCallerCapture, "caller_capture"}, {IpcCommand::AllocateMemory, "allocate_memory"},
	{IpcCommand::ExecuteShellcode, "execute_shellcode"}, {IpcCommand::QueryMemoryMap, "memory_map"},
	{IpcCommand::SearchMemory, "search_memory"}, {IpcCommand::ProtectMemory, "protect_memory"},
	{IpcCommand::ValueScan, "value_scan"}, {IpcCommand::TraceRegister, "trace_register"},
	{IpcCommand::TraceMemory, "trace_memory"}, {IpcCommand::ResolveImport, "resolve_import"},
	{IpcCommand::TraceCalls, "trace_calls"}, {IpcCommand::TraceBasicBlocks, "trace_basic_blocks"},
	{IpcCommand::Terminate, "terminate"}, {IpcCommand::ReadPhysical, "system_inspection"},
    {IpcCommand::ControlVirtualMachine, "virtual_machine_control"}, {IpcCommand::TraceVirtualCpu, "virtual_cpu_trace"},
};
// Commands below the OS. A hypervisor backend serves each by its own scope and
// hardware, so they are named one by one; for any other backend
// "system_inspection" already stands for the whole family.
constexpr CommandName kSystemCommands[] = {
	{IpcCommand::GetProcesses, "processes"}, {IpcCommand::GetSystemModules, "kernel_modules"},
	{IpcCommand::ReadSystemMemory, "system_memory"}, {IpcCommand::TranslateAddress, "translate"},
	{IpcCommand::ResolveAddressSpace, "address_space"}, {IpcCommand::AddHiddenHook, "hidden_hook"},
	{IpcCommand::AddSystemEvent, "events"}, {IpcCommand::ConfigureTransparency, "transparency"},
	{IpcCommand::AccessMsr, "msr"}, {IpcCommand::ExecuteCpuid, "cpuid"}, {IpcCommand::AccessPort, "port_io"},
	{IpcCommand::QueryIdt, "idt"}, {IpcCommand::QueryApic, "apic"}, {IpcCommand::AccessPciConfig, "pci"},
};

// "agent" (path, optional "agent_args") or a "backend" name other than "veh"
// selects an out-of-process agent. Names come from veh-backends.json next to the
// server, or the file named by VEH_BACKENDS:
//   { "<name>": { "path": "agent.exe", "args": ["..."] } }
// Relative paths resolve against that file's folder.
bool ResolveBackend(const json& args, std::optional<DebugSession::ExternalAgent>& out, std::string& error) {
	auto strings = [](const json& j) {
		std::vector<std::string> v;
		if (j.is_array())
			for (const auto& s : j)
				if (s.is_string()) v.push_back(s.get<std::string>());
		return v;
	};
    auto scope = [&](const json& defaults, bool& guest, bool& vm) {
        const json value = args.contains("target_scope") ? args["target_scope"] : defaults.value("target_scope", json("host"));
        if (!value.is_string() || (value != "host" && value != "guest" && value != "vm")) {
            error = "target_scope must be host, guest or vm";
            return false;
        }
        guest = value == "guest";vm = value == "vm";
        return true;
    };
	if (args.contains("agent") && args["agent"].is_string()) {
		out = DebugSession::ExternalAgent{args["agent"].get<std::string>(), strings(args.value("agent_args", json::array()))};
		return scope(json::object(), out->guestTarget, out->vmTarget);
	}
	const std::string name = args.value("backend", "veh");
	if (name == "veh") {
        bool guest = false, vm = false;
        if (!scope(json::object(), guest, vm)) return false;
        if (guest || vm) { error = "guest/vm target_scope requires an external backend"; return false; }
        return true;
    }

	std::filesystem::path file;
	wchar_t env[MAX_PATH] = {};
	if (GetEnvironmentVariableW(L"VEH_BACKENDS", env, MAX_PATH)) {
		file = env;
	} else {
		wchar_t exe[MAX_PATH] = {};
		GetModuleFileNameW(nullptr, exe, MAX_PATH);
		file = std::filesystem::path(exe).parent_path() / "veh-backends.json";
	}
	std::ifstream in(file);
	json table = in ? json::parse(in, nullptr, false) : json();
	if (!table.is_object() || !table.contains(name) || !table[name].is_object() ||
        (!table[name].contains("path") && !table[name].contains("remote"))) {
		error = "Unknown backend '" + name + "' (not in " + file.string() + "). Use \"veh\", register it there, or pass \"agent\".";
		return false;
	}
    if (table[name].contains("remote")) {
        try {
            if (table[name].contains("path") || args.contains("agent_args")) throw std::runtime_error("ambiguous");
            const auto& remote = table[name].at("remote");
            if (remote.contains("token") || remote.contains("password")) throw std::runtime_error("inline credential");
            RemoteEndpoint endpoint;
            endpoint.address = remote.at("address").get<std::string>();
            if (!remote.at("port").is_number_unsigned()) throw std::runtime_error("port");
            const auto port = remote.at("port").get<uint64_t>();
            if (!port || port > 65535) throw std::runtime_error("port");
            endpoint.port = static_cast<uint16_t>(port);
            endpoint.certificateSha256 = remote.at("certificate_sha256").get<std::string>();
            if (endpoint.certificateSha256.size() != 64) throw std::runtime_error("pin");
            auto token = std::filesystem::u8path(remote.at("token_file").get<std::string>());
            if (token.is_relative()) token = file.parent_path() / token;
            endpoint.tokenFile = token.wstring();
            endpoint.backend = remote.value("backend", name);
            if (remote.contains("timeout_ms")) {
                const auto& timeout = remote.at("timeout_ms");
                if (!timeout.is_number_unsigned() || timeout.get<uint64_t>() > 30000) throw std::runtime_error("timeout");
                endpoint.timeoutMs = timeout.get<int>();
            }
            if (remote.contains("heartbeat_ms")) {
                const auto& heartbeat = remote.at("heartbeat_ms");
                if (!heartbeat.is_number_unsigned() || heartbeat.get<uint64_t>() < 100 || heartbeat.get<uint64_t>() > 60000)
                    throw std::runtime_error("heartbeat");
                endpoint.heartbeatMs = heartbeat.get<uint32_t>();
            }
            if (endpoint.backend.empty() || endpoint.timeoutMs < 100 || endpoint.timeoutMs > 30000)
                throw std::runtime_error("selection");
            out = DebugSession::ExternalAgent{};
            out->remote = std::move(endpoint);
            return scope(table[name], out->guestTarget, out->vmTarget);
        } catch (...) { error = "Invalid remote backend profile; use numeric address, TLS pin and private token_file"; return false; }
    }
	std::filesystem::path path = table[name]["path"].get<std::string>();
	if (path.is_relative()) path = file.parent_path() / path;
	out = DebugSession::ExternalAgent{path.string(), strings(table[name].value("args", json::array()))};
    out->guestLaunch = table[name].value("guest_launch", false);
	return scope(table[name], out->guestTarget, out->vmTarget);
}

json BackendSummary(const DebugSession::BackendInfo& info, const RemoteWorkInfo* work = nullptr) {
	json out = {{"name", info.name},
		{"kind", info.backend == IpcBackend::Hypervisor ? "hypervisor" : "veh-dll"},
		{"stopsThreads", (info.flags & kCapStopsThreads) != 0},
		{"hiddenBreakpoints", (info.flags & kCapHiddenBreakpoints) != 0},
		{"noTargetFootprint", (info.flags & kCapNoTargetFootprint) != 0},
		{"targetScope", (info.flags & kCapVirtualMachineTarget) ? "vm" : (info.flags & kCapGuestTarget) ? "guest" : "host"}};
    const bool process = (info.flags & kCapVirtualMachineTarget) == 0;
    const bool runUntil = process && info.reported && info.Supports(IpcCommand::SetBreakpoint) &&
        info.Supports(IpcCommand::RemoveBreakpoint) && info.Supports(IpcCommand::Continue) &&
        info.Supports(IpcCommand::IsThreadStopped) && info.Supports(IpcCommand::GetRegisters);
    const bool valueFreeze = process && info.reported && info.Supports(IpcCommand::ReadMemory) &&
        info.Supports(IpcCommand::WriteMemory);
    out["basicTrace"] = {{"protocol", info.reported && (info.flags & kCapBasicTraceLazy) ? "veh-trace/12" : "legacy"},
        {"lazyDecode", info.reported && (info.flags & kCapBasicTraceLazy) != 0}};
    out["valueScan"]={{"protocol",info.reported&&(info.flags&kCapValueScanV2)?"veh-value-scan/2":"legacy"},
        {"async",info.reported&&(info.flags&kCapValueScanV2)!=0},
        {"undo",info.reported&&(info.flags&kCapValueScanV2)!=0}};
    out["frontendOperations"] = {{"protocol", "veh-session/1"}, {"runUntil", runUntil},
        {"valueFreeze", valueFreeze}, {"stopNotifications", "opt-in"}};
	json missing = json::array();
	for (const auto& c : kOptionalCommands)
		if (!info.Supports(c.cmd)) missing.push_back(c.name);
	if (info.backend == IpcBackend::Hypervisor)
		for (const auto& c : kSystemCommands)
			if (!info.Supports(c.cmd)) missing.push_back(c.name);
    if (work) {
        out["remote"] = {{"work_id", work->id}, {"outcome_unknown", work->outcomeUnknown}};
        missing.push_back("frontend_conditional_breakpoints");
        missing.push_back("target_data_pipe_artifacts");
    }
	if (!missing.empty()) out["unsupported"] = missing;
	return out;
}

} // namespace

json McpServer::ToolAttach(const json& args) {
	if (args.contains("logFile") && args["logFile"].is_string()) {
		std::string lf = args["logFile"].get<std::string>();
		if (!lf.empty()) veh::Logger::Instance().SetFile(lf);
	}
    uint32_t pid=JsonUint32(args,"pid");
    std::optional<DebugSession::ExternalAgent> agent;
    if(std::string error;!ResolveBackend(args,agent,error))return {{"error",error}};
    const bool vm=agent&&agent->vmTarget;
    AttachWait wait;
    std::string waitError;
    if (!wait.Parse(args, "pid", !agent, waitError)) return {{"error", waitError}};
    AttachProcessHandle process(nullptr, &CloseHandle);
    if (!wait.processName.empty()) {
        process = WaitForAttachProcess(wait, waitError);
        if (!process) return {{"error", waitError}};
        pid = GetProcessId(process.get());
    }
    if(vm&&pid)return {{"error","VM attachment has no OS PID; omit pid"}};
    if(!vm&&!pid)return {{"error","pid is required for host/guest attachment"}};
	if (session_.IsAttached() && !(agent && agent->remote)) {
		LOG_INFO("Auto-detaching from previous session (pid=%u) before new attach", session_.GetTargetPid());
		const auto detached = ToolDetach({});
		if (detached.contains("error")) return detached;
	} else if (session_.GetPipeClient().IsConnected() && !(agent && agent->remote)) {
		LOG_WARN("Stale pipe connection detected, cleaning up");
        session_.StopProcessMonitor();
		session_.GetPipeClient().StopHeartbeat();
		session_.GetPipeClient().StopEventListener();
		session_.GetPipeClient().Disconnect();
	}


    if (!session_.IsAttached()) session_.StopProcessMonitor(); // quiesce only an ended session
	if (!session_.Attach(pid, agent ? &*agent : nullptr)) {
		std::string why = session_.LastAttachError();
		if (why.empty()) why = "Attach failed for PID " + std::to_string(pid) + ". Check logs for details.";
		return {{"error", why}};
	}
	ResetSessionEventState();

	// Start event listener + heartbeat + process monitor
    const auto eventGeneration = session_.GetSessionGeneration();
	session_.SetEventCallback([this, eventGeneration](uint32_t eventId, const uint8_t* payload, uint32_t size) {
        if (eventGeneration != session_.GetSessionGeneration()) return;
		OnIpcEvent(eventId, payload, size);
	});
	// VEH 설치 완료(Ready) 대기 (이벤트 리스너 시작 후 -- condvar). attach 직후 BP race 방지.
	if (!session_.GetPipeClient().WaitForReady(3000)) {
		LOG_WARN("No Ready after attach/launch; proceeding (VEH may not be installed yet)");
	}
	session_.QueryBackendInfo();
    if (!session_.CompleteBackendAttach()) {
        const auto error = session_.LastAttachError();
        session_.Detach();
        return {{"error", error.empty() ? "Backend target scope validation failed" : error}};
    }
	session_.StartProcessMonitor();

	json ret={{"success",true},{"message",vm?"Attached to virtual machine":"Attached to process"}};
    if(!vm)ret["pid"]=pid;
	ret["backend"] = BackendSummary(session_.GetBackendInfo(), session_.RemoteWork());
	if (session_.IsGuestTarget()) ret["addressBits"] = session_.TargetAddressBits();
	// Include main module info (saves a veh_modules round-trip)
	auto modules = vm ? std::vector<ModuleEntry>{} : session_.GetModules();
	if (!modules.empty()) {
		char buf[20]; snprintf(buf, sizeof(buf), "0x%llX", modules[0].baseAddress);
		ret["mainModule"] = {{"name", modules[0].name}, {"baseAddress", buf}, {"size", modules[0].size}};
	}
	return ret;
}

json McpServer::ToolLaunch(const json& args) {
	if (args.contains("logFile") && args["logFile"].is_string()) {
		std::string lf = args["logFile"].get<std::string>();
		if (!lf.empty()) veh::Logger::Instance().SetFile(lf);
	}
	std::optional<DebugSession::ExternalAgent> agent;
	if (std::string error; !ResolveBackend(args, agent, error))
		return {{"error", error}};
    if(agent&&agent->vmTarget)
        return {{"error","VM attachment does not create a process. Use veh_attach with target_scope=vm."}};
    if (agent && agent->guestTarget && !agent->guestLaunch)
        return {{"error", "Guest process launch requires a registered local backend with guest_launch=true."}};
    if (agent && agent->guestTarget && (agent->remote || JsonBool(args, "runAsInvoker", false) ||
        args.value("injectionMethod", "auto") != "auto"))
        return {{"error", "Guest launch requires a local backend, runAsInvoker=false and injectionMethod=auto."}};
	if (JsonBool(args, "restoreImports", false) && args.value("injectionMethod", "auto") != "importTable")
		return {{"error", "restoreImports requires injectionMethod=importTable"}};
	if (session_.IsAttached() && !(agent && agent->remote)) {
		LOG_INFO("Auto-detaching from previous session (pid=%u) before new launch", session_.GetTargetPid());
		const auto detached = ToolDetach({});
		if (detached.contains("error")) return detached;
	} else if (session_.GetPipeClient().IsConnected() && !(agent && agent->remote)) {
		LOG_WARN("Stale pipe connection detected, cleaning up");
        session_.StopProcessMonitor();
		session_.GetPipeClient().StopHeartbeat();
		session_.GetPipeClient().StopEventListener();
		session_.GetPipeClient().Disconnect();
	}

	std::string program = args.value("program", "");
	if (program.empty()) return {{"error", "program is required"}};

	DebugSession::LaunchOptions opts;
	opts.program = program;
	if (args.contains("args") && args["args"].is_array()) {
		for (auto& a : args["args"]) {
			if (a.is_string()) opts.args.push_back(a.get<std::string>());
		}
	}
	// env: object {"KEY":"VAL"} 또는 array ["KEY=VAL"] 둘 다 수용
	if (args.contains("env")) {
		const auto& e = args["env"];
		if (e.is_object()) {
			for (auto it = e.begin(); it != e.end(); ++it) {
				std::string v = it.value().is_string() ? it.value().get<std::string>() : it.value().dump();
				opts.env.push_back(it.key() + "=" + v);
			}
		} else if (e.is_array()) {
			for (auto& s : e) {
				if (s.is_string()) opts.env.push_back(s.get<std::string>());
			}
		}
	}
	opts.stopOnEntry = JsonBool(args, "stopOnEntry", true);
	opts.runAsInvoker = JsonBool(args, "runAsInvoker", false);
	opts.injectionMethod = args.value("injectionMethod", "auto");
	opts.restoreImports = JsonBool(args, "restoreImports", false);
	opts.cwd = args.value("cwd", "");
	opts.agent = agent ? &*agent : nullptr;

    if (!session_.IsAttached()) session_.StopProcessMonitor();
	auto result = session_.Launch(opts);
	if (!result.ok) {
		return {{"error", result.error}};
	}
	ResetSessionEventState();

	// Start event listener + heartbeat + process monitor
    const auto eventGeneration = session_.GetSessionGeneration();
	session_.SetEventCallback([this, eventGeneration](uint32_t eventId, const uint8_t* payload, uint32_t size) {
        if (eventGeneration != session_.GetSessionGeneration()) return;
		OnIpcEvent(eventId, payload, size);
	});
	// VEH 설치 완료(Ready) 대기 (이벤트 리스너 시작 후 -- condvar). attach 직후 BP race 방지.
	if (!session_.GetPipeClient().WaitForReady(3000)) {
		LOG_WARN("No Ready after attach/launch; proceeding (VEH may not be installed yet)");
	}
	session_.QueryBackendInfo();
    if (!session_.CompleteBackendAttach()) {
        const auto error = session_.LastAttachError();
        if (agent && agent->guestTarget) session_.RetainGuestLaunch();
        else session_.Terminate();
        return {{"error", error.empty() ? "Backend target scope validation failed" : error}};
    }
	session_.StartProcessMonitor();

	// stopOnEntry=false: VEH 설치 완료(WaitForReady) 이후에야 메인스레드를 재개한다.
	// (Launch 내부에서 재개하면 핸들러 설치 전 조기 실행 레이스가 생김)
	if (!opts.stopOnEntry) {
        if (agent && agent->guestTarget) {
            if (!session_.ContinueWithDetails(session_.LaunchMainThreadId(), false).ok)
                return {{"error", "Guest entry continue unconfirmed; attached session retained"}};
        } else session_.ResumeMainThread();
	}

	json ret = {{"success", true}, {"pid", result.pid}, {"message",
		opts.stopOnEntry ? "Launched and attached (stopped on entry)" : "Launched and attached"}};
	ret["backend"] = BackendSummary(session_.GetBackendInfo(), session_.RemoteWork());
    const auto addressBits = session_.TargetAddressBits();
    if (addressBits == 32 || addressBits == 64) ret["addressBits"] = addressBits;
    if (const auto threadId = session_.LaunchMainThreadId()) ret["mainThreadId"] = threadId;
	auto modules = session_.GetModules();
	if (!modules.empty()) {
		char buf[20]; snprintf(buf, sizeof(buf), "0x%llX", modules[0].baseAddress);
		ret["mainModule"] = {{"name", modules[0].name}, {"baseAddress", buf}, {"size", modules[0].size}};
	}
	return ret;
}

json McpServer::ToolDetach(const json& args) {
    if (args.contains("abandon") && !args["abandon"].is_boolean())
        return {{"error", "abandon must be a boolean"}};
    if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};
    if (args.contains("abandon") && args["abandon"].get<bool>()) {
        const auto generation = std::to_string(session_.GetSessionGeneration());
        if (!args.contains("expected_session_generation") || !args["expected_session_generation"].is_string() ||
            args["expected_session_generation"].get<std::string>() != generation ||
            !args.contains("expected_pid") || !args["expected_pid"].is_number_integer() ||
            args["expected_pid"] != json(session_.GetTargetPid()))
            return {{"error", "Abandon requires matching expected_session_generation (exact string) and expected_pid; query veh_execution state first"}};
        const auto previous = ExecutionSnapshot(0);
        std::string error;
        if (!session_.AbandonExternalSession(error)) return {{"error", error}};
        StopValueFreezes("abandoned");
        ClearRunUntil("abandoned", false);
        operationPid_ = 0;
        return {{"success", true}, {"abandoned", true}, {"backendCleanupConfirmed", false},
            {"previousSession", previous},
            {"message", "Frontend session abandoned without a backend control command; backend cleanup and target execution state are unconfirmed"}};
    }
    StopValueFreezes("scope-ended");

	// Deferred BP 워커는 영속(McpServer 생애). 워커는 session_.IsAttached()를 확인하므로
	// detach 후 죽은 세션에 접근하지 않는다. 여기서 join하지 않는다(재attach 시 재사용).
    if (!session_.Detach()) {
        const auto& error = session_.LastAttachError();
        return {{"error", error.empty() ? "Detach completion could not be confirmed" : error}};
    }
    ClearRunUntil("detached", session_.LastDetachBackendConfirmed());
    operationPid_ = 0;
	if (!session_.LastDetachBackendConfirmed())
		return {{"success", true}, {"message", "Session cleared, but the backend did not confirm its cleanup; the target, or its VM, may still be paused"},
			{"backendCleanupConfirmed", false}};
	return {{"success", true}, {"message", "Detached"}};
}

// One request on a short-lived VM-scope connection, for discovery before any session
// exists (a guest attach needs the PID this finds). The current session is untouched.
bool McpServer::OneShotVmExchange(const std::string& backend, IpcCommand cmd, std::vector<uint8_t>& response, json& error) {
    std::optional<DebugSession::ExternalAgent> agent;
    if (std::string why; !ResolveBackend(json{{"backend", backend}}, agent, why)) { error = {{"error", why}}; return false; }
    if (!agent || !agent->vmTarget) {
        error = {{"error", "backend '" + backend + "' must be registered with target_scope=vm"}}; return false;
    }
    DebugSession probe;
    if (!probe.Attach(0, &*agent)) {
        const auto why = probe.LastAttachError();
        error = {{"error", why.empty() ? "VM backend connection failed" : why}}; return false;
    }
    probe.SetEventCallback({});
    probe.GetPipeClient().WaitForReady(3000);
    probe.QueryBackendInfo();
    bool ok = probe.CompleteBackendAttach();
    if (!ok) error = {{"error", probe.LastAttachError().empty() ? "Backend target scope validation failed" : probe.LastAttachError()}};
    else if (!probe.GetBackendInfo().Supports(cmd)) { ok = false; error = {{"error", "request unsupported by backend"}}; }
    else if (!probe.GetPipeClient().SendAndReceive(cmd, nullptr, 0, response, 10000) || response.size() < sizeof(IpcStatus)) {
        ok = false; error = {{"error", "no response from the backend"}};
    }
    probe.Detach();
    return ok;
}

json McpServer::ToolTerminate(const json& args) {
	if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};

    StopValueFreezes("scope-ended");
	uint32_t pid = session_.GetTargetPid();
	int exitCode = JsonInt(args, "exitCode", 0);
	std::string error;
	if (!session_.Terminate(static_cast<uint32_t>(exitCode), &error)) {
		json result = {{"error", error}};
		// The backend answered or timed out without attesting the exit: the session stays.
		if (session_.IsAttached()) result["attached"] = true;
		return result;
	}
    ClearRunUntil("terminated", false);
    operationPid_ = 0;
	return {{"success", true}, {"pid", pid}, {"message", "Terminated target and detached"}};
}

json McpServer::ToolSetRegister(const json& args) {
	if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};

	uint32_t threadId = JsonUint32(args, "threadId");
	std::string name = args.value("name", "");
	std::string valueStr = args.value("value", "");
	if (threadId == 0) return {{"error", "threadId is required"}};
	if (name.empty()) return {{"error", "name (register name) is required"}};
	if (valueStr.empty()) return {{"error", "value is required"}};

	uint32_t regIndex = DebugSession::GetRegisterIndex(name);
	if (regIndex == UINT32_MAX) {
		return {{"error", "Unknown register: " + name}};
	}

	uint64_t newVal;
	try {
		newVal = std::stoull(valueStr, nullptr, 0);
	} catch (...) {
		return {{"error", "Invalid value: " + valueStr}};
	}

	if (std::string error; !session_.SetRegister(threadId, regIndex, newVal, error)) return {{"error", error}};

	char buf[32];
	snprintf(buf, sizeof(buf), "0x%llX", newVal);
	return {{"success", true}, {"name", name}, {"value", buf}};
}

json McpServer::ToolContinue(const json& args) {
    if (runUntil_.active && JsonBool(args, "wait")) {
        const auto generation = session_.GetSessionGeneration();
        auto event = WaitForSessionStop(std::clamp(JsonInt(args, "timeout", 10), 1, 300), generation);
        SynchronizeOperations();
        DrainExecutionStops();
        if (event.timeout) return {{"timeout", true}, {"runUntilPending", runUntil_.active}};
        if (event.sessionChanged) return {{"error", "Session changed while waiting for run-until"}};
        return {{"stopped", true}, {"reason", event.reason}, {"threadId", event.threadId},
            {"address", HexAddr(event.address)}, {"breakpointId", event.breakpointId}, {"lastRunUntil", lastRunUntil_}};
    }
	if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};


	uint32_t threadId = JsonUint32(args, "threadId");
	bool wait = JsonBool(args, "wait");
	bool passException = JsonBool(args, "pass_exception");
	uint64_t sessionGeneration = session_.GetSessionGeneration();
	int timeoutSec = JsonInt(args, "timeout", 10);
	if (timeoutSec < 1) timeoutSec = 1;
	if (timeoutSec > 300) timeoutSec = 300;

	// Update exception filter
	if (args.contains("ignore_exceptions") && args["ignore_exceptions"].is_array()) {
		std::lock_guard<std::mutex> lock(filterMutex_);
		ignoreExceptionCodes_.clear();
		for (auto& v : args["ignore_exceptions"]) {
			if (v.is_number()) ignoreExceptionCodes_.push_back(v.get<uint32_t>());
			else if (v.is_string()) {
				try { ignoreExceptionCodes_.push_back(static_cast<uint32_t>(std::stoull(v.get<std::string>(), nullptr, 0))); }
				catch (...) {}
			}
		}
	}

	// A stop reported for a thread that runs again (resumed meanwhile by any
	// command) is over: a trace asked right after it would find no stopped thread.
	const auto stillStopped = [this](const StopEvent& ev) {
		return ev.threadId == 0 || ev.reason == "exit" || !session_.IsAttached() ||
			!session_.GetBackendInfo().Supports(IpcCommand::IsThreadStopped) || session_.IsThreadStopped(ev.threadId);
	};

    // A state probe can deliver a newer same-thread stop while checking the
    // cached candidate. Recheck its local identity before returning or resuming.
    if (wait && !passException) {
        while (auto cached = session_.ConsumeCachedStop()) {
            const auto atStop = [this](const StopEvent& ev) {
                if (ev.reason != "breakpoint" || !ev.threadId) return true;
                const auto regs = session_.GetRegisters(ev.threadId);
                if (!regs) return true;
                const uint64_t rip = regs->is32bit ? (regs->rip & 0xFFFFFFFFull) : regs->rip;
                return rip == ev.address;
            };
            if (IsCurrentStopEvent(*cached) && stillStopped(*cached) && atStop(*cached) &&
                session_.IsLatestStop(*cached)) {
                json ret = {
                    {"stopped", true}, {"reason", cached->reason},
                    {"address", (std::ostringstream() << "0x" << std::hex << cached->address).str()},
                    {"threadId", cached->threadId}, {"breakpointId", cached->breakpointId}
                };
                if (!cached->bpType.empty()) ret["breakpointType"] = cached->bpType;
                AddPageStop(ret,*cached);
                return ret;
            }
        }
    }

    auto continueResult = session_.ContinueWithDetails(threadId, passException);
	if (!continueResult.ok) return {{"error", continueResult.error}};
	auto addResumeDetails = [&](json& ret) {
		ret["resumeScope"] = threadId == 0 ? "all" : "single";
		ret["requestedThreadId"] = threadId;
		ret["resumedThreadIds"] = continueResult.resumedThreadIds;
		ret["stillStoppedThreadIds"] = continueResult.stillStoppedThreadIds;
	};

	if (!wait) {
		json ret = {{"success", true}, {"threadId", threadId}};
		addResumeDetails(ret);
		return ret;
	}

	// Wait for a stop from the current process. A stale event is discarded and the
	// remaining timeout is used without issuing a second Continue command.
	auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec);
	StopEvent stopEvent;
	for (;;) {
		auto now = std::chrono::steady_clock::now();
		if (now >= deadline) {
			json ret = {{"timeout", true}, {"message", "No stop event within timeout. Process still running."}};
			addResumeDetails(ret);
			return ret;
		}
		auto remaining = std::chrono::duration_cast<std::chrono::seconds>(deadline - now);
		int remainingSec = static_cast<int>(remaining.count());
		if (remainingSec < 1) remainingSec = 1;
		stopEvent = WaitForSessionStop(remainingSec, sessionGeneration);
		if (stopEvent.timeout) {
			json ret = {{"timeout", true}, {"message", "No stop event within timeout. Process still running."}};
			addResumeDetails(ret);
			return ret;
		}
		if (stopEvent.sessionChanged) {
			return {{"error", "Debug session changed while waiting for a stop event"}};
		}
		if (IsCurrentStopEvent(stopEvent) && stillStopped(stopEvent) &&
				session_.IsLatestStop(stopEvent)) break;
	}

	json ret = {
		{"stopped", true},
		{"reason", stopEvent.reason},
		{"address", (std::ostringstream() << "0x" << std::hex << stopEvent.address).str()},
		{"threadId", stopEvent.threadId},
		{"breakpointId", stopEvent.breakpointId}
	};
	if (!stopEvent.bpType.empty()) ret["breakpointType"] = stopEvent.bpType;
    AddPageStop(ret,stopEvent);
	addResumeDetails(ret);
	return ret;
}

// Why a backend refused to start a step (no StepCompleted event follows).
static std::string StepRefusedMessage(uint32_t threadId, IpcStatus status) {
	const std::string thread = "Thread " + std::to_string(threadId);
	switch (status) {
	case IpcStatus::NotFound: return thread + " is not stopped (not found or already running)";
	case IpcStatus::Unsupported:
		return thread + " is suspended (pause/freeze) without a stop the backend can step from; continue to a breakpoint first";
	default: return thread + ": step refused (status " + std::to_string(static_cast<int>(status)) + ")";
	}
}

void McpServer::NotifyStepStop(const char* reason, uint64_t address, uint32_t threadId, uint32_t breakpointId) {
    const auto generation = session_.GetSessionGeneration();
    const auto cached = session_.PeekCachedStop();
    StopEvent event;
    event.reason = reason; event.address = address; event.threadId = threadId;
    event.breakpointId = breakpointId; event.sessionGeneration = generation;
    if (cached && cached->reason == reason && cached->address == address && cached->threadId == threadId)
        event = *cached;
    json exception = nullptr;
    if (event.reason == "exception") {
        std::lock_guard<std::mutex> lock(exceptionMutex_);
        if (lastException_.threadId == threadId && lastException_.address == address)
            exception = {{"exceptionCode", HexAddr(lastException_.code)}, {"address", HexAddr(address)},
                {"threadId", threadId}, {"description", lastException_.description}};
    }
    {
        std::lock_guard<std::mutex> lock(stepMutex_);
        if (!stepRequestedThread_ || stepSessionGeneration_ != generation ||
            (threadId != stepRequestedThread_ && event.reason != "exit" &&
             !(event.reason == "pause" && threadId == 0))) return;
        stepStop_ = std::move(event); stepException_ = std::move(exception); stepStopReady_ = true;
    }
    stepCv_.notify_all();
}

json McpServer::StepAndWait(uint32_t threadId, IpcCommand command, int timeoutSec) {
    const auto generation = session_.GetSessionGeneration();
    const auto prior = session_.PeekCachedStop();
    {
        std::lock_guard<std::mutex> lock(stepMutex_);
        stepRequestedThread_ = threadId; stepSessionGeneration_ = generation;
        stepStopReady_ = false; stepStop_ = {}; stepException_ = nullptr;
    }
    const auto status = command == IpcCommand::StepInto ? session_.StepIn(threadId) :
        command == IpcCommand::StepOver ? session_.StepOver(threadId) : session_.StepOut(threadId);
    if (status != IpcStatus::Ok) {
        std::lock_guard<std::mutex> lock(stepMutex_);
        stepRequestedThread_ = 0;
        return {{"error", StepRefusedMessage(threadId, status)}};
    }
    if (prior && prior->threadId == threadId) session_.ConsumeCachedStop(prior->sequence);
    std::unique_lock<std::mutex> lock(stepMutex_);
    const bool ready = stepCv_.wait_for(lock, std::chrono::seconds(timeoutSec), [this, generation] {
        return stepStopReady_ || !session_.IsAttached() || !running_ || session_.GetSessionGeneration() != generation;
    });
    const auto stop = stepStop_;
    const auto exception = stepException_;
    const bool received = stepStopReady_;
    stepRequestedThread_ = 0;
    lock.unlock();
    if (session_.GetSessionGeneration() != generation) return {{"error", "Debug session changed during step"}};
    if (!ready) return {{"error", "Step timed out (threadId=" + std::to_string(threadId) + "). No matching stop event received."}};
    if (!received) return {{"error", "Debug session ended during step"}, {"reason", "session-ended"}, {"stepCompleted", false}};
    session_.ConsumeCachedStop(stop.sequence); // preserve any newer or foreign receipt
    const bool completed = stop.reason == "step";
    if (inBreakpointAction_ && !completed) actionStepInterrupted_ = true;
    const bool stopped = stop.reason != "exit" && stop.reason != "thread-exit";
    json result = {{"success", completed}, {"stepCompleted", completed}, {"stopped", stopped},
        {"reason", stop.reason}, {"threadId", stop.threadId}};
    if (stopped) result["instructionPointer"] = HexAddr(stop.address);
    if (stop.breakpointId) result["breakpointId"] = stop.breakpointId;
    if(stop.bpType=="page")result["breakpointType"]="page";
    AddPageStop(result,stop);
    if (!exception.is_null()) result["exception"] = exception;
    return result;
}

json McpServer::ToolStepIn(const json& args) {
    if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};
    const uint32_t threadId = JsonUint32(args, "threadId");
    if (!threadId) return {{"error", "threadId is required"}};
    session_.ResumeMainThread(threadId);
    return StepAndWait(threadId, IpcCommand::StepInto, 5);
}

json McpServer::ToolStepOver(const json& args) {
    if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};
    const uint32_t threadId = JsonUint32(args, "threadId");
    if (!threadId) return {{"error", "threadId is required"}};
    session_.ResumeMainThread(threadId);
    uint64_t nextAddr = 0;
    if (IsCallInstruction(threadId, nextAddr)) {
        auto result = StartRunUntil(nextAddr, threadId);
        if (!result.contains("error")) { result["skippedCall"] = true; result["threadId"] = threadId; }
        return result;
    }
    uint64_t callAfterAddr = 0;
    if (IsNextInstructionCall(threadId, callAfterAddr)) {
        auto result = StartRunUntil(callAfterAddr, threadId);
        if (!result.contains("error")) { result["skippedCall"] = true; result["threadId"] = threadId; }
        return result;
    }
    return StepAndWait(threadId, IpcCommand::StepOver, 5);
}

json McpServer::ToolStepOut(const json& args) {
    if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};
    const uint32_t threadId = JsonUint32(args, "threadId");
    if (!threadId) return {{"error", "threadId is required"}};
    session_.ResumeMainThread(threadId);
    return StepAndWait(threadId, IpcCommand::StepOut, std::clamp(args.value("timeout", 30), 1, 300));
}

json McpServer::ToolPause(const json& args) {
	if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};

	uint32_t threadId = JsonUint32(args, "threadId");
	if (std::string error; !session_.Pause(threadId, error)) return {{"error", error}};
	return {{"success", true}, {"threadId", threadId}};
}

json McpServer::ToolThreads(const json& args) {
    if (!session_.IsAttached()) return {{"error", NotAttachedMessage()}};
    if(args.contains("action")&&!args["action"].is_string())return {{"error","action must be list, freeze, thaw or terminate"}};
    const auto action=args.value("action",std::string("list"));
    if(action!="list"&&action!="freeze"&&action!="thaw"&&action!="terminate")return {{"error","action must be list, freeze, thaw or terminate"}};
    if(args.contains("threadId")&&(!args["threadId"].is_number_integer()||
       (args["threadId"].is_number_unsigned()?args["threadId"].get<uint64_t>()>UINT32_MAX:
        args["threadId"].get<int64_t>()<0||args["threadId"].get<int64_t>()>UINT32_MAX)))
        return {{"error","threadId must be a 32-bit nonnegative integer"}};
    if(action!="list"&&!args.contains("threadId"))
        return {{"error","threadId is required for thread control; use threadId=0 explicitly to thaw all"}};
    const auto thread=args.value("threadId",uint32_t(0));
    if(action=="freeze"||action=="thaw") {
        const bool freeze=action=="freeze";
        if(freeze&&!thread)return {{"error","threadId must be positive to freeze (use veh_pause to stop all threads)"}};
        std::vector<uint32_t> frozen;std::string error;
        const bool ok=session_.FreezeThread(freeze?FreezeOp::Freeze:FreezeOp::Thaw,thread,frozen,&error);
        json result={{"frozenThreads",frozen}};
        if(!ok) {
            result["error"]=!error.empty()?error:freeze
                ?"freeze failed (thread not found or a debugger-internal thread)"
                :"thread is not frozen";
            return result;
        }
        result["success"]=true;return result;
    }
    if(action=="terminate") {
        if(!thread)return {{"error","terminate requires a positive explicit threadId"}};
        if(inBreakpointAction_)return {{"error","Thread termination is unavailable in breakpoint actions; use veh_threads directly or veh_batch"}};
        std::string error;
        if(!session_.TerminateThread(thread,error))return {{"error",error},{"threadId",thread}};
        {
            std::lock_guard<std::mutex> lock(eventMutex_);
            std::queue<uint32_t> resumes;
            while(!pendingAutoContinue_.empty()) {
                auto tid=pendingAutoContinue_.front();pendingAutoContinue_.pop();
                if(tid!=thread)resumes.push(tid);
            }
            pendingAutoContinue_.swap(resumes);
            std::queue<PendingBreakpointAction> actions;
            while(!pendingBreakpointActions_.empty()) {
                auto pending=std::move(pendingBreakpointActions_.front());pendingBreakpointActions_.pop();
                if(pending.threadId!=thread)actions.push(std::move(pending));
            }
            pendingBreakpointActions_.swap(actions);
        }
        return {{"success",true},{"action","terminate"},{"threadId",thread},{"terminated",true}};
    }

	std::string error;
	auto threads = session_.GetThreads(&error);
	if (!error.empty()) return {{"error", error}};
	std::vector<uint32_t> frozen;
    const bool freezeKnown=session_.GetBackendInfo().reported&&session_.GetBackendInfo().Supports(IpcCommand::FreezeThread);
    if(!session_.FreezeThread(FreezeOp::List,0,frozen,&error)&&freezeKnown)
        return {{"error",error.empty()?"Could not query frozen thread state":error}};
	json arr = json::array();
	for (auto& t : threads) {
		json entry = {{"id", t.id}, {"name", t.name}};
		if (std::find(frozen.begin(), frozen.end(), t.id) != frozen.end()) entry["frozen"] = true;
		arr.push_back(std::move(entry));
	}
	return {{"threads", arr}, {"count", threads.size()}};
}


} // namespace veh
