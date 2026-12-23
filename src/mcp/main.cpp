#include "mcp_server.h"
#include "tools_common.h"
#include "installer.h"
#include "adapter/transport.h"
#include "common/logger.h"
#include <cstdio>
#include <string>
#include <vector>
#include <algorithm>

void PrintUsage() {
	fprintf(stderr,
		"VEH MCP Server - MCP tool server for VEH Debugger\n"
		"\n"
		"Usage:\n"
		"  veh-mcp-server [options]\n"
		"\n"
		"Options:\n"
		"  --install [AGENT]    Install to AI agent config (auto-detect or specify)\n"
		"  --uninstall [AGENT]  Uninstall from AI agent config\n"
		"  --log=FILE           Log to file\n"
		"  --log-level=LEVEL    Log level: debug, info, warn, error (default: info)\n"
		"  --profile=PROFILE    MCP exposure: lite, interactive, capture, analysis, vmguest, full (default: lite)\n"
		"  --help               Show this help\n"
		"\n"
		"Agents: claude-code, claude-desktop, cursor, windsurf, codex, opencode, all\n"
		"\n"
		"Examples:\n"
		"  veh-mcp-server --install              # Install to all detected agents\n"
		"  veh-mcp-server --install claude-code   # Install to Claude Code only\n"
		"  veh-mcp-server --uninstall             # Uninstall from all agents\n"
		"\n"
		"Backends:\n"
        "  veh_attach uses VEH by default, or selects an external backend/agent.\n"
        "  Local VEH: use pid for a running process, or processName for the next start.\n"
        "  attachTimeoutMs defaults to 10000; attachPollIntervalMs defaults to 50.\n"
        "  Existing instances are skipped. For multiple new matches, use pid.\n"
        "  Register names in veh-backends.json beside this executable, or VEH_BACKENDS.\n"
        "  target_scope=guest validates a guest PID/width; vm omits PID for VM control.\n"
        "  Guest MCP launch requires a registered local guest_launch=true backend; DAP stays attach-only.\n"
        "  VM-wide control/paused-vCPU trace: veh_virtual_machine (backend support required).\n"
        "  Tool help: veh_toolbox(operation=describe, tool=veh_attach or veh_launch).\n"
        "  Trace: process basic-block results default to host files plus compact receipts.\n"
        "  output_mode=inline returns JSON up to64KiB, then a file receipt; callers retain/clean files.\n"
        "  events_output=file separately streams ordered events on supported local backends; caps otherwise remain.\n"
        "  Hardware trace: collect_hardware_events=true on supported backends; hardware_kinds selects control_register, msr, io_port.\n"
		"  KD hardware uses independent TraceHW v1 negotiation; ordinary KD uses TraceBB v1/v2.\n"
		"  Trace files: read_events/analyze_events read event_file; KD read_capture reads capture_file, also offline.\n"
		"  Process wire12: lazy decode; max_steps/max_decoded_instructions default to 1000000 each (backend support required).\n"
        "  Trace help: describe veh_trace_basic_blocks for budgets, file receipts, hardware and run_peer_cpus (default false).\n"
        "  Callers: veh_trace_callers defaults to caller counts; mode=detour uses instrumentation.\n"
        "  mode=detailed: hit-time registers/raw stack, thread, filters and limits on supported process backends.\n"
        "  Detailed scope=kernel records a kernel function's entries from every process; status shows support.\n"
        "  Detailed workflow: status/start/stop/read/export; no implicit resume/pause or complete-unwind guarantee.\n"
        "  Memory: veh_trace_memory operation=status/start/read/stop watches ranges for hours on supported backends,\n"
        "  kernel addresses in every process; read shows each accessing instruction while it runs.\n"
        "  Threads: veh_threads defaults to list; action=freeze|thaw|terminate requires explicit threadId (thaw ID0 releases all).\n"
        "  Terminate is forceful, backend-dependent and direct/batch only.\n"
        "  Page watches: veh_set_data_breakpoint(method=page) on local VEH; no DR slots, best_effort coverage.\n"
        "  Use private data pages; remove watches before traces/protection changes. Describe the tool for limits.\n"
        "  Inspect: veh_disassemble(address=...) selects the current stop mode automatically when supported.\n"
        "  Elsewhere process width is the default; threadId or address_bits is an optional override, never both.\n"
        "  Locals: veh_enum_locals(threadId=...) selects the top frame; empty variables is success.\n"
        "  Caller locals: copy veh_stack_trace frame address -> instructionAddress and frameBase together.\n"
        "  Tool details: describe veh_disassemble, veh_stack_trace, veh_enum_locals or veh_resolve_imports.\n"
        "  Scan help: describe veh_value_scan for async disk/undo and push completion (no polling).\n"
        "  Analysis notes: veh_symbolize(analysis={operation:open,directory:<absolute local dir>,create:true}).\n"
        "  Notes auto-save to analysis.json; the last directory is remembered. VEH_ANALYSIS_DIR overrides it.\n"
        "\n"
		"This server communicates via stdin/stdout using MCP (JSON-RPC 2.0).\n"
	);
}

int HandleInstall(const std::string& targetAgent) {
	std::string selfPath = veh::GetSelfPath();
	if (selfPath.empty()) {
		fprintf(stderr, "Error: cannot determine own executable path\n");
		return 1;
	}

	auto agents = veh::DetectAgents();

	fprintf(stderr, "VEH MCP Server Installer\n");
	fprintf(stderr, "Server: %s\n\n", selfPath.c_str());

	bool anyInstalled = false;

	for (auto& agent : agents) {
		// 특정 에이전트 지정 시 필터링
		if (!targetAgent.empty() && targetAgent != "all" && targetAgent != agent.name) {
			continue;
		}

		// "all"이거나 미지정일 때는 전체 설치
		fprintf(stderr, "  %-18s ", agent.displayName.c_str());
		if (!agent.configReadable) {
			fprintf(stderr, "[skipped] Edit JSONC or invalid config manually: %s\n", agent.configPath.c_str());
			if (targetAgent == agent.name) return 1;
			continue;
		}

		if (agent.installed) {
			fprintf(stderr, "[already installed]\n");
			anyInstalled = true;
			continue;
		}

		if (veh::InstallToAgent(agent, selfPath)) {
			fprintf(stderr, "[installed] -> %s\n", agent.configPath.c_str());
			anyInstalled = true;
		} else {
			fprintf(stderr, "[FAILED] -> %s\n", agent.configPath.c_str());
			if (targetAgent == agent.name) return 1;
		}
	}

	if (!anyInstalled && !targetAgent.empty() && targetAgent != "all") {
		fprintf(stderr, "  Unknown agent: %s\n", targetAgent.c_str());
		fprintf(stderr, "  Available: claude-code, claude-desktop, cursor, windsurf, codex, opencode, all\n");
		return 1;
	}

	fprintf(stderr, "\nDone. Restart your AI agent/IDE to activate.\n");
	return 0;
}

int HandleUninstall(const std::string& targetAgent) {
	auto agents = veh::DetectAgents();

	fprintf(stderr, "VEH MCP Server Uninstaller\n\n");

	for (auto& agent : agents) {
		if (!targetAgent.empty() && targetAgent != "all" && targetAgent != agent.name) {
			continue;
		}

		fprintf(stderr, "  %-18s ", agent.displayName.c_str());
		if (!agent.configReadable) {
			fprintf(stderr, "[skipped] Edit JSONC or invalid config manually: %s\n", agent.configPath.c_str());
			if (targetAgent == agent.name) return 1;
			continue;
		}

		if (!agent.installed) {
			fprintf(stderr, "[not installed]\n");
			continue;
		}

		if (veh::UninstallFromAgent(agent)) {
			fprintf(stderr, "[uninstalled]\n");
		} else {
			fprintf(stderr, "[FAILED]\n");
			if (targetAgent == agent.name) return 1;
		}
	}

	fprintf(stderr, "\nDone.\n");
	return 0;
}

int main(int argc, char* argv[]) {
	std::string logFile;
	veh::LogLevel logLevel = veh::LogLevel::Info;
	bool doInstall = false;
	bool doUninstall = false;
	std::string targetAgent;
	std::string toolProfile = "lite";

	for (int i = 1; i < argc; i++) {
		std::string arg = argv[i];

		if (arg == "--install") {
			doInstall = true;
			// 다음 인자가 에이전트 이름인지 확인
			if (i + 1 < argc && argv[i + 1][0] != '-') {
				targetAgent = argv[++i];
			}
		} else if (arg == "--uninstall") {
			doUninstall = true;
			if (i + 1 < argc && argv[i + 1][0] != '-') {
				targetAgent = argv[++i];
			}
		} else if (arg.substr(0, 6) == "--log=") {
			logFile = arg.substr(6);
		} else if (arg.substr(0, 12) == "--log-level=") {
			std::string level = arg.substr(12);
			if (level == "debug")      logLevel = veh::LogLevel::Debug;
			else if (level == "info")  logLevel = veh::LogLevel::Info;
			else if (level == "warn")  logLevel = veh::LogLevel::Warning;
			else if (level == "error") logLevel = veh::LogLevel::Error;
		} else if (arg.substr(0, 10) == "--profile=") {
			toolProfile = arg.substr(10);
			if (!veh::ProfileMask(toolProfile)) {
				fprintf(stderr, "Unknown MCP profile: %s\n", toolProfile.c_str());
				return 1;
			}
		} else if (arg == "--help" || arg == "-h") {
			PrintUsage();
			return 0;
		} else {
			fprintf(stderr, "Unknown option: %s\n", arg.c_str());
			PrintUsage();
			return 1;
		}
	}

	// Install/Uninstall 모드
	if (doInstall) return HandleInstall(targetAgent);
	if (doUninstall) return HandleUninstall(targetAgent);

	// MCP mode: stderr goes to client's pipe. Some clients (e.g. Codex) have no
	// reader timeout -> pipe buffer (~4KB) fills -> server's write() blocks ->
	// stdout stalls -> "Transport closed". Redirect stderr fd itself to NUL.
	freopen("NUL", "w", stderr);

	// 로깅 설정 (Logger uses its own file handle, not stderr)
	veh::Logger::Instance().SetLevel(logLevel);
	if (!logFile.empty()) {
		veh::Logger::Instance().SetFile(logFile);
	}

	LOG_INFO("VEH MCP Server starting");

	// MCP는 줄바꿈 구분 JSON (Content-Length 프레이밍이 아닌 MCP 표준)
	veh::dap::McpStdioTransport transport;
	veh::McpServer server(toolProfile);
	server.SetTransport(&transport);

	server.Run();

	LOG_INFO("VEH MCP Server exiting");
	return 0;
}
