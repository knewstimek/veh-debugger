#include "trace_basic_blocks_tool.h"
#include "trace_output_file.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <iomanip>
#include <map>
#include <sstream>
#include <streambuf>
#include <unordered_map>

namespace veh {

using json = nlohmann::json;

class TraceRegionClassifier {
public:
	explicit TraceRegionClassifier(HANDLE process) : process_(process) {}

	json Describe(uint64_t address, uint64_t stackPointer = 0) {
		const auto* region = Query(address);
		if (!region || region->state != MEM_COMMIT) return json();
		std::string type = "private";
		if (region->type == MEM_IMAGE) type = "image";
		else if (region->type == MEM_MAPPED) type = "mapped";
		if (stackPointer) {
			const auto* stack = Query(stackPointer);
			if (stack && stack->allocationBase == region->allocationBase) type = "stack";
		}
		json value = {{"type", type}, {"base", Hex(region->base)},
			{"size", region->end - region->base}, {"protection", Protection(region->protect)}};
		if (region->protect & PAGE_GUARD) value["guard"] = true;
		return value;
	}

private:
	struct Region {
		uint64_t base = 0;
		uint64_t end = 0;
		uint64_t allocationBase = 0;
		DWORD state = 0;
		DWORD type = 0;
		DWORD protect = 0;
	};

	static std::string Hex(uint64_t value) {
		char buffer[24]; snprintf(buffer, sizeof(buffer), "0x%llX", value);
		return buffer;
	}

	static std::string Protection(DWORD protect) {
		DWORD base = protect & 0xFF;
		switch (base) {
		case PAGE_NOACCESS: return "none";
		case PAGE_READONLY: return "r";
		case PAGE_READWRITE: return "rw";
		case PAGE_WRITECOPY: return "rw-copy";
		case PAGE_EXECUTE: return "x";
		case PAGE_EXECUTE_READ: return "rx";
		case PAGE_EXECUTE_READWRITE: return "rwx";
		case PAGE_EXECUTE_WRITECOPY: return "rwx-copy";
		default: return "unknown";
		}
	}

	const Region* Query(uint64_t address) {
		if (!process_ || !address) return nullptr;
		auto upper = regions_.upper_bound(address);
		if (upper != regions_.begin()) {
			auto cached = std::prev(upper);
			if (address >= cached->second.base && address < cached->second.end)
				return &cached->second;
		}
		MEMORY_BASIC_INFORMATION mbi{};
		if (!VirtualQueryEx(process_, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
				&mbi, sizeof(mbi))) return nullptr;
		Region region;
		region.base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
		region.end = region.base + mbi.RegionSize;
		region.allocationBase = reinterpret_cast<uint64_t>(mbi.AllocationBase);
		region.state = mbi.State;
		region.type = mbi.Type;
		region.protect = mbi.Protect;
		auto inserted = regions_.insert_or_assign(region.base, region);
		return &inserted.first->second;
	}

	HANDLE process_ = nullptr;
	std::map<uint64_t, Region> regions_;
};

static int TraceJsonInt(const json& args, const char* key, int defaultValue) {
	if (!args.contains(key)) return defaultValue;
	const auto& value = args[key];
	if (value.is_number()) return value.get<int>();
	if (value.is_string()) {
		try { return std::stoi(value.get<std::string>(), nullptr, 0); }
		catch (...) {}
	}
	return defaultValue;
}

static uint32_t TraceJsonUint32(const json& args, const char* key, uint32_t defaultValue = 0) {
	if (!args.contains(key)) return defaultValue;
	const auto& value = args[key];
	if (value.is_number_unsigned()) return value.get<uint32_t>();
	if (value.is_number_integer()) {
		auto number = value.get<int64_t>();
		return number >= 0 && number <= UINT32_MAX ? static_cast<uint32_t>(number) : defaultValue;
	}
	if (value.is_string()) {
		const auto& text = value.get_ref<const std::string&>();
		if (text.empty() || text.front() == '-') return defaultValue;
		try {
			size_t consumed = 0;
			auto number = std::stoull(text, &consumed, 0);
			if (consumed == text.size() && number <= UINT32_MAX) return static_cast<uint32_t>(number);
		} catch (...) {}
	}
	return defaultValue;
}

static bool TraceJsonUint64(const json& args, const char* key, uint64_t& result) {
	if (!args.contains(key)) return false;
	const auto& value = args[key];
	if (value.is_number_unsigned()) { result = value.get<uint64_t>(); return true; }
	if (value.is_number_integer()) {
		auto number = value.get<int64_t>();
		if (number >= 0) { result = static_cast<uint64_t>(number); return true; }
		return false;
	}
	if (value.is_string()) {
		const auto& text = value.get_ref<const std::string&>();
		if (text.empty() || text.front() == '-') return false;
		try {
			size_t consumed = 0;
			auto number = std::stoull(text, &consumed, 0);
			if (consumed == text.size()) { result = number; return true; }
		} catch (...) {}
	}
	return false;
}

static bool TraceJsonBool(const json& args, const char* key, bool defaultValue) {
	if (!args.contains(key)) return defaultValue;
	const auto& value = args[key];
	if (value.is_boolean()) return value.get<bool>();
	if (value.is_string()) {
		const auto text = value.get<std::string>();
		return text == "true" || text == "1";
	}
	if (value.is_number_integer()) return value.get<int>() != 0;
	if (value.is_number()) return value.get<double>() != 0.0;
	return defaultValue;
}

static std::string TraceTrim(std::string value) {
	auto space = [](unsigned char c) { return std::isspace(c) != 0; };
	value.erase(value.begin(), std::find_if(value.begin(), value.end(), [&](char c) { return !space(c); }));
	value.erase(std::find_if(value.rbegin(), value.rend(), [&](char c) { return !space(c); }).base(), value.end());
	return value;
}

static bool TraceRegisterIndex(std::string name, uint8_t& index) {
	std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return char(std::tolower(c)); });
	static const std::pair<const char*, uint8_t> names[] = {
		{"rax",0},{"eax",0},{"rbx",1},{"ebx",1},{"rcx",2},{"ecx",2},{"rdx",3},{"edx",3},
		{"rsi",4},{"esi",4},{"rdi",5},{"edi",5},{"rbp",6},{"ebp",6},{"rsp",7},{"esp",7},
		{"r8",8},{"r9",9},{"r10",10},{"r11",11},{"r12",12},{"r13",13},{"r14",14},{"r15",15},
		{"rip",16},{"eip",16},{"eflags",17}
	};
	for (const auto& item : names) if (name == item.first) { index = item.second; return true; }
	return false;
}

static bool ParseTraceConditionOperand(std::string text, TraceConditionOperand& operand) {
	text = TraceTrim(text);
	std::string lower = text;
	std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return char(std::tolower(c)); });
	uint8_t memorySize = static_cast<uint8_t>(sizeof(void*));
	for (const auto& prefix : {std::pair<const char*, uint8_t>{"byte ",1}, {"word ",2},
			{"dword ",4}, {"qword ",8}}) {
		if (lower.rfind(prefix.first, 0) == 0) {
			memorySize = prefix.second;
			text = TraceTrim(text.substr(strlen(prefix.first)));
			lower = TraceTrim(lower.substr(strlen(prefix.first)));
			break;
		}
	}
	if (text.size() >= 3 && text.front() == '[' && text.back() == ']') {
		std::string inner = TraceTrim(text.substr(1, text.size() - 2));
		size_t split = inner.find_first_of("+-", 1);
		std::string registerName = TraceTrim(inner.substr(0, split));
		uint8_t reg = 0;
		if (!TraceRegisterIndex(registerName, reg) || reg >= 16) return false;
		int64_t offset = 0;
		if (split != std::string::npos) {
			try {
				auto magnitude = std::stoull(TraceTrim(inner.substr(split + 1)), nullptr, 0);
				if (magnitude > static_cast<uint64_t>(INT64_MAX)) return false;
				offset = inner[split] == '-' ? -static_cast<int64_t>(magnitude) : static_cast<int64_t>(magnitude);
			} catch (...) { return false; }
		}
		operand.kind = TraceConditionOperandKind::MemoryAtRegister;
		operand.registerIndex = reg;
		operand.offset = offset;
		operand.size = memorySize;
		return true;
	}
	uint8_t reg = 0;
	if (TraceRegisterIndex(text, reg)) {
		operand.kind = TraceConditionOperandKind::Register;
		operand.registerIndex = reg;
		return true;
	}
	try {
		size_t consumed = 0;
		uint64_t value = std::stoull(text, &consumed, 0);
		if (consumed != text.size()) return false;
		operand.kind = TraceConditionOperandKind::Immediate;
		operand.immediate = value;
		return true;
	} catch (...) { return false; }
}

static bool ParseTraceCondition(const json& args, const char* key, TraceCondition& result,
		std::string& error) {
	if (!args.contains(key)) return true;
	if (!args[key].is_string()) { error = std::string(key) + " must be a string"; return false; }
	std::string expression = TraceTrim(args[key].get<std::string>());
	if (expression.empty()) return true;
	bool hasOr = expression.find("||") != std::string::npos;
	bool hasAnd = expression.find("&&") != std::string::npos;
	if (hasOr && hasAnd) { error = std::string(key) + " cannot mix && and ||"; return false; }
	std::string delimiter = hasOr ? "||" : (hasAnd ? "&&" : "");
	result.matchAny = hasOr ? 1 : 0;
	size_t cursor = 0;
	while (cursor <= expression.size()) {
		size_t next = delimiter.empty() ? std::string::npos : expression.find(delimiter, cursor);
		std::string clauseText = TraceTrim(expression.substr(cursor,
			next == std::string::npos ? std::string::npos : next - cursor));
		if (result.clauseCount >= kTraceConditionMaxClauses) {
			error = std::string(key) + " supports at most 4 clauses"; return false;
		}
		const std::pair<const char*, TraceConditionComparison> operators[] = {
			{"==",TraceConditionComparison::Equal},{"!=",TraceConditionComparison::NotEqual},
			{"<=",TraceConditionComparison::LessEqual},{">=",TraceConditionComparison::GreaterEqual},
			{"<",TraceConditionComparison::Less},{">",TraceConditionComparison::Greater}
		};
		size_t operatorAt = std::string::npos;
		const char* operatorText = nullptr;
		TraceConditionComparison comparison{};
		for (const auto& candidate : operators) {
			operatorAt = clauseText.find(candidate.first);
			if (operatorAt != std::string::npos) { operatorText = candidate.first; comparison = candidate.second; break; }
		}
		if (!operatorText) { error = std::string("invalid ") + key + " clause: " + clauseText; return false; }
		auto& clause = result.clauses[result.clauseCount];
		if (!ParseTraceConditionOperand(clauseText.substr(0, operatorAt), clause.lhs) ||
			!ParseTraceConditionOperand(clauseText.substr(operatorAt + strlen(operatorText)), clause.rhs)) {
			error = std::string("invalid operand in ") + key + ": " + clauseText; return false;
		}
		clause.comparison = comparison;
		result.clauseCount++;
		if (next == std::string::npos) break;
		cursor = next + delimiter.size();
	}
	return result.clauseCount != 0;
}

// Measure serialized replies without constructing a second unbounded string.
// Large traces remain artifacts; only the bounded receipt enters MCP text.
static bool TraceReplyNeedsArtifact(const json& value) {
    class Counter final : public std::streambuf {
    public:
        size_t bytes = 0;
        std::streamsize xsputn(const char*, std::streamsize n) override {
            bytes = (std::min)(size_t{65537}, bytes + static_cast<size_t>(n)); return n;
        }
        int_type overflow(int_type ch) override {
            if (!traits_type::eq_int_type(ch, traits_type::eof()))
                bytes = (std::min)(size_t{65537}, bytes + 1);
            return traits_type::not_eof(ch);
        }
    } counter;
    std::ostream measure(&counter); measure << value;
    return counter.bytes > 65536;
}

json ExecuteTraceBasicBlocksTool(DebugSession& session, const json& args,
	const TraceAddressResolver& resolveAddress, const json& artifactMetadata) {
if (args.value("execution_context", "process") != "process" || args.value("operation", "capture") != "capture")
	return {{"error", "Process trace requires process/capture context"}};
    if (args.contains("run_peer_cpus"))
        return {{"error", "run_peer_cpus is supported only for KD capture"}, {"code", "unsupported_policy"}};
    if (args.contains("collect_hardware_events") && !args["collect_hardware_events"].is_boolean())
        return {{"error", "collect_hardware_events must be a boolean"}};
    const bool hardware = args.value("collect_hardware_events", false);
    uint32_t hardwareKinds = hardware ? hardwaretrace::kKinds : 0;
    if (args.contains("hardware_kinds")) {
        if (!hardware) return {{"error", "hardware_kinds requires collect_hardware_events=true"}};
        const auto& kinds = args["hardware_kinds"];
        if (!kinds.is_array() || kinds.empty() || kinds.size() > 3)
            return {{"error", "hardware_kinds must be a non-empty array of unique kinds"}};
        hardwareKinds = 0;
        for (const auto& kind : kinds) {
            if (!kind.is_string()) return {{"error", "hardware_kinds entries must be strings"}};
            uint32_t bit = kind == "control_register" ? hardwaretrace::kControl :
                kind == "msr" ? hardwaretrace::kMsr : kind == "io_port" ? hardwaretrace::kPort : 0;
            if (!bit || (hardwareKinds & bit))
                return {{"error", "hardware_kinds contains an unknown or duplicate kind"}};
            hardwareKinds |= bit;
        }
    }
    if (hardware) {
        for (const char* key : {"events_output_path", "output_file", "code_output_path"})
            if (args.contains(key) && (!args[key].is_string() ||
                args[key].get_ref<const std::string&>().size() > 1024))
                return {{"error", std::string(key) + " must be a path of at most 1024 UTF-8 bytes for hardware trace"}};
        for (const char* key : {"collect_snapshots", "compress_paths"})
            if (args.contains(key) && !args[key].is_boolean())
                return {{"error", std::string(key) + " must be a boolean"}};
        if (!args.value("collect_snapshots", true) || args.value("compress_paths", false))
            return {{"error", "hardware trace requires collect_snapshots=true and compress_paths=false"}};
        if (args.contains("events_output") && args["events_output"] != "file")
            return {{"error", "hardware trace requires events_output=file"}};
        if (args.contains("output_mode") && args["output_mode"] != "file")
            return {{"error", "hardware trace requires output_mode=file for bounded summaries"}};
    }
    if (session.IsRemoteTarget() && (hardware || args.value("code_output", "") == "file" || args.value("events_output", "") == "file"))
        return {{"error", "Target-side file data pipes are not supported remotely; use inline collection or output_file"}};
	uint32_t threadId = TraceJsonUint32(args, "threadId");
	if (!threadId) return {{"error", "threadId is required"}};

	auto parseAddressValue = [&](const json& item, uint64_t& value) -> bool {
		if (item.is_string()) return resolveAddress(item.get<std::string>(), value);
		if (item.is_number_unsigned() || item.is_number_integer()) {
			value = item.get<uint64_t>();
			return true;
		}
		return false;
	};
	auto parseAddress = [&](const char* name, uint64_t& value) -> bool {
		return args.contains(name) && parseAddressValue(args[name], value);
	};
	uint64_t start = 0, end = 0;
	if (!parseAddress("start", start) || !parseAddress("end", end) || start >= end)
		return {{"error", "start and end are required and must define a non-empty address range"}};
	// Range/step extensions are capability-checked by DebugSession before effects.

	int maxBlocks = TraceJsonInt(args, "max_blocks", 4096);
	int maxEdges = TraceJsonInt(args, "max_edges", 8192);
	uint64_t maxSteps = 1000000;
	if (args.contains("max_steps") && (!TraceJsonUint64(args, "max_steps", maxSteps) ||
		!maxSteps || maxSteps > kTraceMaxSteps64))
		return {{"error", "max_steps must be 1-18446744073709551614 (use a string for exact large values)"}};
	uint64_t decodeLimit = 0;
	if (args.contains("max_decoded_instructions") &&
		(!TraceJsonUint64(args, "max_decoded_instructions", decodeLimit) || !decodeLimit || decodeLimit >= UINT32_MAX))
		return {{"error", "max_decoded_instructions must be 1-4294967294"}};
	int timeoutMs = TraceJsonInt(args, "timeout_ms", 10000);
	int stackBytes = TraceJsonInt(args, "stack_bytes", 128);
	bool stopOnReturn = TraceJsonBool(args, "stop_on_return", false);
	bool collectMemoryWrites = TraceJsonBool(args, "collect_memory_writes", false);
	int maxMemoryWrites = TraceJsonInt(args, "max_memory_writes", 4096);
	bool collectMemoryReads = TraceJsonBool(args, "collect_memory_reads", false);
	int maxMemoryReads = TraceJsonInt(args, "max_memory_reads", 4096);
	bool collectEvents = hardware || TraceJsonBool(args, "collect_events", false);
	bool collectSnapshots = TraceJsonBool(args, "collect_snapshots", true);
	bool compressPaths = TraceJsonBool(args, "compress_paths", false);
	int maxEvents = TraceJsonInt(args, "max_events", 8192);
	bool collectCode = TraceJsonBool(args, "collect_code", false);
	std::string codeOutput = args.value("code_output", "inline");
	std::transform(codeOutput.begin(), codeOutput.end(), codeOutput.begin(),
		[](unsigned char value) { return static_cast<char>(std::tolower(value)); });
	if (codeOutput != "inline" && codeOutput != "file")
		return {{"error", "code_output must be inline or file"}};
	const bool fileCodeOutput = codeOutput == "file";
	if (fileCodeOutput && !collectCode)
		return {{"error", "code_output=file requires collect_code=true"}};
	std::string codeOutputPath = args.value("code_output_path", "");
	if (!fileCodeOutput && !codeOutputPath.empty())
		return {{"error", "code_output_path requires code_output=file"}};
	if (args.contains("events_output") && !args["events_output"].is_string())
		return {{"error", "events_output must be a string"}};
	if (args.contains("events_output_path") && !args["events_output_path"].is_string())
		return {{"error", "events_output_path must be a string"}};
	const bool largeOrderedCapture = maxSteps > 256 && (collectEvents || collectCode ||
        TraceJsonBool(args, "collect_memory_events", false) || TraceJsonBool(args, "collect_register_events", false));
    std::string eventsOutput = args.value("events_output", (hardware ||
        (largeOrderedCapture && !args.contains("target_window") && !session.IsRemoteTarget())) ? "file" : "inline");
	std::transform(eventsOutput.begin(), eventsOutput.end(), eventsOutput.begin(),
		[](unsigned char value) { return static_cast<char>(std::tolower(value)); });
	if (eventsOutput != "inline" && eventsOutput != "file")
		return {{"error", "events_output must be inline or file"}};
	const bool fileEventOutput = eventsOutput == "file";
    if (fileEventOutput && session.IsRemoteTarget())
        return {{"error", "Target-side file data pipes are not supported remotely; use inline collection or output_file"}};
	const bool anyOrderedEvents = collectEvents || collectCode ||
		TraceJsonBool(args, "collect_memory_events", false) ||
		TraceJsonBool(args, "collect_register_events", false);
	if (fileEventOutput && !anyOrderedEvents)
		return {{"error", "events_output=file requires an ordered event collector"}};
	std::string eventOutputPath = args.value("events_output_path", "");
	if (!fileEventOutput && !eventOutputPath.empty())
		return {{"error", "events_output_path requires events_output=file"}};
	uint64_t maxEventFileBytes = kTraceEventMaxFileBytes;
	if (args.contains("max_event_file_bytes") &&
		!TraceJsonUint64(args, "max_event_file_bytes", maxEventFileBytes))
		return {{"error", "max_event_file_bytes must be an unsigned integer"}};
	if (fileEventOutput && (maxEventFileBytes < sizeof(TraceEventArtifactHeader) ||
		maxEventFileBytes > kTraceEventMaxFileBytes))
		return {{"error", "max_event_file_bytes must be 88-4294967296 for events_output=file"}};
	if (!fileEventOutput && args.contains("max_event_file_bytes"))
		return {{"error", "max_event_file_bytes requires events_output=file"}};
	if (args.contains("output_file") && !args["output_file"].is_string())
		return {{"error", "output_file must be a string"}};
	if (args.contains("output_format") && !args["output_format"].is_string())
		return {{"error", "output_format must be a string"}};
	if (args.contains("output_mode") && !args["output_mode"].is_string())
		return {{"error", "output_mode must be a string"}};
	std::string outputMode = args.value("output_mode", "file");
	std::transform(outputMode.begin(), outputMode.end(), outputMode.begin(),
		[](unsigned char value) { return static_cast<char>(std::tolower(value)); });
	if (outputMode != "file" && outputMode != "inline")
		return {{"error", "output_mode must be file or inline"}};
	std::string outputFile = args.value("output_file", "");
	if (outputMode == "inline" && !outputFile.empty())
		return {{"error", "output_file requires output_mode=file"}};
	std::string outputFormat = args.value("output_format", "json");
	std::transform(outputFormat.begin(), outputFormat.end(), outputFormat.begin(),
		[](unsigned char value) { return static_cast<char>(std::tolower(value)); });
	if (outputMode == "inline" && args.contains("output_format"))
		return {{"error", "output_format requires output_mode=file"}};
	if (outputFormat != "json" && outputFormat != "jsonl")
		return {{"error", "output_format must be json or jsonl"}};
	if (!outputFile.empty()) {
		std::string outputError = ValidateTraceOutputFile(outputFile, outputFormat);
		if (!outputError.empty()) return {{"error", outputError}};
	}
	int maxCodeBytes = TraceJsonInt(args, "max_code_bytes", 262144);
	int maxCodeVersions = TraceJsonInt(args, "max_code_versions", 4096);
	int codeChunkBytes = TraceJsonInt(args, "code_chunk_bytes", kTraceCodeDefaultChunkBytes);
	bool collectMemoryEvents = TraceJsonBool(args, "collect_memory_events", false);
	int maxMemoryEvents = TraceJsonInt(args, "max_memory_events", 8192);
	bool collectRegisterEvents = TraceJsonBool(args, "collect_register_events", false);
	int maxRegisterEvents = TraceJsonInt(args, "max_register_events", 8192);
	if (maxBlocks < 1 || maxBlocks > 16384) return {{"error", "max_blocks must be 1-16384"}};
	if (maxEdges < 1 || maxEdges > 32768) return {{"error", "max_edges must be 1-32768"}};
	if (hardware && maxSteps > 5000000) return {{"error", "hardware max_steps must be 1-5000000"}};
	const bool longGuestFile = session.IsGuestTarget() && fileEventOutput && !session.IsRemoteTarget();
        const bool lazyDecode = !hardware && session.GetBackendInfo().reported &&
		(session.GetBackendInfo().flags & kCapBasicTraceLazy);
        const int maxTimeoutMs = lazyDecode ? static_cast<int>(kTraceMaxTimeoutMs) : (hardware || longGuestFile) ? 1800000 : 60000;
        if (timeoutMs < 100 || timeoutMs > maxTimeoutMs)
            return {{"error", "timeout_ms must be 100-" + std::to_string(maxTimeoutMs)}};
	if (stackBytes < 0 || stackBytes > static_cast<int>(kTraceBasicBlockMaxStackBytes))
		return {{"error", "stack_bytes must be 0-256"}};
	if (maxMemoryWrites < 1 || maxMemoryWrites > 16384)
		return {{"error", "max_memory_writes must be 1-16384"}};
	if (maxMemoryReads < 1 || maxMemoryReads > 16384)
		return {{"error", "max_memory_reads must be 1-16384"}};
	if (maxEvents < 1 || (!fileEventOutput && maxEvents > 32768))
		return {{"error", fileEventOutput ? "max_events must be positive" : "max_events must be 1-32768"}};
	const uint32_t maxAllowedCodeBytes = fileCodeOutput ?
		kTraceBasicBlockMaxFileCodeBytes : kTraceBasicBlockMaxCodeBytes;
	if (maxCodeBytes < 1 || static_cast<uint32_t>(maxCodeBytes) > maxAllowedCodeBytes)
		return {{"error", fileCodeOutput ?
			"max_code_bytes must be 1-419430400 for code_output=file" :
			"max_code_bytes must be 1-16777216 for code_output=inline"}};
	if (maxCodeVersions < 1 || maxCodeVersions > 16384)
		return {{"error", "max_code_versions must be 1-16384"}};
	if (fileCodeOutput && (codeChunkBytes < static_cast<int>(kTraceCodeMinChunkBytes) ||
		codeChunkBytes > static_cast<int>(kTraceCodeMaxChunkBytes) ||
		codeChunkBytes % static_cast<int>(kTraceCodeChunkAlignment) != 0))
		return {{"error", "code_chunk_bytes must be 262144-8388608 and a multiple of 65536"}};
	if (!fileCodeOutput && args.contains("code_chunk_bytes"))
		return {{"error", "code_chunk_bytes requires code_output=file"}};
	if (maxMemoryEvents < 1 || (!fileEventOutput && maxMemoryEvents > 65536))
		return {{"error", fileEventOutput ? "max_memory_events must be positive" :
			"max_memory_events must be 1-65536"}};
	if (maxRegisterEvents < 1 || (!fileEventOutput && maxRegisterEvents > 65536))
		return {{"error", fileEventOutput ? "max_register_events must be positive" :
			"max_register_events must be 1-65536"}};
	std::vector<TraceDependencySource> dependencySources;
	std::vector<std::string> dependencyLabels;
	if (args.contains("dependency_sources")) {
		if (!args["dependency_sources"].is_array() || args["dependency_sources"].size() > kTraceDependencyMaxSources)
			return {{"error", "dependency_sources must be an array with at most 32 items"}};
		for (const auto& item : args["dependency_sources"]) {
			TraceDependencySource source{}; std::string label;
			if (item.is_string()) {
				label = item.get<std::string>(); uint8_t reg = 0xFF;
				if (!TraceRegisterIndex(label, reg) || reg >= 16)
					return {{"error", "dependency register source is invalid: " + label}};
				source.kind = TraceDependencySourceKind::Register; source.registerIndex = reg;
			} else if (item.is_object() && item.contains("address") && item.contains("size")) {
				const auto& address = item["address"];
				if (address.is_string()) { if (!resolveAddress(address.get<std::string>(), source.address)) return {{"error", "dependency memory address could not be resolved"}}; }
				else if (address.is_number()) source.address = address.get<uint64_t>();
				else return {{"error", "dependency memory address is invalid"}};
				source.size = item["size"].get<uint64_t>();
				if (!source.size || source.size > 1048576) return {{"error", "dependency memory source size must be 1-1048576"}};
				source.kind = TraceDependencySourceKind::Memory;
				if (item.contains("label") && item["label"].is_string()) label = item["label"].get<std::string>();
				else { char buffer[24]; snprintf(buffer, sizeof(buffer), "0x%llX", source.address); label = buffer; }
			} else return {{"error", "dependency source must be a register name or {address,size,label?}"}};
			dependencySources.push_back(source); dependencyLabels.push_back(label);
		}
	}
	bool followExceptions = TraceJsonBool(args, "follow_exceptions", true);
	TraceCondition startCondition{}, stopCondition{}, collectCondition{};
	std::string conditionError;
	if (!ParseTraceCondition(args, "start_condition", startCondition, conditionError) ||
		!ParseTraceCondition(args, "stop_condition", stopCondition, conditionError) ||
		!ParseTraceCondition(args, "collect_condition", collectCondition, conditionError))
		return {{"error", conditionError}};
	auto parseBound = [](const json& value, uint32_t& output) {
		try {
			uint64_t parsed = 0;
			if (value.is_number_unsigned()) parsed = value.get<uint64_t>();
			else if (value.is_number_integer()) {
				int64_t signedValue = value.get<int64_t>();
				if (signedValue < 0) return false;
				parsed = static_cast<uint64_t>(signedValue);
			} else return false;
			if (parsed > UINT32_MAX) return false;
			output = static_cast<uint32_t>(parsed);
			return true;
		} catch (...) { return false; }
	};
	TraceOccurrenceWindow occurrenceWindow{};
	if (args.contains("occurrence_window")) {
		const auto& window = args["occurrence_window"];
		if (!window.is_object() || !window.contains("address") || !window.contains("from"))
			return {{"error", "occurrence_window requires address and from"}};
		if (!parseAddressValue(window["address"], occurrenceWindow.address))
			return {{"error", "occurrence_window.address could not be resolved"}};
		if (!parseBound(window["from"], occurrenceWindow.from) ||
			(window.contains("to") && !parseBound(window["to"], occurrenceWindow.to)))
			return {{"error", "occurrence_window from/to must be unsigned 32-bit integers"}};
		if (!occurrenceWindow.address || occurrenceWindow.address < start || occurrenceWindow.address >= end)
			return {{"error", "occurrence_window.address must be inside the trace range"}};
		if (!occurrenceWindow.from || (occurrenceWindow.to && occurrenceWindow.to < occurrenceWindow.from))
			return {{"error", "occurrence_window requires from >= 1 and to == 0 or to >= from"}};
		occurrenceWindow.enabled = 1;
	}
	TraceTargetWindow targetWindow{};
	if (args.contains("target_window")) {
		const auto& window = args["target_window"];
		if (!window.is_object() || !window.contains("address") ||
			!window.contains("occurrence") || !window.contains("before_steps") ||
			!window.contains("after_steps"))
			return {{"error", "target_window requires address, occurrence, before_steps, and after_steps"}};
		if (!parseAddressValue(window["address"], targetWindow.address))
			return {{"error", "target_window.address could not be resolved"}};
		if (!parseBound(window["occurrence"], targetWindow.occurrence) ||
			!parseBound(window["before_steps"], targetWindow.beforeSteps) ||
			!parseBound(window["after_steps"], targetWindow.afterSteps))
			return {{"error", "target_window bounds must be unsigned 32-bit integers"}};
		if (!targetWindow.occurrence || !targetWindow.afterSteps ||
			targetWindow.beforeSteps > 100000 || targetWindow.afterSteps > 100000)
			return {{"error", "target_window requires occurrence >= 1, after_steps 1-100000, and before_steps 0-100000"}};
		if (targetWindow.address < start || targetWindow.address >= end)
			return {{"error", "target_window.address must be inside the trace range"}};
		if (occurrenceWindow.enabled || stopOnReturn || fileCodeOutput || fileEventOutput ||
			startCondition.clauseCount || stopCondition.clauseCount || collectCondition.clauseCount)
			return {{"error", "target_window cannot be combined with occurrence_window, stop_on_return, conditions, code_output=file, or events_output=file"}};
		targetWindow.enabled = 1;
	}

	if (compressPaths && (!collectCode || collectMemoryEvents || collectRegisterEvents || targetWindow.enabled))
		return {{"error", "compress_paths requires collect_code=true and cannot combine with ordered memory/register events or target_window"}};
	const uint32_t collectionFlags = (collectSnapshots ? 0 : kTraceSuppressSnapshots) |
		(compressPaths ? kTraceCompressPaths : 0);
	// The SSE state the first step starts from: the stopped thread's, read before the trace
	// moves it. A trace that starts recording later (a condition or window) has no such state.
	const bool recordsFromStop = !startCondition.clauseCount && !collectCondition.clauseCount &&
		!occurrenceWindow.enabled && !targetWindow.enabled;
	const auto entryVector = recordsFromStop ? session.GetVectorState(threadId) : std::nullopt;
	auto result = session.TraceBasicBlocks(threadId, start, end,
		static_cast<uint32_t>(maxBlocks), static_cast<uint32_t>(maxEdges),
		maxSteps, static_cast<uint32_t>(timeoutMs),
		static_cast<uint16_t>(stackBytes), followExceptions,
		collectMemoryWrites, static_cast<uint32_t>(maxMemoryWrites),
		collectMemoryReads, static_cast<uint32_t>(maxMemoryReads),
		collectEvents, static_cast<uint32_t>(maxEvents),
		collectCode, static_cast<uint32_t>(maxCodeBytes), static_cast<uint32_t>(maxCodeVersions),
		fileCodeOutput ? TraceCodeOutputMode::File : TraceCodeOutputMode::Inline,
		static_cast<uint32_t>(codeChunkBytes), codeOutputPath,
		fileEventOutput ? TraceEventOutputMode::File : TraceEventOutputMode::Inline,
		maxEventFileBytes, eventOutputPath,
		collectMemoryEvents, static_cast<uint32_t>(maxMemoryEvents),
		collectRegisterEvents, static_cast<uint32_t>(maxRegisterEvents),
		dependencySources, startCondition, stopCondition, collectCondition, occurrenceWindow,
		stopOnReturn, targetWindow, collectionFlags, hardwareKinds, static_cast<uint32_t>(decodeLimit));
	auto hex = [](uint64_t value) {
		char buffer[24]; snprintf(buffer, sizeof(buffer), "0x%llX", value);
		return std::string(buffer);
	};
	auto stopReason = [](TraceBasicBlockStopReason reason) {
		switch (reason) {
		case TraceBasicBlockStopReason::LeftRange: return "left_range";
		case TraceBasicBlockStopReason::MaxSteps: return "max_steps";
		case TraceBasicBlockStopReason::MaxBlocks: return "max_blocks";
		case TraceBasicBlockStopReason::MaxEdges: return "max_edges";
		case TraceBasicBlockStopReason::Timeout: return "timeout";
		case TraceBasicBlockStopReason::Exception: return "exception";
		case TraceBasicBlockStopReason::Cancelled: return "cancelled";
		case TraceBasicBlockStopReason::Condition: return "condition";
		case TraceBasicBlockStopReason::OccurrenceWindow: return "occurrence_window";
		case TraceBasicBlockStopReason::FunctionReturn: return "function_return";
		case TraceBasicBlockStopReason::TargetWindow: return "target_window";
		case TraceBasicBlockStopReason::DecodeBudget: return "decode_budget";
		case TraceBasicBlockStopReason::DecodeFailed: return "decode_failed";
		default: return "completed";
		}
	};
    // IO/control errors must not downgrade a known collector gap to a recoverable
    // error: batch/action chains still need to stop, with both diagnoses retained.
    const auto withMemoryFailure = [&](json response) {
        if (!result.unsupportedMemoryReads && !result.unsupportedMemoryWrites) return response;
        const std::string message = "Memory capture failed for " + std::to_string(result.unsupportedMemoryReads) +
            " read and " + std::to_string(result.unsupportedMemoryWrites) + " write accesses";
        if (!response.contains("error")) response["error"] = message;
        else if (response["error"] != message) response["capture_error"] = message;
        response["code"] = "memory_capture_incomplete";
        response["fatal"] = true;
        response["capture_complete"] = false;
        response["unsupported_memory_reads"] = result.unsupportedMemoryReads;
        response["unsupported_memory_writes"] = result.unsupportedMemoryWrites;
        return response;
    };
    const auto eventFailure = [&]() -> json {
            const auto& a=result.eventArtifact;
            json failure={{"error",a.error.empty() ? (result.ok ? "event artifact stream failed" :
                "TraceBasicBlocks control failed; event prefix preserved") : a.error},{"capture_incomplete",true},
                {"execution_count_incomplete",true},{"lost_records",nullptr},{"final_address",nullptr}};
            if(!a.path.empty()&&!a.sha256.empty())failure["event_file"]={
                {"path",a.path},{"sha256",a.sha256},{"size",a.fileSize},
                {"schema_version",a.schemaVersion},{"record_bytes",a.recordBytes},
                {"storage_complete",true},{"capture_complete",false},{"complete",false},
                {"counts",{{"events",a.basicBlockEvents},{"memory_events",a.memoryEvents},
                           {"register_events",a.registerEvents}}}};
            return withMemoryFailure(std::move(failure));
    };

	if (!result.ok) {
        if (hardware) {
            json failure = {{"error", !result.controlFailure.empty() ? result.controlFailure :
                (!result.eventArtifact.error.empty() ? result.eventArtifact.error : "hardware_trace_failed")},
                {"status_code", static_cast<uint32_t>(result.status)}, {"capture_complete", false},
                {"complete", false}, {"final_address", nullptr}};
            const auto& raw = result.eventArtifact;
            if (!raw.error.empty()) failure["event_stream_error"] = raw.error;
            if (!raw.path.empty()) failure["event_file"] = {
                {"path", raw.path}, {"sha256", raw.sha256}, {"size", raw.fileSize},
                {"record_bytes", std::to_string(raw.recordBytes)},
                {"storage_complete", raw.success}, {"capture_complete", false}, {"complete", false},
                {"raw_prefix", raw.rawPrefix},
                {"hardware_events", raw.success ? json(std::to_string(raw.hardwareEvents)) : json(nullptr)}};
            return withMemoryFailure(std::move(failure));
        }
		auto failureName = [](TraceBasicBlocksStartFailure reason) {
			switch (reason) {
			case TraceBasicBlocksStartFailure::InvalidArguments: return "invalid_arguments";
			case TraceBasicBlocksStartFailure::DecodeFailed: return "decode_failed";
			case TraceBasicBlocksStartFailure::AllocationFailed: return "allocation_failed";
			case TraceBasicBlocksStartFailure::ThreadNotStopped: return "thread_not_stopped";
			case TraceBasicBlocksStartFailure::InstructionPointerOutsideRange: return "instruction_pointer_outside_range";
			case TraceBasicBlocksStartFailure::CollectorBusy: return "collector_busy";
			case TraceBasicBlocksStartFailure::StartRejected: return "start_rejected";
			case TraceBasicBlocksStartFailure::CodeStreamUnavailable: return "code_stream_unavailable";
			case TraceBasicBlocksStartFailure::ReturnAddressUnavailable: return "return_address_unavailable";
			case TraceBasicBlocksStartFailure::EventStreamUnavailable: return "event_stream_unavailable";
			case TraceBasicBlocksStartFailure::HardwareBreakpointConflict: return "hardware_breakpoint_conflict";
			default: return "";
			}
		};
        if (fileEventOutput && (!result.eventArtifact.path.empty() ||
            (!result.eventArtifact.error.empty() && (result.controlResponseReceived || !result.controlFailure.empty())))) {
            auto failure = eventFailure();
            if (!result.codeArtifact.error.empty()) failure["code_error"] = result.codeArtifact.error;
            if (!result.controlFailure.empty()) failure["control_error"] = result.controlFailure;
            // what the backend answered, as the inline-event failure reports it: without it a control status
            // error names no cause
            if (result.controlResponseReceived) {
                failure["status_code"] = static_cast<uint32_t>(result.status);
                if (failureName(result.startFailure)[0]) failure["start_failure"] = failureName(result.startFailure);
                if (result.responseHeaderSize >= kTraceBasicBlocksResponseV3Size)
                    failure["backend_reported"] = {{"stop_reason", stopReason(result.stopReason)},
                        {"steps_executed", result.stepsExecuted}, {"final_address", hex(result.finalAddress)}};
            }
            return withMemoryFailure(std::move(failure));
        }
		// Preserve local artifact-validation errors when no control exchange began.
		if (!result.controlResponseReceived && result.controlFailure.empty()) {
			if (!result.codeArtifact.error.empty()) return {{"error", result.codeArtifact.error}};
			if (!result.eventArtifact.error.empty()) return {{"error", result.eventArtifact.error}};
		}
		std::string reason = failureName(result.startFailure);
		if (reason.empty()) reason = !result.controlFailure.empty() ? result.controlFailure :
			(!result.codeArtifact.error.empty() ? result.codeArtifact.error :
			(!result.eventArtifact.error.empty() ? result.eventArtifact.error : "control_error"));
		auto statusName = [](IpcStatus status) {
			switch (status) {
			case IpcStatus::Ok: return "ok";
			case IpcStatus::NotFound: return "not_found";
			case IpcStatus::InvalidArgs: return "invalid_args";
			default: return "error";
			}
		};
		json failure = {{"reason", reason}, {"status", statusName(result.status)},
			{"status_code", static_cast<uint32_t>(result.status)},
			{"control_response_received", result.controlResponseReceived},
			{"control_response_bytes", result.controlResponseBytes},
			{"advertised_payload_bytes", result.advertisedPayloadBytes}};
		if (!result.codeArtifact.error.empty()) failure["code_stream_error"] = result.codeArtifact.error;
		if (!result.eventArtifact.error.empty()) failure["event_stream_error"] = result.eventArtifact.error;
		if (result.controlSystemError) failure["system_error"] = result.controlSystemError;
		if (result.responseHeaderSize) failure["response_header_bytes"] = result.responseHeaderSize;
		if (result.expectedResponseBytes) failure["expected_response_bytes"] = result.expectedResponseBytes;
		if (result.responseHeaderSize >= kTraceBasicBlocksResponseV3Size) {
			failure["stop_reason"] = stopReason(result.stopReason);
			failure["elapsed_ms"] = result.elapsedMs;
			failure["steps_executed"] = result.stepsExecuted;
			failure["final_address"] = hex(result.finalAddress);
		}
        const bool executionUncertain = failureName(result.startFailure)[0] == 0;
        if (executionUncertain) {
            if (result.responseHeaderSize >= kTraceBasicBlocksResponseV3Size)
                failure["backend_reported"] = {{"stop_reason", stopReason(result.stopReason)},
                    {"steps_executed", result.stepsExecuted}, {"final_address", hex(result.finalAddress)}};
            failure["stop_reason"] = "unconfirmed";
            failure["steps_executed"] = nullptr;
            failure["final_address"] = nullptr;
        }
		if (!executionUncertain) {
			failure["stopped"] = result.stopped;
			failure["ip_in_range"] = result.ipInRange;
			failure["decode_succeeded"] = result.decodeSucceeded;
			failure["decoded_instruction_count"] = result.decodedInstructionCount;
			failure["normalized_ip"] = hex(result.normalizedIp);
			failure["normalized_start"] = hex(result.normalizedRangeStart);
			failure["normalized_end"] = hex(result.normalizedRangeEnd);
		}
        json error = {{"error", std::string("TraceBasicBlocks failed: ") + reason},
            {"failure", std::move(failure)}};
        if (executionUncertain) {
            error["capture_incomplete"] = true; error["execution_count_incomplete"] = true;
            error["lost_records"] = nullptr; error["final_address"] = nullptr;
        }
        return withMemoryFailure(std::move(error));
	}
	if (fileEventOutput && !result.eventArtifact.success)
        return eventFailure();
	if (occurrenceWindow.enabled && !result.occurrenceSupported)
		return {{"error", "injected DLL does not support occurrence_window"}};
	if (stopOnReturn && !result.functionScopeSupported)
		return {{"error", "injected DLL does not support stop_on_return"}};
	if (targetWindow.enabled && !result.targetWindowSupported)
		return {{"error", "injected DLL does not support target_window"}};
    if (hardware && (result.hardware.resultFlags & hardwaretrace::kCodeUncertain)) {
        result.blocks.clear(); result.edges.clear(); result.events.clear();
        result.codeVersions.clear(); result.codeBytes.clear();
        result.decodeIncomplete = true;
    }
	TraceRegionClassifier regions(session.GetTargetProcess());
	auto edgeKind = [](TraceBasicBlockEdgeKind kind) {
		switch (kind) {
		case TraceBasicBlockEdgeKind::Branch: return "branch";
		case TraceBasicBlockEdgeKind::Call: return "call";
		case TraceBasicBlockEdgeKind::Return: return "return";
		case TraceBasicBlockEdgeKind::Exception: return "exception";
		case TraceBasicBlockEdgeKind::RangeExit: return "range_exit";
		default: return "fallthrough";
		}
	};
	auto dependencies = [&](uint32_t mask) {
		json values = json::array();
		for (size_t i = 0; i < dependencyLabels.size(); ++i) if (mask & (1u << i)) values.push_back(dependencyLabels[i]);
		return values;
	};

	json blocks = json::array();
	for (const auto& block : result.blocks) {
		json value = {{"start", hex(block.start)}, {"end", hex(block.end)}, {"hits", block.hitCount}};
		if (block.firstSnapshot != UINT32_MAX) value["first_snapshot"] = block.firstSnapshot;
		blocks.push_back(std::move(value));
	}
	json edges = json::array();
	for (const auto& edge : result.edges) {
		json value = {{"source", hex(edge.source)}, {"target", hex(edge.target)},
			{"source_instruction", hex(edge.sourceInstruction)},
			{"hits", edge.hitCount}, {"kind", edgeKind(edge.kind)}};
		if (edge.indirect) value["indirect"] = true;
		if (edge.snapshot != UINT32_MAX) value["snapshot"] = edge.snapshot;
		if (edge.exceptionCode) value["exception_code"] = hex(edge.exceptionCode);
		if (edge.dependencyMask) value["dependencies"] = dependencies(edge.dependencyMask);
		edges.push_back(std::move(value));
	}

	static const char* registerNames64[kTraceBasicBlockRegisterCount] = {
		"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
		"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"
	};
	static const char* registerNames32[10] = {
		"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"
	};
	bool snapshotsAre32Bit = result.snapshots.empty() ? session.TargetAddressBits() == 32 :
		result.snapshots.front().is32bit != 0;
	json registerOrder = json::array();
	if (snapshotsAre32Bit) {
		for (const char* name : registerNames32) registerOrder.push_back(name);
	} else {
		for (const char* name : registerNames64) registerOrder.push_back(name);
	}
	json snapshots = json::array();
	for (size_t index = 0; index < result.snapshots.size(); ++index) {
		const auto& snapshot = result.snapshots[index];
		json registers = json::array();
		if (snapshot.is32bit) {
			for (uint32_t i = 0; i < 8; ++i) registers.push_back(hex(snapshot.registers[i]));
			registers.push_back(hex(snapshot.registers[16]));
			registers.push_back(hex(snapshot.registers[17]));
		} else {
			for (uint32_t i = 0; i < kTraceBasicBlockRegisterCount; ++i)
				registers.push_back(hex(snapshot.registers[i]));
		}
		std::ostringstream stack;
		for (uint16_t i = 0; i < snapshot.stackSize; ++i) {
			if (i) stack << ' ';
			stack << std::hex << std::setfill('0') << std::setw(2)
				<< static_cast<unsigned>(snapshot.stack[i]);
		}
		snapshots.push_back({{"id", index}, {"instruction_pointer", hex(snapshot.instructionPointer)},
			{"stack_pointer", hex(snapshot.stackPointer)}, {"registers", std::move(registers)},
			{"stack", stack.str()}});
	}
	json functionScope = {{"stop_on_return", stopOnReturn},
		{"supported", result.functionScopeSupported}};
	if (stopOnReturn && result.functionScopeSupported) {
		functionScope["entry_stack_pointer"] = hex(result.entryStackPointer);
		functionScope["return_address"] = hex(result.returnAddress);
		functionScope["returned"] = result.functionReturned;
		functionScope["external_steps"] = result.externalSteps;
		if (result.returnSnapshot < result.snapshots.size()) {
			functionScope["return_snapshot_id"] = result.returnSnapshot;
			functionScope["return_snapshot"] = snapshots[result.returnSnapshot];
		}
	}

	// A block's first snapshot is its entry state; an edge snapshot is the
	// destination state on that edge's first observation. Their difference is a
	// compact, block-level state transition without adding work to the VEH path.
	std::unordered_map<uint64_t, uint32_t> blockEntrySnapshots;
	for (const auto& block : result.blocks)
		blockEntrySnapshots.emplace(block.start, block.firstSnapshot);
	for (size_t edgeIndex = 0; edgeIndex < result.edges.size(); ++edgeIndex) {
		const auto& edge = result.edges[edgeIndex];
		auto source = blockEntrySnapshots.find(edge.source);
		if (source == blockEntrySnapshots.end() || source->second >= result.snapshots.size() ||
			edge.snapshot >= result.snapshots.size()) continue;
		const auto& before = result.snapshots[source->second];
		const auto& after = result.snapshots[edge.snapshot];
		if (before.is32bit != after.is32bit) continue;
		json delta = json::object();
		if (before.is32bit) {
			for (uint32_t i = 0; i < 8; ++i) {
				if (before.registers[i] != after.registers[i]) {
					json change = {{"before", hex(before.registers[i])}, {"after", hex(after.registers[i])}};
					auto region = regions.Describe(after.registers[i], after.stackPointer);
					if (!region.is_null()) change["after_region"] = std::move(region);
					delta[registerNames32[i]] = std::move(change);
				}
			}
			if (before.registers[17] != after.registers[17])
				delta["eflags"] = {{"before", hex(before.registers[17])},
					{"after", hex(after.registers[17])}};
		} else {
			for (uint32_t i = 0; i < 16; ++i) {
				if (before.registers[i] != after.registers[i]) {
					json change = {{"before", hex(before.registers[i])}, {"after", hex(after.registers[i])}};
					auto region = regions.Describe(after.registers[i], after.stackPointer);
					if (!region.is_null()) change["after_region"] = std::move(region);
					delta[registerNames64[i]] = std::move(change);
				}
			}
			if (before.registers[17] != after.registers[17])
				delta["eflags"] = {{"before", hex(before.registers[17])},
					{"after", hex(after.registers[17])}};
		}
		if (!delta.empty()) edges[edgeIndex]["register_delta"] = std::move(delta);
	}

	json hotBlocks = json::array();
	auto rankedBlocks = result.blocks;
	std::sort(rankedBlocks.begin(), rankedBlocks.end(), [](const auto& a, const auto& b) {
		return a.hitCount != b.hitCount ? a.hitCount > b.hitCount : a.start < b.start;
	});
	for (size_t i = 0; i < std::min<size_t>(16, rankedBlocks.size()); ++i)
		hotBlocks.push_back({{"start", hex(rankedBlocks[i].start)}, {"hits", rankedBlocks[i].hitCount}});

	json hotEdges = json::array();
	auto rankedEdges = result.edges;
	std::sort(rankedEdges.begin(), rankedEdges.end(), [](const auto& a, const auto& b) {
		if (a.hitCount != b.hitCount) return a.hitCount > b.hitCount;
		if (a.source != b.source) return a.source < b.source;
		return a.target < b.target;
	});
	for (size_t i = 0; i < std::min<size_t>(16, rankedEdges.size()); ++i)
		hotEdges.push_back({{"source", hex(rankedEdges[i].source)},
			{"target", hex(rankedEdges[i].target)}, {"hits", rankedEdges[i].hitCount}});

	// The DLL deliberately reports observations rather than VM semantics. This
	// analyzer-side fold identifies dominant re-entry blocks from measured hit
	// counts, leaving dispatcher interpretation to the caller.
	json loopFolds = json::array();
	for (const auto& block : rankedBlocks) {
		if (block.hitCount < 2) continue;
		json inbound = json::array();
		uint64_t reentryHits = 0;
		for (const auto& edge : result.edges) {
			if (edge.target != block.start || edge.kind == TraceBasicBlockEdgeKind::RangeExit) continue;
			inbound.push_back({{"source", hex(edge.source)}, {"hits", edge.hitCount}});
			reentryHits += edge.hitCount;
		}
		if (!inbound.empty()) {
			loopFolds.push_back({{"reentry_block", hex(block.start)}, {"block_hits", block.hitCount},
				{"reentry_hits", reentryHits}, {"inbound", std::move(inbound)}});
		}
		if (loopFolds.size() == 16) break;
	}

	std::map<uint64_t, std::vector<const TraceBasicBlockEdgeEntry*>> indirectBySite;
	for (const auto& edge : result.edges)
		if (edge.indirect) indirectBySite[edge.sourceInstruction].push_back(&edge);
	json indirectBranches = json::array();
	for (const auto& [site, targets] : indirectBySite) {
		json values = json::array();
		uint64_t totalHits = 0;
		for (const auto* target : targets) {
			json targetValue = {{"address", hex(target->target)}, {"hits", target->hitCount}};
			auto region = regions.Describe(target->target);
			if (!region.is_null()) targetValue["region"] = std::move(region);
			values.push_back(std::move(targetValue));
			totalHits += target->hitCount;
		}
		indirectBranches.push_back({{"instruction", hex(site)}, {"total_hits", totalHits},
			{"unique_targets", targets.size()}, {"targets", std::move(values)}});
	}

	auto bytes = [](const uint8_t* value, size_t size) {
		std::ostringstream stream;
		for (size_t i = 0; i < size; ++i) {
			if (i) stream << ' ';
			stream << std::hex << std::setfill('0') << std::setw(2)
				<< static_cast<unsigned>(value[i]);
		}
		return stream.str();
	};
	json memoryWrites = json::array();
	json executableWrites = json::array();
	for (const auto& write : result.memoryWrites) {
		json value = {{"instruction", hex(write.instruction)}, {"address", hex(write.address)},
			{"size", write.size}, {"hits", write.hitCount},
			{"first_step", write.firstStep},
			{"before", bytes(write.before, write.size)}, {"after", bytes(write.after, write.size)}};
		auto region = regions.Describe(write.address);
		if (!region.is_null()) value["region"] = std::move(region);
		if (write.flags & kTraceMemoryExecutable) {
			value["executable"] = true;
			if (write.flags & kTraceMemoryExecutedAfterWrite) {
				value["executed_after_write"] = true;
				value["executed_address"] = hex(write.executedAddress);
			}
			executableWrites.push_back(value);
		}
		if (write.dependencyMask) value["dependencies"] = dependencies(write.dependencyMask);
		memoryWrites.push_back(std::move(value));
	}
	json memoryReads = json::array();
	for (const auto& read : result.memoryReads) {
		json value = {{"instruction", hex(read.instruction)}, {"address", hex(read.address)},
			{"size", read.size}, {"hits", read.hitCount}, {"value", bytes(read.value, read.size)}};
		auto region = regions.Describe(read.address); if (!region.is_null()) value["region"] = std::move(region);
		if (read.dependencyMask) value["dependencies"] = dependencies(read.dependencyMask);
		memoryReads.push_back(std::move(value));
	}
	json finalDependencies = json::object();
	const char** dependencyRegisterNames = snapshotsAre32Bit ? registerNames32 : registerNames64;
	size_t dependencyRegisterCount = snapshotsAre32Bit ? 8 : 16;
	for (size_t i = 0; i < dependencyRegisterCount; ++i)
		if (result.finalRegisterDependencies[i]) finalDependencies[dependencyRegisterNames[i]] = dependencies(result.finalRegisterDependencies[i]);
	if (result.finalFlagsDependencies) finalDependencies["eflags"] = dependencies(result.finalFlagsDependencies);

	auto exceptionType = [](uint32_t code) {
		switch (code) {
		case EXCEPTION_ACCESS_VIOLATION: return "access_violation";
		case EXCEPTION_BREAKPOINT: return "breakpoint";
		case EXCEPTION_ILLEGAL_INSTRUCTION: return "illegal_instruction";
		case EXCEPTION_INT_DIVIDE_BY_ZERO: return "integer_divide_by_zero";
		case EXCEPTION_STACK_OVERFLOW: return "stack_overflow";
		default: return "exception";
		}
	};
	json exceptions = json::array();
	for (const auto& event : result.exceptionEvents) {
		json value = {{"type", exceptionType(event.code)}, {"code", hex(event.code)},
			{"fault_rip", hex(event.faultRip)}, {"continuation", hex(event.continuation)},
			{"hits", event.hitCount}};
		if (event.faultAddress) value["fault_address"] = hex(event.faultAddress);
		if (event.faultSnapshot != UINT32_MAX) value["fault_snapshot"] = event.faultSnapshot;
		if (event.continuationSnapshot != UINT32_MAX)
			value["continuation_snapshot"] = event.continuationSnapshot;
		auto faultRegion = regions.Describe(event.faultAddress);
		if (!faultRegion.is_null()) value["fault_region"] = std::move(faultRegion);
		auto continuationRegion = regions.Describe(event.continuation);
		if (!continuationRegion.is_null()) value["continuation_region"] = std::move(continuationRegion);
		exceptions.push_back(std::move(value));
	}
	json events = json::array();
	for (const auto& event : result.events) {
		json value = {{"sequence", event.sequence}, {"thread_id", event.threadId}};
		if (event.codeVersion != UINT32_MAX) value["code_version"] = event.codeVersion;
		if (event.type == TraceBasicBlockEventType::Repeat) {
			value["type"] = "repeat";
			value["pattern_events"] = event.source;
			value["additional_repetitions"] = event.sourceInstruction;
			value["sequence_stride"] = event.target;
		} else if (event.type == TraceBasicBlockEventType::BlockEntry) {
			value["type"] = "block_entry";
			value["block"] = hex(event.target);
			if (event.source) value["snapshot"] = event.source - 1;
		} else {
			value["type"] = "edge";
			value["source"] = hex(event.source);
			value["source_instruction"] = hex(event.sourceInstruction);
			value["target"] = hex(event.target);
			value["kind"] = edgeKind(event.edgeKind);
			if (event.indirect) value["indirect"] = true;
			if (event.exceptionCode) value["exception_code"] = hex(event.exceptionCode);
		}
		events.push_back(std::move(value));
	}
	json eventFile;
	uint64_t capturedEvents = result.events.size();
	uint64_t capturedMemoryEvents = result.memoryEvents.size();
	uint64_t capturedRegisterEvents = result.registerEvents.size();
	bool eventsTruncated = result.eventsTruncated;
	bool memoryEventsTruncated = result.memoryEventsTruncated;
	bool registerEventsTruncated = result.registerEventsTruncated;
	if (fileEventOutput) {
		const auto& artifact = result.eventArtifact;
		auto truncationReason = [](TraceEventTruncationReason reason) {
			switch (reason) {
			case TraceEventTruncationReason::SizeLimit: return "size_limit";
			case TraceEventTruncationReason::TransferFailure: return "transfer_failure";
			default: return "none";
			}
		};
		capturedEvents = artifact.basicBlockEvents;
		capturedMemoryEvents = artifact.memoryEvents;
		capturedRegisterEvents = artifact.registerEvents;
		eventsTruncated = artifact.captureTruncated;
		memoryEventsTruncated = collectMemoryEvents && artifact.captureTruncated;
		registerEventsTruncated = collectRegisterEvents && artifact.captureTruncated;
		eventFile = {{"path", artifact.path}, {"size", artifact.fileSize},
			{"sha256", artifact.sha256}, {"schema_version", artifact.schemaVersion},
			{"record_bytes", artifact.recordBytes}, {"chunk_bytes", artifact.chunkBytes},
			{"chunk_count", artifact.chunks},
			{"counts", {{"events", artifact.basicBlockEvents},
				{"memory_events", artifact.memoryEvents},
				{"register_events", artifact.registerEvents}}},
			{"truncated", artifact.captureTruncated},
			{"limit_reason", truncationReason(artifact.truncationReason)},
			{"wait_time_ns", artifact.waitTimeNs},
			{"wait_time_ms", static_cast<double>(artifact.waitTimeNs) / 1000000.0}};
	}
	json ordering = {{"available", result.eventCollectionEnabled},
		{"granularity", "basic_block_transitions"},
		{"event_schema_version", result.eventSchemaVersion},
		{"complete", result.eventCollectionEnabled && !eventsTruncated},
		{"events_captured", capturedEvents}, {"events_dropped", result.eventsDropped}};
	if (fileEventOutput) ordering["storage"] = "file";
	if (result.appliedMaxDecodedInstructions) {
		ordering["decode_incomplete"] = result.decodeIncomplete;
		if (result.decodeIncomplete) ordering["complete"] = false;
	}
	if (collectionFlags) {
		ordering["compressed"] = compressPaths;
		ordering["expanded_events_captured"] = result.expandedEventCount;
		ordering["decode_incomplete"] = result.decodeIncomplete;
		ordering["scope"] = "collected_segments";
		if (compressPaths) ordering["code_versions_complete"] = !result.codeTruncated;
		if (result.decodeIncomplete || (compressPaths && result.codeTruncated)) ordering["complete"] = false;
	}
	json memoryEvents = json::array();
	for (const auto& event : result.memoryEvents) {
		json value = {{"sequence", event.sequence}, {"thread_id", event.threadId},
			{"instruction", hex(event.instruction)}, {"address", hex(event.address)},
			{"size", event.size}, {"access_index", event.accessIndex}};
		if (event.kind == TraceMemoryAccessKind::Read) {
			value["kind"] = "read";
			value["value"] = bytes(event.value, event.size);
		} else {
			value["kind"] = "write";
			value["before"] = bytes(event.before, event.size);
			value["after"] = bytes(event.after, event.size);
		}
		if (event.dependencyMask) value["dependencies"] = dependencies(event.dependencyMask);
		memoryEvents.push_back(std::move(value));
	}
	json memoryOrdering = {{"available", result.memoryEventCollectionEnabled},
		{"granularity", "instruction_memory_accesses"},
		{"event_schema_version", result.memoryEventSchemaVersion},
		{"complete", result.memoryEventCollectionEnabled && !memoryEventsTruncated &&
			!result.unsupportedMemoryReads && !result.unsupportedMemoryWrites},
		{"events_captured", capturedMemoryEvents},
		{"events_dropped", result.memoryEventsDropped}};
	if (fileEventOutput) memoryOrdering["storage"] = "file";
	json registerEvents = json::array();
	for (const auto& event : result.registerEvents) {
		json changes = json::object();
		const uint32_t registerCount = event.is32bit ? 8 : 16;
		const char** names = event.is32bit ? registerNames32 : registerNames64;
		for (uint32_t i = 0; i < registerCount; ++i) {
			if (!(event.changedMask & (1u << i))) continue;
			changes[names[i]] = {{"before", hex(event.before[i])}, {"after", hex(event.after[i])}};
		}
		if (event.changedMask & (1u << 17))
			changes["eflags"] = {{"before", hex(event.before[17])}, {"after", hex(event.after[17])}};
		registerEvents.push_back({{"sequence", event.sequence}, {"thread_id", event.threadId},
			{"instruction", hex(event.instruction)}, {"changes", std::move(changes)}});
	}
	json registerOrdering = {{"available", result.registerEventCollectionEnabled},
		{"granularity", "instruction_register_deltas"},
		{"event_schema_version", result.registerEventSchemaVersion},
		{"scope", "completed_instruction_occurrences_in_collection_window"},
		{"complete", result.registerEventCollectionEnabled && !registerEventsTruncated},
		{"events_captured", capturedRegisterEvents},
		{"events_dropped", result.registerEventsDropped}};
	if (fileEventOutput) registerOrdering["storage"] = "file";
	json codeVersions = json::array();
	for (const auto& version : result.codeVersions) {
		if (static_cast<size_t>(version.dataOffset) + version.size > result.codeBytes.size()) continue;
		codeVersions.push_back({{"id", version.id}, {"block", hex(version.blockStart)},
			{"end", hex(version.blockEnd)}, {"size", version.size}, {"hash", hex(version.hash)},
			{"first_sequence", version.firstSequence},
			{"bytes", bytes(result.codeBytes.data() + version.dataOffset, version.size)}});
	}
	json codeCapture;
	bool codeTruncated = result.codeTruncated;
	if (fileCodeOutput) {
		const auto& artifact = result.codeArtifact;
		codeTruncated = codeTruncated || artifact.captureTruncated || !artifact.success;
		codeCapture = {{"available", result.codeCollectionEnabled && artifact.success},
			{"schema_version", result.codeSchemaVersion}, {"storage", "file"},
			{"artifact_schema_version", artifact.schemaVersion},
			{"complete", artifact.success && artifact.captureComplete && !result.eventsTruncated},
			{"path", artifact.path}, {"size", artifact.fileSize}, {"sha256", artifact.sha256},
			{"bytes_captured", artifact.codeBytes}, {"versions_captured", artifact.versions},
			{"record_bytes", artifact.recordBytes}, {"chunk_bytes", artifact.chunkBytes},
			{"chunk_count", artifact.chunks}};
		if (!artifact.error.empty()) codeCapture["error"] = artifact.error;
	} else {
		codeCapture = {{"available", result.codeCollectionEnabled},
			{"schema_version", result.codeSchemaVersion},
			{"complete", result.codeCollectionEnabled && !result.codeTruncated && !result.eventsTruncated},
			{"bytes_captured", result.codeBytes.size()}, {"versions_captured", result.codeVersions.size()}};
	}

	json occurrence = {{"enabled", occurrenceWindow.enabled != 0}};
	if (occurrenceWindow.enabled) {
		occurrence = {{"enabled", true}, {"address", hex(occurrenceWindow.address)},
			{"from", occurrenceWindow.from}, {"to", occurrenceWindow.to},
			{"hits", result.occurrenceHits}, {"started", result.occurrenceWindowStarted},
			{"completed", result.occurrenceWindowCompleted},
			{"semantics", "collect from entry N until immediately before entry M+1"}};
	}
	json targeted = {{"enabled", targetWindow.enabled != 0}};
	if (targetWindow.enabled) {
		targeted = {{"enabled", true}, {"address", hex(targetWindow.address)},
			{"occurrence", targetWindow.occurrence}, {"before_steps", targetWindow.beforeSteps},
			{"after_steps", targetWindow.afterSteps}, {"matched", result.targetMatched},
			{"matched_occurrence_count", result.targetOccurrenceHits},
			{"trigger_sequence", result.targetTriggerSequence},
			{"capture_start_sequence", result.targetCaptureStartSequence},
			{"capture_end_sequence", result.targetCaptureEndSequence}};
	}

	json fullResult = {{"schema_version", 4}, {"mode", "aggregated"},
		{"thread_id", result.threadId}, {"ordering", std::move(ordering)},
		{"function_scope", std::move(functionScope)},
		{"target_window", std::move(targeted)},
		{"occurrence_window", std::move(occurrence)},
		{"events", std::move(events)}, {"events_truncated", eventsTruncated},
		{"events_dropped", result.eventsDropped},
		{"memory_ordering", std::move(memoryOrdering)},
		{"memory_events", std::move(memoryEvents)},
		{"memory_events_truncated", memoryEventsTruncated},
		{"memory_events_dropped", result.memoryEventsDropped},
		{"register_ordering", std::move(registerOrdering)},
		{"register_events", std::move(registerEvents)},
		{"register_events_truncated", registerEventsTruncated},
		{"register_events_dropped", result.registerEventsDropped},
		{"code_capture", std::move(codeCapture)}, {"code_versions", std::move(codeVersions)},
		{"code_truncated", codeTruncated},
		{"stop_reason", stopReason(result.stopReason)}, {"truncated", result.truncated},
		{"steps_executed", result.stepsExecuted}, {"elapsed_ms", result.elapsedMs},
		{"filtered_steps", result.filteredSteps}, {"start_condition_met", result.startConditionMet},
		{"final_address", hex(result.finalAddress)}, {"exceptions_followed", result.exceptionsFollowed},
		{"blocks", std::move(blocks)}, {"edges", std::move(edges)},
		{"hot_blocks", std::move(hotBlocks)}, {"hot_edges", std::move(hotEdges)},
		{"loop_folds", std::move(loopFolds)},
		{"indirect_branches", std::move(indirectBranches)},
		{"memory_writes", std::move(memoryWrites)},
		{"memory_reads", std::move(memoryReads)},
		{"executable_writes", std::move(executableWrites)},
		{"memory_writes_truncated", result.memoryWritesTruncated},
		{"unsupported_memory_writes", result.unsupportedMemoryWrites},
		{"memory_reads_truncated", result.memoryReadsTruncated},
		{"unsupported_memory_reads", result.unsupportedMemoryReads},
		{"dependency_incomplete", result.dependencyIncomplete},
		{"final_dependencies", std::move(finalDependencies)},
		{"exceptions", std::move(exceptions)},
		{"register_order", std::move(registerOrder)}, {"snapshots", std::move(snapshots)}};
	if (entryVector && (entryVector->validMask & kVectorValidMxcsr) && (entryVector->validMask & kVectorValidXmm)) {
		json xmm = json::array();
		for (uint32_t i = 0; i < entryVector->xmmCount; ++i) {
			std::ostringstream value;  // the register as one little-endian number, high byte first
			value << "0x";
			for (int b = 15; b >= 0; --b)
				value << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(entryVector->xmm[i][b]);
			xmm.push_back(value.str());
		}
		fullResult["entry_vector_state"] = {{"mxcsr", hex(entryVector->mxcsr)}, {"xmm", std::move(xmm)}};
	}
	if (result.appliedMaxDecodedInstructions) fullResult["decode_incomplete"] = result.decodeIncomplete;
	if (result.appliedMaxDecodedInstructions) fullResult["resource_limits"] = {
		{"decode_mode", "lazy"}, {"max_steps", std::to_string(result.appliedMaxSteps)},
		{"max_decoded_instructions", result.appliedMaxDecodedInstructions},
		{"decode_cache_bytes", std::to_string(result.decodeCacheBytes)}};
	if (collectionFlags) fullResult["collection"] = {
		{"snapshots", !(result.appliedCollectionFlags & kTraceSuppressSnapshots)},
		{"compressed_paths", (result.appliedCollectionFlags & kTraceCompressPaths) != 0}};
	if (targetWindow.enabled) {
		fullResult["mode"] = "targeted";
		fullResult["aggregate_scope"] = "trigger_and_post_trigger";
		fullResult["ordered_scope"] = "bounded_pre_and_post_trigger";
	}
	if (fileEventOutput) {
		fullResult.erase("events");
		fullResult.erase("memory_events");
		fullResult.erase("register_events");
		fullResult["event_file"] = eventFile;
	}
    json hardwareSummary, hardwareCollection;
    bool hardwareCaptureComplete = false;
    if (hardware) {
        const auto& h = result.hardware;
        const auto& a = result.eventArtifact;
        const bool lower = (h.resultFlags & hardwaretrace::kCountLowerBound) != 0;
        hardwareCaptureComplete = !result.unsupportedMemoryReads && !result.unsupportedMemoryWrites &&
            !result.dependencyIncomplete && !result.truncated && !a.captureTruncated && !eventsTruncated &&
            !memoryEventsTruncated && !registerEventsTruncated && !codeTruncated &&
            !result.memoryWritesTruncated && !result.memoryReadsTruncated && !result.decodeIncomplete &&
            !(h.resultFlags & (hardwaretrace::kCountLowerBound | hardwaretrace::kUnsupportedAtPc |
                hardwaretrace::kCodeUncertain | hardwaretrace::kNoTargetInstructionAttempted)) &&
            !h.uncertainRecords && h.droppedRecords == 0 &&
            (result.stopReason == TraceBasicBlockStopReason::Completed ||
             result.stopReason == TraceBasicBlockStopReason::LeftRange ||
             result.stopReason == TraceBasicBlockStopReason::Condition ||
             result.stopReason == TraceBasicBlockStopReason::FunctionReturn ||
             result.stopReason == TraceBasicBlockStopReason::OccurrenceWindow);
        hardwareSummary = {{"enabled", true}, {"applied_kinds", json::array()},
            {"counts", {{"control_register", std::to_string(a.hardware.counts[0])},
                {"msr", std::to_string(a.hardware.counts[1])}, {"io_port", std::to_string(a.hardware.counts[2])}}},
            {"retained_records", std::to_string(h.retainedRecords)},
            {"lost_records", lower || h.droppedRecords == UINT64_MAX ? json(nullptr) : json(std::to_string(h.droppedRecords))},
            {"unknown_value_fields", std::to_string(h.unknownValueFields)},
            {"uncertain_records", std::to_string(h.uncertainRecords)},
            {"unsupported_at_pc", (h.resultFlags & hardwaretrace::kUnsupportedAtPc) != 0},
            {"no_target_instruction_attempted", (h.resultFlags & hardwaretrace::kNoTargetInstructionAttempted) != 0},
            {"code_uncertain", (h.resultFlags & hardwaretrace::kCodeUncertain) != 0}};
        const char* scopeNames[] = {nullptr, "address_space", "cpl", "thread", "rip_range", "identity_unavailable"};
        const json scopeExit = h.scopeExit == hardwaretrace::ScopeExit::None ? json(nullptr) :
            json(scopeNames[static_cast<unsigned>(h.scopeExit)]);
        hardwareSummary["scope_exit"] = scopeExit;
        const char* names[] = {"control_register", "msr", "io_port"};
        for (unsigned i = 0; i < 3; ++i) if (hardwareKinds & (1u << i)) hardwareSummary["applied_kinds"].push_back(names[i]);
        eventFile["counts"]["hardware_events"] = std::to_string(a.hardwareEvents);
        eventFile["storage_complete"] = a.success;
        eventFile["capture_complete"] = hardwareCaptureComplete;
        eventFile["complete"] = a.success && hardwareCaptureComplete;
        fullResult["event_file"] = eventFile;
        fullResult["hardware"] = hardwareSummary;
        hardwareCollection = {{"protocol_version", hardwaretrace::kVersion}, {"requested", true},
            {"requested_kinds", hardwareSummary["applied_kinds"]},
            {"applied_kinds", hardwareSummary["applied_kinds"]}, {"complete", hardwareCaptureComplete},
            {"events", std::to_string(h.retainedRecords)},
            {"dropped_records", hardwareSummary["lost_records"]},
            {"unknown_value_fields", std::to_string(h.unknownValueFields)},
            {"uncertain_records", std::to_string(h.uncertainRecords)}, {"scope_exit", scopeExit}};
        fullResult["hardware_collection"] = hardwareCollection;
        fullResult["scope_exit"] = scopeExit;
        fullResult["steps_executed"] = lower ? json(nullptr) : json(std::to_string(result.stepsExecuted));
        if (lower) fullResult["steps_executed_lower_bound"] = std::to_string(result.stepsExecuted);
        fullResult["execution_count_incomplete"] = lower;
        fullResult["capture_incomplete"] = !hardwareCaptureComplete;
        fullResult["decode_incomplete"] = result.decodeIncomplete;
        fullResult["storage_complete"] = true;
        fullResult["capture_complete"] = hardwareCaptureComplete;
        fullResult["complete"] = hardwareCaptureComplete;
        if (h.resultFlags & hardwaretrace::kCountLowerBound) fullResult["stop_reason"] = "completion_uncertain";
        else if (h.resultFlags & hardwaretrace::kCodeUncertain) fullResult["stop_reason"] = "code_uncertain";
        else if (h.resultFlags & hardwaretrace::kUnsupportedAtPc) fullResult["stop_reason"] = "unsupported_hardware";
        else if (h.resultFlags & hardwaretrace::kScopeExit) fullResult["stop_reason"] = "left_scope";
    }
	if (!artifactMetadata.empty()) fullResult["capture_environment"] = artifactMetadata;

	json truncation = {{"trace", fullResult["truncated"]},
		{"events", fullResult["events_truncated"]},
		{"memory_events", fullResult["memory_events_truncated"]},
		{"register_events", fullResult["register_events_truncated"]},
		{"code", fullResult["code_truncated"]},
		{"memory_writes", fullResult["memory_writes_truncated"]},
		{"memory_reads", fullResult["memory_reads_truncated"]}};
	if (collectionFlags || result.appliedMaxDecodedInstructions) truncation["decode"] = result.decodeIncomplete;
	// Storage success does not prove that every requested memory access was captured.
	bool complete = !result.unsupportedMemoryReads && !result.unsupportedMemoryWrites &&
		!result.dependencyIncomplete;
	for (const auto& value : truncation.items()) if (value.value().get<bool>()) complete = false;
	fullResult["capture_complete"] = hardware ? hardwareCaptureComplete : complete;
	fullResult = withMemoryFailure(std::move(fullResult));
	if (outputMode == "inline" && !TraceReplyNeedsArtifact(fullResult)) return fullResult;

	auto exported = outputFile.empty() ?
		WriteJsonArtifactInDirectory("", "trace", fullResult, outputFormat) :
		WriteTraceOutputFile(outputFile, outputFormat, fullResult);
    if (!exported.success) {
        json failure = {{"error", exported.error}, {"output_file", {{"path", outputFile},
            {"format", outputFormat}, {"storage_complete", false}, {"capture_complete", complete}, {"complete", false}}}};
        for (const char* key : {"thread_id", "stop_reason", "steps_executed", "final_address"})
            if (fullResult.contains(key)) failure[key] = fullResult[key];
        if (result.unsupportedMemoryReads || result.unsupportedMemoryWrites)
            failure["export_error"] = exported.error;
        if (fileEventOutput) failure["event_file"] = eventFile;
        if (hardware) {
            failure["event_file"] = eventFile;
            failure["hardware"] = hardwareSummary;
            failure["hardware_collection"] = hardwareCollection;
            failure["scope_exit"] = hardwareSummary["scope_exit"];
            failure["storage_complete"] = false;
            failure["capture_complete"] = hardwareCaptureComplete;
            failure["complete"] = false;
        }
        return withMemoryFailure(std::move(failure));
    }
	json counts = json::object();
	for (const char* name : {"blocks", "edges", "events", "memory_events", "register_events",
			"code_versions", "memory_writes", "memory_reads", "exceptions", "snapshots"}) {
		if (fileEventOutput && std::string(name) == "events") counts[name] = capturedEvents;
		else if (fileEventOutput && std::string(name) == "memory_events") counts[name] = capturedMemoryEvents;
		else if (fileEventOutput && std::string(name) == "register_events") counts[name] = capturedRegisterEvents;
		else counts[name] = fullResult[name].size();
	}
	json compact = {{"schema_version", 4}, {"mode", "file"},
		{"thread_id", fullResult["thread_id"]}, {"stop_reason", fullResult["stop_reason"]},
		{"steps_executed", fullResult["steps_executed"]},
		{"final_address", fullResult["final_address"]}, {"counts", std::move(counts)},
		{"function_scope", fullResult["function_scope"]},
		{"target_window", fullResult["target_window"]},
		{"drop_counts", {{"events", fullResult["events_dropped"]},
			{"memory_events", fullResult["memory_events_dropped"]},
			{"register_events", fullResult["register_events_dropped"]}}},
		{"truncation", std::move(truncation)}, {"occurrence_window", fullResult["occurrence_window"]},
		{"capture_complete", fullResult["capture_complete"]},
		{"unsupported_memory_reads", result.unsupportedMemoryReads},
		{"unsupported_memory_writes", result.unsupportedMemoryWrites},
		{"dependency_incomplete", result.dependencyIncomplete},
		{"output_file", {{"path", exported.path}, {"format", exported.format},
			{"size", exported.size}, {"sha256", exported.sha256},
                {"storage_complete", true}, {"capture_complete", complete}, {"complete", complete}}}};
	if (fullResult.contains("error")) { compact["error"] = fullResult["error"]; compact["code"] = fullResult["code"]; compact["fatal"] = true; }
	if (fullResult.contains("resource_limits")) compact["resource_limits"] = fullResult["resource_limits"];
	if (collectionFlags) compact["collection"] = fullResult["collection"];
    if (hardware) {
        compact["hardware"] = hardwareSummary;
        compact["hardware_collection"] = hardwareCollection;
        compact["scope_exit"] = hardwareSummary["scope_exit"];
        compact["counts"]["hardware_events"] = std::to_string(result.hardware.retainedRecords);
        for (const char* name : {"execution_count_incomplete", "capture_incomplete", "decode_incomplete",
                "storage_complete", "capture_complete", "complete"})
            compact[name] = fullResult[name];
        if (fullResult.contains("steps_executed_lower_bound"))
            compact["steps_executed_lower_bound"] = fullResult["steps_executed_lower_bound"];
        compact["output_file"]["storage_complete"] = true;
        compact["output_file"]["capture_complete"] = hardwareCaptureComplete;
        compact["output_file"]["complete"] = complete && hardwareCaptureComplete;
        compact["complete"] = complete && hardwareCaptureComplete;
        compact["read_events"] = {{"operation", "read_events"}, {"event_file", result.eventArtifact.path},
            {"offset", "0"}, {"limit", 16}, {"sha256", result.eventArtifact.sha256}};
    }
	if (fileCodeOutput) compact["code_artifact"] = fullResult["code_capture"];
	if (fileEventOutput) compact["event_file"] = eventFile;
	return compact;
}

} // namespace veh
