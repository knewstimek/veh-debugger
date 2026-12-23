#include "mcp_server.h"
#include "tools_common.h"
#include "common/memory_trace_protocol.h"
#include <algorithm>
#include <charconv>
#include <cstring>
#include <ctime>

// veh_trace_memory with an operation: the memory trace of
// common/memory_trace_protocol.h, which outlives the call that starts it.
namespace veh {
namespace {
namespace mt = memorytrace;
constexpr uint32_t kDefaultInstructions = 1024, kDefaultDurationMs = 60000;
constexpr uint32_t kMaxPage = 64, kDefaultPage = 32; // instructions of one reply, which stays below 64 KB
constexpr const char* kRegisters[mt::kRegisterCount] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags"};

bool Number(const json& args, const char* key, uint32_t fallback, uint32_t limit, uint32_t& out) {
	const auto it = args.find(key);
	out = fallback;
	if (it == args.end()) return true;
	if (!it->is_number_integer() || *it < 0 || *it > limit) return false;
	out = it->get<uint32_t>();
	return true;
}
bool Decimal(const json& args, const char* key, uint64_t& out) {
	const auto it = args.find(key);
	if (it == args.end()) return true;
	if (!it->is_string()) return false;
	const auto text = it->get<std::string>();
	const auto end = text.data() + text.size();
	const auto parsed = std::from_chars(text.data(), end, out);
	return !text.empty() && parsed.ec == std::errc{} && parsed.ptr == end;
}
template<size_t N> std::string Text(const char (&value)[N]) { return {value, std::find(value, value + N, '\0')}; }

const char* StopName(mt::StopReason reason) {
	switch (reason) {
	case mt::StopReason::Active: return "active";
	case mt::StopReason::User: return "user";
	case mt::StopReason::Duration: return "duration";
	case mt::StopReason::Detached: return "detached";
	case mt::StopReason::PagePasses: return "page_passes";
	case mt::StopReason::PageLost: return "page_lost";
	case mt::StopReason::TargetExited: return "target_exited";
	default: return "error";
	}
}
const char* AccessName(uint32_t access) {
	return access == mt::Read ? "read" : access == mt::Write ? "write" : "readwrite";
}

// Hit clock to Unix time, from the instant the trace started on both.
std::string Utc(uint64_t timestamp, const mt::Response& h) {
	const uint64_t ns = h.startUtcNs + (timestamp - h.startTimestamp);
	const time_t seconds = static_cast<time_t>(ns / 1000000000);
	tm parts{};
	if (gmtime_s(&parts, &seconds)) return {};
	char text[40];
	snprintf(text, sizeof(text), "%04d-%02d-%02dT%02d:%02d:%02d.%06uZ", parts.tm_year + 1900, parts.tm_mon + 1,
		parts.tm_mday, parts.tm_hour, parts.tm_min, parts.tm_sec, static_cast<unsigned>(ns % 1000000000 / 1000));
	return text;
}
json Time(uint64_t timestamp, const mt::Response& h) {
	return {{"timestamp", std::to_string(timestamp)}, {"utc", h.startUtcNs ? json(Utc(timestamp, h)) : json(nullptr)}};
}
} // namespace

json McpServer::ToolMemoryTrace(const json& args) {
	const auto fail = [](std::string text) { return json{{"error", std::move(text)}}; };
	if (!args["operation"].is_string()) return fail("operation must be a string");
	const auto operation = args["operation"].get<std::string>();
	const bool start = operation == "start", read = operation == "read", stop = operation == "stop";
	if (!start && !read && !stop && operation != "status") return fail("operation must be status, start, read or stop");
	for (const auto& [key, value] : args.items())
		if (key != "operation" && !((read || stop) && key == "trace_id") && !(read && (key == "cursor" || key == "max")) &&
			!(start && (key == "ranges" || key == "duration_ms" || key == "max_entries" || key == "max_page_passes")))
			return fail(key + " is not valid for operation=" + operation);

	const auto& info = session_.GetBackendInfo();
	const bool supported = info.reported && info.Supports(IpcCommand::QueryMemoryTrace) &&
		info.Supports(IpcCommand::StartMemoryTrace) && info.Supports(IpcCommand::StopMemoryTrace) &&
		info.Supports(IpcCommand::ReadMemoryTrace);
	if (!supported) {
		constexpr const char* reason = "This backend does not provide memory traces; without operation, duration_ms collects for up to 60 s";
		return operation == "status" ? json{{"available", false}, {"reason", reason}} : json{{"error", reason}, {"available", false}};
	}

	std::vector<uint8_t> bytes;
	std::string error;
	mt::QueryResponse q{};
	const mt::QueryRequest query{mt::kVersion};
	if (!session_.MemoryTrace(IpcCommand::QueryMemoryTrace, &query, sizeof(query), bytes, error)) return fail(error);
	if (bytes.size() == sizeof(q)) memcpy(&q, bytes.data(), sizeof(q));
	const bool available = q.features & mt::Available;
	bool valid = q.version == mt::kVersion && !(q.features & ~mt::kFeatures) && q.maxTraces <= mt::kMaxTraces &&
		q.maxRanges <= mt::kMaxRanges && q.maxRangeBytes <= mt::kMaxRangeBytes && q.maxInstructions <= mt::kMaxInstructions &&
		q.maxDurationMs <= mt::kMaxDurationMs && q.maxPageBytes <= mt::kMaxPageBytes && q.traceCount <= mt::kMaxTraces &&
		(!available || (q.maxTraces && q.maxRanges && q.maxRangeBytes && q.maxInstructions && q.clock == mt::Clock::MonotonicNs &&
			q.clockFrequency == 1000000000 && q.maxPageBytes >= sizeof(mt::Response) + sizeof(mt::Instruction)));
	json ids = json::array();
	for (uint32_t i = 0; valid && i < mt::kMaxTraces; ++i) {
		valid = (i < q.traceCount) == (q.traceIds[i] != 0);
		if (i < q.traceCount) ids.push_back(std::to_string(q.traceIds[i]));
	}
	if (!valid) return fail("Malformed memory trace capabilities");
	if (operation == "status")
		return {{"available", available}, {"provider", Text(q.provider)}, {"reason", Text(q.reason)}, {"trace_ids", ids},
			{"kernelRanges", bool(q.features & mt::KernelRanges)}, {"pagePassLimit", bool(q.features & mt::PageLimit)},
			{"maxTraces", q.maxTraces}, {"maxRanges", q.maxRanges}, {"maxRangeBytes", q.maxRangeBytes},
			{"maxEntries", q.maxInstructions}, {"maxDurationMs", q.maxDurationMs}};

	uint64_t trace = 0, cursor = 0;
	uint32_t maximum = 0;
	mt::StartRequest request{};
	bool answered = false;
	if (start) {
		if (!available) return fail("Memory trace is unavailable: " + Text(q.reason));
		request.version = mt::kVersion;
		if (!Number(args, "duration_ms", (std::min)(kDefaultDurationMs, q.maxDurationMs), q.maxDurationMs, request.durationMs))
			return fail("duration_ms must be 0 (until stop) to " + std::to_string(q.maxDurationMs));
		if (!Number(args, "max_entries", (std::min)(kDefaultInstructions, q.maxInstructions), q.maxInstructions, request.maxInstructions) ||
			!request.maxInstructions)
			return fail("max_entries must be 1 to " + std::to_string(q.maxInstructions));
		if (!Number(args, "max_page_passes", 0, UINT32_MAX, request.maxPagePasses)) return fail("max_page_passes must be 0 to 4294967295");
		if (request.maxPagePasses && !(q.features & mt::PageLimit)) return fail("This backend does not support max_page_passes");
		const auto ranges = args.find("ranges");
		if (ranges == args.end() || !ranges->is_array() || ranges->empty() || ranges->size() > q.maxRanges)
			return fail("ranges must list 1 to " + std::to_string(q.maxRanges) + " {address, size, access} objects");
		for (const auto& item : *ranges) {
			auto& range = request.ranges[request.rangeCount];
			const auto invalid = [&](const std::string& text) {
				return json{{"error", "ranges[" + std::to_string(request.rangeCount) + "]" + text}};
			};
			if (!item.is_object()) return invalid(" must be an object");
			for (const auto& [key, value] : item.items())
				if (key != "address" && key != "size" && key != "access") return invalid("." + key + " is unknown");
			if (!item.contains("address") || !item["address"].is_string() ||
				!ParseAddress(item["address"].get<std::string>(), range.address) || !range.address)
				return invalid(".address must be a nonzero address");
			if (!Number(item, "size", 8, q.maxRangeBytes, range.size) || !range.size)
				return invalid(".size must be 1 to " + std::to_string(q.maxRangeBytes));
			if (range.size > 0x1000 - (range.address & 0xFFF))
				return invalid(" crosses a 4 KB page; give each page its own range");
			const auto access = item.contains("access") ? item["access"] : json("read");
			range.access = access == "read" ? mt::Read : access == "write" ? mt::Write : access == "readwrite" ? mt::Read | mt::Write : 0;
			if (!range.access) return invalid(".access must be read, write or readwrite");
			if (range.address >= mt::kKernelHalf && !(q.features & mt::KernelRanges))
				return invalid(" is a kernel address, which this backend cannot trace");
			++request.rangeCount;
		}
		answered = session_.MemoryTrace(IpcCommand::StartMemoryTrace, &request, sizeof(request), bytes, error);
	} else {
		if (!args.contains("trace_id") || !Decimal(args, "trace_id", trace) || !trace)
			return fail("trace_id must be the exact string returned by start");
		if (!Decimal(args, "cursor", cursor)) return fail("cursor must be the exact returned nextCursor");
		if (!Number(args, "max", read ? kDefaultPage : 0, kMaxPage, maximum)) return fail("max must be 0 to " + std::to_string(kMaxPage));
		const mt::StopRequest stopping{mt::kVersion, 0, trace};
		const mt::ReadRequest reading{mt::kVersion, maximum, trace, cursor, q.maxPageBytes, 0};
		answered = stop ? session_.MemoryTrace(IpcCommand::StopMemoryTrace, &stopping, sizeof(stopping), bytes, error)
			: session_.MemoryTrace(IpcCommand::ReadMemoryTrace, &reading, sizeof(reading), bytes, error);
	}
	if (!answered) return fail(error);

	mt::Response h{};
	if (bytes.size() >= sizeof(h)) memcpy(&h, bytes.data(), sizeof(h));
	const bool active = h.flags & mt::Active;
	const auto& config = h.config;
	if (h.version != mt::kVersion || !h.traceId || (trace && h.traceId != trace) || (stop && active) ||
		active != (h.stopReason == mt::StopReason::Active) || !config.rangeCount || config.rangeCount > mt::kMaxRanges ||
		(start && memcmp(&config, &request, sizeof(request))) || h.cursor != cursor || h.count > maximum ||
		h.nextCursor != h.cursor + h.count || h.nextCursor > h.totalInstructions || h.totalInstructions > config.maxInstructions ||
		h.payloadBytes != bytes.size() - sizeof(h) || h.payloadBytes != h.count * sizeof(mt::Instruction) ||
		(maximum && !h.count && h.cursor < h.totalInstructions))
		return fail("Malformed memory trace reply; the outcome is unconfirmed");

	json ranges = json::array();
	for (uint32_t i = 0; i < config.rangeCount; ++i) {
		const auto& range = config.ranges[i];
		const auto& state = h.ranges[i];
		json item = {{"address", HexAddr(range.address)}, {"size", range.size}, {"access", AccessName(range.access)},
			{"state", StopName(state.stopReason)}, {"hits", state.hits}, {"pagePasses", state.pagePasses}};
		if (state.lostHits) item["lostHits"] = state.lostHits;
		if (state.flags & mt::NoPage) item["note"] = "No memory at this address now; it is watched again once there is";
		ranges.push_back(std::move(item));
	}
	json result = {{"trace_id", std::to_string(h.traceId)}, {"active", active}, {"stop_reason", StopName(h.stopReason)},
		{"incomplete", bool(h.flags & mt::Incomplete)}, {"start", Time(h.startTimestamp, h)}, {"duration_ms", config.durationMs},
		{"max_entries", config.maxInstructions}, {"max_page_passes", config.maxPagePasses}, {"ranges", std::move(ranges)},
		{"total_hits", h.hits}, {"lost_hits", h.lostHits}, {"dropped_hits", h.unlistedHits},
		{"totalInstructions", h.totalInstructions}};
	if (!read) return result;

	json list = json::array();
	for (uint32_t i = 0; i < h.count; ++i) {
		mt::Instruction r{};
		memcpy(&r, bytes.data() + sizeof(h) + i * sizeof(r), sizeof(r));
		if (r.range >= config.rangeCount || !r.hits || !r.access || (r.access & ~3u) || r.stackBytes > mt::kStackBytes)
			return fail("Malformed memory trace instruction");
		const bool thread = r.flags & mt::ThreadValid;
		json registers = json::object(), stack = json::array();
		for (uint32_t n = 0; n < mt::kRegisterCount; ++n)
			if (r.validRegisters & (1u << n)) registers[kRegisters[n]] = HexAddr(r.registers[n]);
		const uint32_t slot = (r.flags & mt::Code32) ? 4 : 8;
		for (uint32_t at = 0; at + slot <= r.stackBytes && stack.size() < 8; at += slot) {
			uint64_t value = 0;
			memcpy(&value, r.stack + at, slot);
			stack.push_back(HexAddr(value));
		}
		json first = Time(r.firstTimestamp, h);
		first["pid"] = thread ? json(r.pid) : json(nullptr);
		first["tid"] = thread ? json(r.tid) : json(nullptr);
		first["cpu"] = r.cpu;
		first["dataAddress"] = (r.flags & mt::DataAddressValid) ? json(HexAddr(r.dataAddress)) : json(nullptr);
		first["registers"] = std::move(registers);
		first["stack"] = std::move(stack);
		json item = {{"instructionAddress", HexAddr(r.address)}, {"range", r.range}, {"hits", r.hits},
			{"access", AccessName(r.access)}, {"mode", (r.flags & mt::KernelMode) ? "kernel" : "user"},
			{"first", std::move(first)}, {"last", Time(r.lastTimestamp, h)}};
		if (r.flags & mt::OtherAddress) item["otherMapping"] = true;
		if (const auto decoded = session_.Disassemble(r.address, 1, (r.flags & mt::Code32) ? 32 : 64); !decoded.empty())
			item["instruction"] = decoded[0].mnemonic;
		list.push_back(std::move(item));
	}
	result["instructions"] = std::move(list);
	result["nextCursor"] = std::to_string(h.nextCursor);
	result["hasMore"] = h.nextCursor < h.totalInstructions;
	return result;
}
} // namespace veh
