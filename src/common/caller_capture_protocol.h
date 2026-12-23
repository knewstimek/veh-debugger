#pragma once
#include "ipc_protocol.h"

// Detailed caller capture is independent of legacy TraceCallers and
// Instrumentation v1. See docs/CALLER_CAPTURE_PROTOCOL.md for normative rules.
namespace veh::callercapture {
constexpr uint32_t kVersion = 1;
constexpr uint32_t kMaxStackBytes = 4096, kMaxRecords = 65536;
constexpr uint32_t kMaxBufferBytes = 64 * 1024 * 1024, kMaxPageBytes = 65536;
constexpr uint32_t kMaxFilters = 8, kMaxDurationMs = 60000, kRegisterCount = 18;
enum Register : uint32_t { Rax, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp,
    R8, R9, R10, R11, R12, R13, R14, R15, Rip, Rflags };
constexpr uint32_t kRegisterMask = (1u << kRegisterCount) - 1;
constexpr uint32_t kRequiredRegisters = (1u << Rsp) | (1u << Rip);
enum Feature : uint32_t { Available = 1, Stack = 2, Filters = 4, X86 = 8, X64 = 16,
    Registers = 32, Timestamp = 64, SynchronizedClock = 128 };
constexpr uint32_t kFeatures = 255;
enum class Clock : uint32_t { None = 0, Tsc = 1, MonotonicNs = 2 };
enum class StopReason : uint32_t { Active = 0, User = 1, MaxHits = 2,
    Duration = 3, Buffer = 4, Detached = 5, Error = 6,
    PagePasses = 7, PageLost = 8, TargetExited = 9 }; // 7..9: version 2 only
enum CaptureFlag : uint32_t { Active = 1, Incomplete = 2, Overflow = 4 };
enum RecordFlag : uint32_t { CallerValid = 1, TimestampValid = 2 };
enum class StackStatus : uint32_t { NotRequested = 0, Complete = 1, Partial = 2, Unreadable = 3 };

#pragma pack(push, 1)
struct QueryRequest { uint32_t version; };
struct QueryResponse {
    IpcStatus status;
    uint32_t version, features, maxStackBytes, maxRecords, maxBufferBytes,
        maxPageBytes, maxFilters;
    Clock clock;
    uint32_t reserved;
    uint64_t clockFrequency, currentTraceId;
    char provider[32], reason[128];
};
struct Filter {
    uint32_t reg, reserved;
    uint64_t mask, expected; // (register & mask) == expected; AND across filters
};
struct StartRequest {
    uint32_t version, stackBytes, bufferRecords, bufferBytes, durationMs, filterCount;
    uint64_t address, maxHits; // zero maxHits/duration disables that boundary, not both
    InstrumentationDataPolicy dataPolicy;
    InstrumentationTransactionPolicy transactionPolicy;
    Filter filters[kMaxFilters];
};
struct StopRequest { uint32_t version, reserved; uint64_t traceId; };
struct ReadRequest {
    uint32_t version, maxRecords; // zero returns summary; details only after stop
    uint64_t traceId, cursor;
    uint32_t maxBytes, reserved; // entire reply including Response
};
struct Response {
    IpcStatus status;
    uint32_t version, flags;
    StopReason stopReason;
    uint64_t traceId;
    StartRequest config; // exact accepted config, immutable for this capture
    uint64_t cursor, nextCursor, totalRecords, matchedHits, filteredHits, lostRecords;
    uint32_t count, payloadBytes;
    Clock clock;
    uint32_t reserved;
    uint64_t clockFrequency;
};
// Each read appends count records, each immediately followed by stackCaptured
// bytes. No padding. recordBytes includes this header and its stack bytes.
struct Record {
    uint32_t recordBytes, flags;
    uint64_t sequence, timestamp;
    uint32_t pid, tid, cpu, addressBits;
    uint32_t validRegisters;
    StackStatus stackStatus;
    uint32_t stackRequested, stackCaptured;
    uint64_t functionAddress, callerAddress;
    uint64_t registers[kRegisterCount];
};
#pragma pack(pop)
static_assert(sizeof(QueryRequest) == 4);
static_assert(sizeof(QueryResponse) == 216);
static_assert(sizeof(Filter) == 24);
static_assert(sizeof(StartRequest) == 240);
static_assert(sizeof(StopRequest) == 16);
static_assert(sizeof(ReadRequest) == 32);
static_assert(sizeof(Response) == 336);
static_assert(sizeof(Record) == 216);
static_assert(offsetof(Response, config) == 24);
static_assert(offsetof(Record, registers) == 72);

// Version 2, on the same four commands: several captures at once, kernel
// entries, a page-pass limit, the thread and time base of each hit, and reads
// while a capture is active. StopRequest and ReadRequest keep their layout with
// version = 2. Version 1 is unchanged; a backend serves both.
namespace v2 {
constexpr uint32_t kVersion = 2, kMaxCaptures = 16;
constexpr uint32_t kMaxDurationMs = 24 * 60 * 60 * 1000;
constexpr uint64_t kKernelHalf = 0xFFFF800000000000ULL;
enum Feature : uint32_t { KernelScope = 256, PageLimit = 512, ThreadIdentity = 1024 };
constexpr uint32_t kFeatures = callercapture::kFeatures | KernelScope | PageLimit | ThreadIdentity;
// Process: a user-mode entry, in the attached process only. Kernel: a
// kernel-mode entry, whatever process or system thread runs it.
enum class Scope : uint32_t { Process = 0, Kernel = 1 };
enum RecordFlag : uint32_t { ThreadValid = 4, KernelMode = 8 };
constexpr uint32_t kRecordFlags = 15;

#pragma pack(push, 1)
struct QueryResponse {
    IpcStatus status;
    uint32_t version, features, maxStackBytes, maxRecords, maxBufferBytes,
        maxPageBytes, maxFilters;
    Clock clock;
    uint32_t maxCaptures, captureCount, reserved;
    uint64_t clockFrequency;
    uint64_t traceIds[kMaxCaptures]; // retained captures, oldest first
    char provider[32], reason[128];
};
struct StartRequest {
    uint32_t version, stackBytes, bufferRecords, bufferBytes, durationMs, filterCount;
    uint64_t address, maxHits; // zero maxHits/duration disables that boundary, not both
    InstrumentationDataPolicy dataPolicy;
    InstrumentationTransactionPolicy transactionPolicy;
    Scope scope;
    uint32_t maxPagePasses; // zero: no limit
    Filter filters[kMaxFilters];
};
struct Response {
    IpcStatus status;
    uint32_t version, flags;
    StopReason stopReason;
    uint64_t traceId;
    StartRequest config; // exact accepted config, immutable for this capture
    uint64_t cursor, nextCursor, totalRecords, matchedHits, filteredHits, lostRecords;
    uint64_t pagePasses; // instructions of the entry's page run under the monitor
    uint32_t count, payloadBytes;
    Clock clock;
    uint32_t reserved;
    uint64_t clockFrequency;
    uint64_t startTimestamp, startUtcNs; // one instant on the hit clock and in Unix time
};
struct Record { // followed by stackCaptured bytes, as in version 1
    uint32_t recordBytes, flags;
    uint64_t sequence, timestamp;
    uint32_t pid, tid, cpu, addressBits; // pid/tid: the running thread's, zero unless ThreadValid
    uint32_t validRegisters;
    StackStatus stackStatus;
    uint32_t stackRequested, stackCaptured;
    uint64_t functionAddress, callerAddress, threadObject, pageTable;
    uint64_t registers[kRegisterCount];
};
#pragma pack(pop)
static_assert(sizeof(QueryResponse) == 344);
static_assert(sizeof(StartRequest) == 248);
static_assert(sizeof(Response) == 368);
static_assert(sizeof(Record) == 232);
static_assert(offsetof(Response, config) == 24);
static_assert(offsetof(Record, registers) == 88);
} // namespace v2
} // namespace veh::callercapture
