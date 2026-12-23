#pragma once
#include "caller_capture_protocol.h"

// Memory trace: which instructions read or write some ranges, for seconds or
// for hours, without stopping anything. Start returns at once; Read may be
// called while the trace runs, Stop ends it and keeps its result readable.
//
// Every distinct instruction is one entry that keeps counting. An entry never
// moves, so a cursor (an entry index) pages through them while they count;
// everything but hits, access and lastTimestamp describes the first access.
//
// A kernel address is watched in every process and system thread, a user
// address in the attached process only.
//
// Clock, stop reasons and register order are the caller capture's. A failed
// Start appends FailureReasonV1 when the connection selected it.
namespace veh::memorytrace {
constexpr uint32_t kVersion = 1, kMaxTraces = 4, kMaxRanges = 16, kMaxRangeBytes = 4096;
constexpr uint32_t kMaxInstructions = 4096, kStackBytes = 64;
constexpr uint32_t kMaxDurationMs = 24 * 60 * 60 * 1000, kMaxPageBytes = 65536;
constexpr uint64_t kKernelHalf = callercapture::v2::kKernelHalf;
using callercapture::Clock;
using callercapture::StopReason; // MaxHits and Buffer do not occur
using callercapture::kRegisterCount;
enum Feature : uint32_t { Available = 1, KernelRanges = 2, PageLimit = 4, SynchronizedClock = 8 };
constexpr uint32_t kFeatures = 15;
enum Access : uint32_t { Read = 1, Write = 2 };
// Incomplete: accesses were lost, or a range ended before the trace did.
// TableFull: accesses of instructions past maxInstructions are only counted.
enum TraceFlag : uint32_t { Active = 1, Incomplete = 2, TableFull = 4 };
// NoPage: the address has no memory now; it is watched again once it has.
enum RangeFlag : uint32_t { NoPage = 1 };
// OtherAddress: the memory was reached through another virtual address.
enum InstructionFlag : uint32_t { ThreadValid = 1, KernelMode = 2, Code32 = 4, DataAddressValid = 8, OtherAddress = 16 };

#pragma pack(push, 1)
struct Range { uint64_t address; uint32_t size, access; }; // within one 4 KB page
struct QueryRequest { uint32_t version; };
struct QueryResponse {
    IpcStatus status;
    uint32_t version, features, maxTraces, maxRanges, maxRangeBytes, maxInstructions, maxDurationMs, maxPageBytes;
    Clock clock;
    uint32_t traceCount, reserved;
    uint64_t clockFrequency;
    uint64_t traceIds[kMaxTraces]; // retained traces, oldest first
    char provider[32], reason[128];
};
struct StartRequest {
    uint32_t version, rangeCount, maxInstructions;
    uint32_t durationMs;    // zero: until Stop
    uint32_t maxPagePasses; // of one range; zero: no limit
    uint32_t reserved;
    Range ranges[kMaxRanges];
};
struct StopRequest { uint32_t version, reserved; uint64_t traceId; };
struct ReadRequest {
    uint32_t version, maxInstructions; // zero returns the summary
    uint64_t traceId, cursor;
    uint32_t maxBytes, reserved; // entire reply including Response
};
struct RangeStatus {
    StopReason stopReason; // Active while it is watched
    uint32_t flags;
    uint64_t hits, lostHits;
    uint64_t pagePasses; // instructions that used the range's page, hits included: the trace's cost
};
struct Response { // followed by Instruction[count]
    IpcStatus status;
    uint32_t version, flags;
    StopReason stopReason;
    uint64_t traceId;
    StartRequest config; // exact accepted config, immutable for this trace
    uint64_t cursor, nextCursor, totalInstructions;
    // Accesses seen; of these lostHits have no record and unlistedHits no entry.
    uint64_t hits, lostHits, unlistedHits;
    uint32_t count, payloadBytes;
    Clock clock;
    uint32_t reserved;
    uint64_t clockFrequency;
    uint64_t startTimestamp, startUtcNs; // one instant on the hit clock and in Unix time
    RangeStatus ranges[kMaxRanges];
};
struct Instruction {
    uint64_t address, hits;
    uint64_t firstTimestamp, lastTimestamp;
    uint64_t dataAddress, pageTable, threadObject;
    uint32_t range, access, flags;
    uint32_t pid, tid, cpu;             // pid/tid: the running thread's, zero unless ThreadValid
    uint32_t validRegisters, stackBytes; // stackBytes: captured bytes of stack[], from RSP
    uint64_t registers[kRegisterCount]; // before the instruction
    uint8_t stack[kStackBytes];
};
#pragma pack(pop)
static_assert(sizeof(Range) == 16);
static_assert(sizeof(QueryResponse) == 248);
static_assert(sizeof(StartRequest) == 280);
static_assert(sizeof(StopRequest) == 16);
static_assert(sizeof(ReadRequest) == 32);
static_assert(sizeof(RangeStatus) == 32);
static_assert(sizeof(Response) == 904);
static_assert(sizeof(Instruction) == 296);
static_assert(offsetof(Response, config) == 24);
static_assert(offsetof(Response, ranges) == 392);
static_assert(offsetof(Instruction, registers) == 88);
} // namespace veh::memorytrace
