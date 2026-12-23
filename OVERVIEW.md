# Project Overview

Windows VEH(Vectored Exception Handler) debugger with DAP + MCP support.
Injects a DLL into the target process; the DLL registers a VEH handler for breakpoints/stepping.
An adapter EXE communicates with the DLL over Named Pipe IPC and speaks DAP to VSCode (or any client).

## Module identity and address selection

Module enumeration and named-symbol candidates expose image bases, paths and PE address widths when reported by the backend. Unknown widths remain unknown. Bounded searches refuse ambiguous automatic selection; `module_base` or `0xBASE!Function` selects an exact current image. Legacy module records remain compatible, while extended metadata and scoped searches require explicit backend capabilities. Image selection does not change the session address width or execution mode.

Analysis annotations are frontend-owned JSON metadata managed through existing MCP inspection tools. A selected directory is remembered, edits use lock/revision/atomic replacement, and backing-image identity plus RVA controls automatic binding. Unverifiable identities remain explicit unbound records. See [analysis notes](docs/ANALYSIS_NOTES.md).

Inspection keeps process image width separate from the negotiated stopped register context ([v1 contract](docs/REGISTER_CONTEXT.md)). MCP disassembly needs only an address for the current stop; other addresses default to process width, with mutually exclusive `threadId`/`address_bits` overrides. Each request owns its decoder and reports `addressBits`. Stack replies preserve `frameBase` and `returnAddress`; caller-local lookup uses that frame's address and base together. Omitted/zero local addresses select the top frame, malformed explicit addresses fail before IPC, and successful empty scopes stay distinct from backend failures.

## Architecture

```
 VSCode / DAP Client              Claude / AI Agent
     |  DAP (stdin or TCP)            |  MCP (stdin, JSON-RPC 2.0)
     v                                v
 veh-debug-adapter.exe           veh-mcp-server.exe
     |  Named Pipe IPC                |  Named Pipe IPC
     +---------> veh-debugger.dll (vcruntime_net.dll) <---------+
                 (inside target process)
```

- **Adapter** (`src/adapter/`): DAP protocol handler, DLL injection, PDB symbol engine
- **DLL** (`src/dll/`): VEH handler, breakpoint/stepping, pipe server, stack walking
- **Semantic trace**: bounded blocks/edges, register deltas, memory reads/writes, conservative dependency bitsets, conditions, region metadata, and exception continuations
- **MCP** (`src/mcp/`): MCP server with bounded eager profiles and a lazy toolbox gateway exposing the complete debugger operation surface to AI agents
- **Remote MCP** (`src/remote/`): resident backend/host-process owner; pinned TLS and one nonce/HMAC authentication per connection; bounded reconnect, exact agent-exit monitoring and terminal lifecycle handling
- **Common** (`src/common/`): IPC protocol definitions, logger

The diagram shows the default local VEH path. Omitting both `backend` and
`agent` in MCP launch/attach selects it. A registered remote profile routes the
same IPC through `TcpIpcTransport` to `veh-remote-runner.exe`, which starts the
backend on the analysis VM. A VirtualBox/WHPX runner belongs on the analysis
host VM, outside the inner guest. Guest launch remains unsupported. See
[remote transport](docs/REMOTE_TRANSPORT.md) for configuration and lifetime limits.

## Key Files

| File | Role |
|------|------|
| `src/adapter/dap_server.cpp/h` | Main DAP request/event handler (~2500 lines) |
| `src/adapter/injector.cpp/h` | CreateProcess + DLL injection (CRT/NtCreate/Hijack/APC, launch-only import table, WoW64) |
| `src/common/preload_import.h` | Import-table block header shared by the injector and the DLL's optional directory restore |
| `src/adapter/symbol_engine.cpp/h` | Adapter-side PDB loader (O(1) StepOver via SymGetLineFromAddrW64) |
| `src/adapter/ipc_transport.h` | Backend-neutral IPC transport interface shared by the adapter and MCP server |
| `src/adapter/pipe_client.cpp/h` | Named Pipe IPC client (SendAndReceive, event callbacks) |
| `src/adapter/tcp_ipc_transport.cpp/h` | Authenticated remote work connection and IPC byte transport |
| `src/common/remote_channel.cpp/h` | Pinned Schannel TLS, private-file token loading and nonce/HMAC authentication |
| `src/remote/main.cpp`, `work_owner.cpp/h` | Resident admission, backend lifetime, launch ownership and reconnect leases |
| `src/adapter/transport.cpp/h` | DAP transport layer (stdin/stdout + TCP accept) |
| `src/adapter/disassembler.h` | IDisassembler interface + Zydis/Simple backends |
| `src/dll/veh_handler.cpp/h` | VEH exception handler (INT3, SINGLE_STEP, HW BP) |
| `src/dll/syscall_resolver.cpp/h` | ntdll stub copy + TEB direct access (WinAPI BP immunity) |
| `src/dll/breakpoint.cpp/h` | SW breakpoint management + MaskBreakpointsInBuffer |
| `src/dll/hw_breakpoint.cpp/h` | Hardware breakpoint (DR0-DR3) management |
| `src/dll/pipe_server.cpp/h` | Named Pipe IPC server (DLL side) |
| `src/dll/dllmain.cpp` | DLL entry, LdrRegisterDllNotification for module events |
| `src/dll/stack_walk.cpp/h` | StackWalk64, local variables, address symbolization, and PDB type layout (DisplayType) |
| `src/dll/memory.cpp/h` | Memory read/write/alloc, memory map, masked pattern search |
| `src/dll/value_scan.cpp/h` | Value scan sessions: immutable RAM/file generations, baseline undo and backend worker events (see docs/VALUE_SCAN.md) |
| `src/dll/threads.cpp/h` | Thread enumeration, pause/resume, freeze/thaw |
| `src/mcp/assembler.cpp/h` | Text assembler for `veh_assemble` (AsmJit + AsmTK, x86 back end) |
| `src/common/ipc_protocol.h` | All IPC command/event/struct definitions (shared) |
| `src/common/logger.h` | Logging utility |
| `src/mcp/debug_session.cpp/h` | DebugSession class - pure C++ IPC wrapper, no JSON dependency |
| `src/mcp/mcp_server.cpp/h` | MCP JSON-RPC server; one `ToolDef` table holds each tool's handler, category, eager profiles, nested-call permission, and schema (delegates to DebugSession) |
| `src/mcp/batch_executor.cpp/h` | `$ref` resolution and if/loop/for_each for `veh_batch`, targeted-capture setup, and breakpoint actions; every step dispatches through the same tool table |
| `src/mcp/installer.cpp/h` | Auto-install to Claude/Cursor/Windsurf/Codex configs |
| `docs/DEVELOPMENT_TOOLS.md` | Reusable MCP scenario, trace validator, parity, and IPC-compatibility tool catalog |

## IPC Protocol

Named Pipe (`\\.\pipe\dotnet-diagnostic-{pid}`), binary framed:

```
[IpcHeader: command(u32) + payloadSize(u32)] [payload bytes...]
```

- **Commands** (Adapter -> DLL): `0x0001`-`0x00FF` - request/response, synchronous
- **Events** (DLL -> Adapter): `0x1000`+ - async push, dispatched via callbacks
- **Backend rule**: anything that depends on target state (memory search/map/scan,
  symbols, thread freeze) is an IPC command served inside the target, never a
  client-side loop over `ReadMemory`, so another backend (driver/hypervisor) can
  implement the same command. Pure computation (`veh_assemble`) stays client-side.
- **Response format**: Most commands return `reinterpret_cast<T*>(data)` directly
  - Exception: `ReadMemory` returns `IpcStatus(4 bytes) + raw data` (offset required!)

### Key Commands
| Range | Commands |
|-------|----------|
| 0x0001-0x0005 | Breakpoint set/remove (SW + HW) |
| 0x0010-0x0016 | Execution control (Continue, StepOver/Into/Out, Pause) |
| 0x0020-0x0027 | State queries and restore (Threads, StackTrace, Registers, atomic SetRegisters, stopped-context query, FreezeThread) |
| 0x0030-0x0031 | Memory read/write |
| 0x0040-0x0044 | PDB symbol resolution (SourceLine, Function, EnumLocals, Symbolize, DisplayType) |
| 0x0050 | TraceCallers (lock-free ring buffer collection) |
| 0x0060-0x0066 | Memory management (AllocateMemory, FreeMemory, ExecuteShellcode, QueryMemoryMap, SearchMemory, ProtectMemory, ValueScan) |
| 0x0070-0x0075 | Dynamic tracing (TraceRegister, TraceMemory, ResolveImport, TraceCalls, TraceBasicBlocks, TraceMemoryCollect) |
| 0x00F0/0x00FF | Lifecycle (Detach, Shutdown) |
| 0x00FC | GetCapabilities: backend kind, capability flags, per-command support bitmap. An out-of-process server of this protocol is started as `<agent> --pid <pid> --pipe <name>` (`veh_attach` `agent` or a name in `veh-backends.json`) and must be the process serving that pipe; unimplemented commands answer `IpcStatus::Unsupported` |

Guest external sessions use explicit `target_scope=guest` and additive
`kCapGuestTarget`/`GetTargetInfo` (0x00FD, exact 16-byte status/scope/PID/addressBits).
Guest attach defers host target handles until scope is validated, then uses
backend-provided bitness without host handles/monitoring. Metadata failure
rejects attach; guest launch rejects before host creation or session replacement.
Guest stop-event ownership must be checked by the authenticated backend, not
host Toolhelp or synchronous IPC from the event reader. Discovery, guest launch,
stop/trace support depend on separately implemented backend operations.

`TraceMemoryCollect` (0x0075) performs timed memory-access aggregation inside the
backend. On VEH it uses one hardware data-breakpoint slot and records post-access
IP/registers without a debugger stop on each collected hit. Results aggregate
counts by reported IP, retain first-hit thread/registers and report dropped hits
when the entry table is full. `readwrite` combines reads and writes; it does not
classify them separately. `TraceMemory` (0x0071) remains the first-write command.
`GetCapabilities` advertises commands and flags, not maximum, used or remaining
breakpoint slots; numeric resource limits must not be inferred from those flags.
A full backend breakpoint table may return `IpcStatus::LimitReached` (5); MCP
breakpoint handlers preserve the capacity failure in their error message. Older
peers may still return a generic error, which must not be interpreted as exhaustion.

### Key Events
| Code | Event |
|------|-------|
| 0x1001 | BreakpointHit (includes RegisterSet for condition eval) |
| 0x1002 | StepCompleted |
| 0x1003 | ExceptionOccurred |
| 0x1004-0x1005 | Thread created/exited |
| 0x1006-0x1007 | Module loaded/unloaded |
| 0x1008 | ProcessExited |

## Threading Model

### Adapter (dap_server)
- **Main thread**: DAP request processing
- **Reader thread**: Pipe IPC reader - receives events/responses from DLL
  - Events (>=0x1000): dispatched via callbacks (OnBreakpointHit, OnStepCompleted, etc.)
  - Responses (<0x1000): matched by `expectedCommand_` and signaled via condvar; mismatched (stale) responses are dropped
  - On reader thread exit: sets `responseAborted_` flag to wake up any blocked SendAndReceive caller
  - **CRITICAL**: Never call SendAndReceive from event callbacks (deadlock!)
- **Note**: Pause uses `SendAndReceive` (waits for ack), not fire-and-forget `SendCommand`

### DLL (veh_handler)
- **VEH handler thread**: Whichever thread hits the exception
- **Pipe server thread**: Reads commands, dispatches handlers
  - Registered as internal thread via `ThreadManager::RegisterInternalThread()`
  - Filtered out of `EnumerateThreads`/`GetContext`/`SuspendThread`/`SetContext` (deadlock prevention)
- **TlsAlloc PendingRearm**: VEH state is per-thread (TlsAlloc, ManualMap-safe); pipe server communicates via `stepFlags_` map
- **SyscallResolver**: All WinAPI calls in VEH path replaced with ntdll stub copies (RWX page) + TEB direct reads. Immune to user BPs on VirtualProtect, FlushInstructionCache, GetCurrentThreadId, TlsGetValue etc.

## Page data breakpoints

The optional local VEH [page-watch manager](docs/PAGE_BREAKPOINTS.md) owns original protections/reference counts per private data page and TF leases per faulting thread. It rearms guards while hits are parked, opens one instruction on continue, and restores before consuming its own step. Existing SW/HW stops and target exceptions retain their paths. Coverage is explicitly best effort because page permissions are process-wide; this mode neither reserves DR slots nor requires hypervisor backends to implement it. Existing data-breakpoint MCP handlers carry the optional method through direct/batch/actions.

## Stepping Mechanism

### VEH Single-Step Flow
1. BP hit -> save originalByte, write INT3 (0xCC)
2. On INT3 exception: restore originalByte, set TF (Trap Flag) in EFLAGS
3. SINGLE_STEP exception: re-install INT3; a step requested at the BP ends here (StepCompleted)

A hypervisor that intercepts CPUID raises the trap after it one instruction late. Where the exception or continue
handler resumes a thread with TF at a CPUID, it runs the CPUID itself (thread's leaf/subleaf) and handles the
single-step trap at the next instruction (`StepCpuids`), so every TF user (steps, BP rearm, traces, page watches)
sees one instruction per trap; a trap nothing of the debugger takes restores the context and leaves the CPUID to
the processor.

### StepOver (F10) - Two Paths
```
OnNext
+-- PDB path (SymbolEngine::GetCurrentLineRange success)
|   +-- temp BP at nextLineAddress -> Continue  [O(1), 3 IPC calls]
+-- Fallback (no PDB or edge case)
    +-- Single-step + auto-step in same line + CALL skip  [O(n)]
```

### StepIn (F11)
- Single step via IPC, auto-step while on same source line (skip prologue/nop)

### StepOut (Shift+F11)
- Read return address from stack -> temp BP at return address -> Continue

## TraceCallers

Standard VEH mode records which code paths call a given function by placing a trace BP and collecting callers. Optional detour mode uses the existing [instrumentation contract](docs/INSTRUMENTATION.md). Detailed mode uses the separate [caller-capture contract](docs/CALLER_CAPTURE_PROTOCOL.md) for backend-collected hit-time integer registers and raw stack prefixes, register filters, hit/time/storage limits, immutable pages and file export. Both optional modes require backend support and preserve target execution state; complete unwinding is not implied.

### Mechanism (standard VEH mode)
1. `StartTrace(address)` sets `traceAddress_` (atomic)
2. INT3 hit at trace address -> VEH handler reads caller, writes to lock-free ring buffer, auto-continues (no stop)
3. After `duration_sec`, `StopTrace()` + `GetTraceResults()` aggregates ring buffer into `{caller -> hitCount}` map

### Caller Resolution (platform-dependent)
- **x64**: `RtlVirtualUnwind` + `RtlLookupFunctionEntry` -- uses PE unwind tables (`.pdata`) to unwind one frame. Accurate regardless of BP position within the function. Both APIs are lock-free kernel functions, safe inside VEH handler.
- **x86**: Reads `[ESP]` directly -- only accurate when BP is at function entry point (before prologue modifies ESP). No `.pdata` equivalent on x86; frame-pointer-based walking (`[EBP+4]`) is unreliable with `/Oy` (frame pointer omission, default in Release).

### Internal Thread Exclusion
- DLL's pipe server thread (`internalTid_`) is excluded from trace collection
- Without this, the IPC thread hitting the trace BP would delay pipe command processing
- Implemented via `atomic<uint32_t> internalTid_` check in VEH handler (lock-free)

### Design Constraints (VEH handler context)
- No mutex, no heap allocation (deadlock risk if BP hits inside malloc/HeapAlloc)
- Lock-free ring buffer: `traceBuffer_[65536]` + `atomic<uint32_t> traceWriteIdx_`
- `__try/__except` wrapper for stack read (guard against invalid ESP/RSP)

## TraceBasicBlocks

Single-steps one VEH-stopped thread inside a bounded address range while all
storage is allocated before resume. The VEH path updates fixed-size open-addressed
block/edge tables and, by default, captures snapshots only for initial entry and newly
observed edges; it performs no JSON work or heap allocation.

Responses declare aggregate schema version 4, mode, and the selected OS thread.
The IPC reuses reserved prefix fields for an explicit wire version and request/header
size. A current peer also recognizes schema-v3 and schema-v4 payload lengths and
serializes the matching legacy response header, keeping the following variable
arrays at the offset expected by each caller. Current start failures return a typed
reason together with stopped/context availability, normalized IP/range, and decode
status/count; legacy peers retain their original result shape.
Wire v11 adds `collect_snapshots=false` (actual register/stack capture and buffer
suppression) and `compress_paths=true` (lossless observed path repeats).
The latter requires code capture, excludes ordered memory/register events and
target windows, and uses fixed32-event suffix/pending storage. It preserves exact
sequence stride, branch choices and repetitions; gaps, exceptions, unknown code
and observed version changes terminate runs. Partial tails remain raw.
Inline schema3 and compressed file schema2 use immutable Repeat markers.
TF exception counts are unchanged. Capability bit6 and exact response policy
receipts gate new options; default requests retain wire10 compatibility.
The VEH implementation refuses active HW breakpoints for new-policy captures.
Known instruction metadata is not redecoded at every step, so arbitrary concurrent
self-modifying code remains outside the fidelity guarantee.
See [backend adoption](docs/DEVELOPMENT_TOOLS.md#backend-adoption-checklist)
for wire fields, counting rules and qualification requirements.

Optional `collect_events` appends event-schema-v1 records for the initial block
entry and every observed block transition. Each record carries the trace-step
sequence and thread ID. The default inline mode preallocates a bounded array;
exhausting `max_events` marks that ordered stream incomplete without stopping
aggregate collection. This is block-transition ordering rather than
instruction-level history.

Optional `collect_memory_events` implies ordered block events and preallocates an
independent per-occurrence memory-event array. Each successful modeled read/write
uses the same trace-step sequence as block/code events and records the OS thread,
instruction, effective address, size, logical access index, observed values, and
dependency mask. Exhaustion increments an exact dropped count while aggregate
collection continues. REP, wide, segmented, inaccessible, and faulting operations
retain the existing explicit unsupported/incomplete boundaries.

Optional `collect_register_events` also implies ordered block events and
preallocates an independent instruction-occurrence array. Each normally completed
instruction in the active collection window retains the shared trace-step sequence,
OS thread ID, instruction address, and before/after values for changed GPRs, SP,
and flags. An empty delta still records an occurrence. Faulting instructions are
left to the exception stream because they have no normal post-instruction state.
Exhausting `max_register_events` increments an exact dropped count while aggregate
collection continues and marks the ordered register stream incomplete.

Process MCP results default to `output_mode="file"` independently of the backend
wire format. The host writes a generated JSON/JSONL artifact when `output_file` is
omitted and returns the existing bounded receipt. Explicit `output_mode="inline"`
returns the full prior JSON shape up to 64KiB; larger replies return a file
receipt whose JSON artifact contains the full result. Direct, batch and breakpoint actions share this
policy; callers own retained files. Result storage does not remove inline event
caps or enable unsupported remote data pipes. Long ordered captures still require
explicit, backend-supported `events_output="file"`. KD uses its separate capture
artifact policy. KD `run_peer_cpus=true` explicitly enables a separately negotiated
v2 policy; collection stays on the selected CPU, with peers halted between chunks
and at termination. Unknown code/completion ends incomplete and preserves raw facts.
See `docs/KD_TRACE_PROTOCOL.md`.

Hardware collection extends the same tool with `collect_hardware_events` and
`hardware_kinds` (CR/MSR/scalar I/O), defaulting off. The built-in VEH DLL does
not advertise it. Process capture negotiates IPC0x76 then sends IPC0x77 with
the exact wire10 request. Host/process HV connections also use this capability
path; kernel-range process capture depends on the backend's advertised modes.
KD independently negotiates `qTraceHW:cap1`; it never carries process IPC.
`src/mcp/kd_hardware_capture.cpp` validates both paginated instruction/event
streams and flushes both files before a paired resume ACK, then releases the
terminal backend buffer after artifacts and a bounded receipt are ready.
Instructions use VEHKDHW1, hardware events use schema3 .vte. Offline
read_capture/read_events/analyze_events share direct, batch and action handlers;
whole-machine execution stays direct-only. Exact strings, null unknowns, scope
exits and lower bounds survive partial captures. See
`docs/TRACE_HARDWARE_PROTOCOL.md` and `docs/KD_HARDWARE_TRACE_PROTOCOL.md`.

Wire v10 adds opt-in `events_output="file"` streaming for all three ordered event
kinds. In this mode the DLL omits the inline arrays and writes typed records in
emission order through four fixed buffers allocated at trace start. A dedicated
writer thread frames and hashes chunks over a private pipe; when all buffers are
full, the traced thread waits for the writer rather than dropping an event. The
result reports that wait time. The portable schema-1 `.vte` file has an 88-byte
header with entry sizes and per-kind counts followed by typed, length-prefixed
records. Its only capture bound is `max_event_file_bytes` (4 GiB default and
maximum); a limit ends event capture before the next record, leaving a valid file
and an explicit `size_limit` truncation reason. Existing inline wire responses and
per-kind caps are unchanged when file mode is absent. The target-window pre-trigger
ring stays inline because it intentionally evicts older records; occurrence windows
remain compatible with file streaming.

Wire v9 adds an opt-in `target_window` containing an address, one-based occurrence,
and bounded pre/post instruction counts. Before the match, ordered block, memory,
and register arrays operate as circular buffers and evict records older than the
pre-window without counting those intentional evictions as drops. At the match,
inline code versions are compacted to those referenced by retained events and
aggregate tables are reset; the response therefore distinguishes bounded pre/post
ordered evidence from trigger/post-trigger aggregate summaries. Capacity loss in
the basic ordered stream has its own exact dropped count.

Optional `collect_code` implies ordered events and preallocates separate byte and
version budgets. At each observed block transition the DLL snapshots the decoded
block region, deduplicates `(block, bytes)` versions, and places the version id on
the corresponding event-schema-v2 record. Budget exhaustion marks code capture
incomplete without stopping aggregate collection, so runtime bytes remain usable
evidence for self-modifying code without pretending the post-trace image is equal.

The default inline mode preserves the original response layout and caps cumulative
version bytes at 16 MiB. Optional file mode raises the bounded budget to 400 MiB
without placing the byte blob in the control response. The VEH thread appends packed
artifact records to a preallocated SPSC ring; a dedicated writer sends 256 KiB–8 MiB
frames over a tokenized one-shot data pipe while MCP writes a delete-on-close partial
file. Successful completion publishes a hard link (or a copy on filesystems without
hard links), verifies SHA-256, and returns only artifact metadata. A killed MCP drops
the partial link automatically. Slow consumers never cause unbounded growth: ring
exhaustion waits for the writer, while transfer failure marks code capture incomplete
and aggregate trace collection continues. Artifact schema 1 uses a fixed 64-byte little-endian
header, 48-byte version records, and 64-bit byte/record offsets so analysis is not
tied to Windows or target pointer width.

### Analysis boundary

The injected debugger is a bounded runtime-observation engine: it records measured
blocks, transitions, state changes, memory observations, exceptions, and explicit
incompleteness. VM-specific conclusions such as dispatcher identification,
VIP/VSP inference, handler semantics, virtual CFG recovery, symbolic validation,
and IR generation belong in an external analyzer. Keeping that boundary avoids
embedding assumptions about a particular protector or virtual machine in the
debugger protocol.

The response contains unique block/edge hit counts, ranked hot blocks/edges, and
the source instruction for each edge. Calls and unconditional branches whose
decoded target operand is a register or memory location are marked indirect and
grouped by instruction with their runtime targets and hit counts. For each first-
observed edge, the MCP layer compares the source block's entry snapshot with the
edge destination snapshot and emits changed general registers and flags as a
block-level `register_delta`. RIP/EIP is omitted from the delta because it changes
on every edge and adds no state-transition signal.

Optional memory-write collection decodes at most two writable memory operands per
instruction before resume. The VEH path resolves their effective addresses from
the pre-instruction context and copies up to 16 before bytes; the following TF
event copies after bytes and inserts the transition into a preallocated hash
table. Identical `(instruction, address, before, after)` transitions are counted,
and capacity loss is surfaced as `memory_writes_truncated`. REP operations, wider
operands, FS/GS-relative operands, and inaccessible values increment
`unsupported_memory_writes`. After the thread is parked, the pipe thread may use
`VirtualQuery` safely to classify executable destinations and correlates write
step numbers with later instruction/edge steps to report write-to-execute links.

Trace conditions are parsed by the MCP layer into fixed `TraceCondition` records
(up to four homogeneous AND/OR comparisons). The VEH callback evaluates only the
compiled operands against `CONTEXT` or an SEH-protected register-relative memory
read. `filteredSteps` and `startConditionMet` make skipped windows observable.
Post-processing caches `VirtualQueryEx` regions and labels pointer-like values as
image/mapped/private/stack plus protection and guard state. It also emits measured
re-entry summaries (`loop_folds`) rather than assigning VM dispatcher semantics.
These hit-count summaries do not preserve path order; the optional Repeat stream
above encodes consecutive observed paths and is a separate facility.
Exception edges retain a fault snapshot, optional fault address, continuation
snapshot, and hit count. Windows does not expose the executed SEH handler through
this continue callback, so no speculative handler address is returned.

## Session-local Checkpoints

`veh_checkpoint_create` stores one VEH-stopped thread's GPR/flags (and x64 XMM)
plus up to 16 explicitly selected committed ranges. A checkpoint is owned by the
current MCP debug-session generation, with limits of 16 MiB per checkpoint, 16
checkpoints, and 64 MiB total. It is cleared on detach, terminate, or relaunch.

Restore first validates each range's allocation base/type/bounds and builds a
current-memory rollback image. It writes selected ranges, atomically replaces the
stored VEH context through `SetRegisters`, and rolls memory back if either stage
fails. Segment/debug registers, other threads, allocation/heap metadata, handles,
kernel objects, files, and sockets are intentionally outside the contract. A
compatible allocation recreated at exactly the same address cannot be reliably
distinguished by Windows metadata; callers should recreate a checkpoint after
mapping churn. `veh_checkpoint_diff` reports GPR/flags, x64 XMM indices, and at
most 1024 changed byte spans. These checkpoint operations are available in `veh_batch`
and breakpoint actions.

## SyscallResolver (WinAPI BP Immunity)

VEH handler path must not call any WinAPI that a user might set a breakpoint on.
If VirtualProtect has a BP, the INT3 inside PatchByte triggers VEH reentry -> crash.

### Solution: ntdll Stub Copy
1. `Initialize()`: For each ntdll function (NtProtectVirtualMemory, NtFlushInstructionCache, NtWaitForSingleObject, NtCreateEvent, NtClose, NtSetEvent):
   - `GetProcAddress` -> get original stub address
   - `DecodeInsn` loop (built-in x86/x64 length decoder) -> find `ret` instruction -> determine stub size
   - Extract SSN from `mov eax, imm32` (opcode 0xB8)
   - `memcpy` stub to pre-allocated RWX page (VirtualAlloc PAGE_EXECUTE_READWRITE)
2. Wrapper functions call the copied stubs instead of originals
3. If stub copy fails, falls back to `GetProcAddress` direct call (ntdll, not kernel32)

### TEB Direct Reads
These WinAPI functions are replaced with inline TEB field access (no function call at all):
- `GetCurrentThreadId()` -> `__readgsdword(0x48)` (x64) / `__readfsdword(0x24)` (x86)
- `TlsGetValue(index)` -> `TEB.TlsSlots[index]` (index < 64) or `TEB.TlsExpansionSlots[index-64]`
- `TlsSetValue(index, val)` -> same TEB write
- `GetLastError()` -> `TEB.LastError`

### Development Rules (VEH handler path)
**VEH handler + breakpoint.cpp PatchByte 경로에서 반드시 지켜야 할 규칙:**
1. **WinAPI 직접 호출 금지** -- 사용자가 해당 함수에 BP를 걸면 VEH 재진입 crash
   - syscall 필요 시: `SyscallResolver::Instance().XXX()` 사용 (ntdll 스텁 복사본)
   - 새 syscall 추가 시: `syscall_resolver.h`에 typedef + 멤버, `CopyOneStub` entries에 추가
2. **TEB 직접 접근 함수 사용** -- `syscall_resolver.h`에 정의됨:
   - `SafeTlsGetValue(index)` / `SafeTlsSetValue(index, val)` -- TlsGetValue/SetValue 대체
   - `SafeGetLastError()` -- GetLastError 대체
   - `GetTebPtr()` -- TEB 포인터 획득
   - GetCurrentThreadId: `__readgsdword(0x48)` (x64) / `__readfsdword(0x24)` (x86) 인라인
3. **새 ntdll 함수 추가 절차**: `syscall_resolver.h`에 FnXxx typedef + pfnXxx_ 멤버 -> `Initialize()`의 entries 배열에 추가 -> 래퍼 함수 구현 (폴백 포함)

### Known Limitations
- `std::mutex::lock()` (CRT) internally calls `RtlEnterCriticalSection` which may call `GetCurrentThreadId` -- cannot be replaced without removing mutex usage from VEH path
- `KiUserExceptionDispatcher` (ntdll) is the OS exception dispatch entry point -- structurally impossible to bypass, but also impossible to safely BP (any debugger would infinite-loop)

## Detach / Re-attach

### Local attach by executable name

DAP `attach` and MCP `veh_attach` can use a case-insensitive `processName` for a
new local instance. A shared Windows process scan records the existing matching
PIDs and excludes them for the duration of the request. A single monotonic
deadline covers process discovery and loader readiness. A unique new match
enters the normal PID-based attach flow once its module snapshot includes
`kernel32.dll`. Multiple new matches in a scan require an explicit PID.

### Detach Flow
1. `RemoveAll()` -- restore original bytes for all SW BPs
2. `HwBreakpointManager::RemoveAll()` -- clear DR0-DR7
3. `ResumeAllStoppedThreads()` -- signal all waiting threads
4. `Uninstall()` -- remove VEH handler
5. `ThreadManager::ResumeAll()` -- OS-level resume
6. Pipe: `DisconnectNamedPipe` -> outer loop waits for new client

### Forced Resume Safety
When threads are stopped in the VEH handler (WaitForSingleObject) and detach occurs:
- `ResumeAllStoppedThreads()` clears `stoppedContexts_` before signaling events
- Woken threads detect missing context entry -> clear TF (Trap Flag) and `pendingRearm_`
- Prevents SINGLE_STEP exception after VEH uninstall (which would crash the target)

### Re-attach Flow
1. New client connects to existing pipe
2. `VehHandler::Install()` -- re-register VEH handler
3. Ready event sent
4. New BP commands work normally (clean BreakpointManager state)

## Concurrency Guards

| Mutex | Protects |
|-------|----------|
| `steppingMutex_` | steppingMode_, steppingThreadId_, steppingInstruction_, stepOverTempBp*, stepStartLine/File |
| `breakpointMutex_` | breakpointMappings_, functionBpMappings_, instrBpMappings_, dataBreakpointMappings_ |
| `frameMutex_` | storedFrames_, nextFrameId_, frameIdMap_ |
| `sendMutex_` | DAP message serialization |
| `exceptionMutex_` | lastException* fields |

Pattern: reader thread copies state under lock, then uses local copy outside lock.

## Launch Flow
1. `CreateProcess` + `CREATE_SUSPENDED`
2. DLL injection (auto-selects method based on target bitness/protection)
   - `importTable`: prepend a descriptor (ordinal 1, `veh_dll.def`) in a block allocated above the image, then a remote thread runs process initialization. That thread is not awaited (a static DLL's thread-start hook may hold it); the launch waits up to 15 s for the DLL's pipe and stops waiting when the target exits. The main thread stays suspended. The block header (`preload_import.h`) keeps the original directory; with `restoreImports` the DLL writes it back in `DllMain`, after the loader has bound every static import.
3. Wait for DLL "Ready" event on pipe
4. `configurationDone` -> resume main thread

## Build
```bash
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
cmake -B build32 -G "Visual Studio 17 2022" -A Win32
cmake --build build32 --config Release --target veh-debugger
```

Output: `build/bin/Release/` -> `veh-debug-adapter.exe`, `vcruntime_net.dll`, `veh-mcp-server.exe`; `build32/bin/Release/` -> `vcruntime_net32.dll`

Deploy to: `~/.vscode/extensions/knewstimek.veh-debugger-{version}/bin/`

See `RELEASING.md` for the version synchronization, validation, packaging, and publishing procedure.

## Logging & Diagnostics

The release build produces **no log files by default**. Two opt-in mechanisms:

### Runtime log (`--log`)
Pass `--log=FILE` and optionally `--log-level=LEVEL` to the adapter:
```bash
veh-debug-adapter.exe --log=C:\tmp\adapter.log --log-level=debug
```
Levels: `debug`, `info` (default), `warn`, `error`.
In VSCode, set `logFile` / `logLevel` in launch.json:
```json
{ "type": "veh", "logFile": "C:\\tmp\\adapter.log", "logLevel": "debug" }
```

### Compile-time trace (`VEH_DAP_TRACE`)
Enabled via CMake flag - logs raw DAP request/response JSON to a fixed file:
```bash
cmake -B build -DVEH_DAP_TRACE=ON
```
Output: `C:\tmp\veh_dap_trace.log` (REQUEST, setBreakpoints, setInstructionBreakpoints)

### DLL-side logging
Injected DLL file/stderr logging is disabled by default, so it does not create
`veh_dll_<pid>.log` in the target working directory.
A few critical paths also use `OutputDebugStringW` - view with DebugView (Sysinternals).

## Test

Run the whole suite with `tools/run_tests.py` (files run in parallel, longest first;
per-file timeout, duration table, and cleanup of exactly the processes each file
started). About 40s per architecture:

```bash
py -3 tools/run_tests.py                          # x64 build (build/)
py -3 tools/run_tests.py --build-dir build32      # x86 build; files marked "# requires: x64" are skipped
py -3 tools/run_tests.py --quick                  # skip files marked "# slow" (the 36s heartbeat test)
py -3 tools/run_tests.py "test_mcp_*.py" --timeout 60 --jobs 1
```

Tests run concurrently, so a test must never kill processes by image name; use
`test/own_targets.py` to kill only the targets it launched.

Tests resolve binaries through `test/build_paths.py` (`VEH_TEST_BUILD_DIR`). Legacy clients
that read child pipes directly wrap them with `test/bounded_pipe.py` (`bound()` for idle-bounded
stdout reads, `drain_stderr()` so a chatty child never blocks on a full stderr pipe); new
tests should use `test/mcp_test_client.py` / `test/dap_test_client.py`.

Individual files:

```bash
py -3 test/test_step.py        # F10 (StepOver) - 10 consecutive steps
py -3 test/test_stepin.py      # F11 (StepIn) - step into function
py -3 test/test_bp_masking.py  # ReadMemory returns original bytes, not INT3
```

Tests speak DAP protocol directly via stdin/stdout to the adapter process.

### MCP Tests
```bash
py -3 test/test_mcp_launch.py       # MCP launch + detach
py -3 test/test_mcp_stepover.py     # MCP StepOver CALL skip
py -3 test/test_mcp_new_features.py # source/function BP, evaluate, and related tools
py -3 test/test_mcp_deep.py         # deep integration scenarios with value verification
py -3 test/test_mcp_trace_callers.py # TraceCallers tool
py -3 test/test_trace_basic_blocks.py # semantic trace, ordered events, batch/action parity
```


`veh_virtual_machine(operation="status"|"pause"|"resume"|"trace")` provides
explicit VM-wide control when the backend advertises it. Trace executes one
selected vCPU while the VM remains paused, with CR3/CPL/RIP stop boundaries,
an instruction/time budget, interpreter identification and explicit lost records.
This scope is independent of the attached guest PID. It does not provide a
selective OS-thread stop. The tool is available through `veh_toolbox` discovery
and manual calls; batch/capture setup/breakpoint actions intentionally exclude
it because their process-scoped automation must not resume the entire VM.


VM attachment uses `veh_attach(target_scope="vm", backend="machine")`, with
an external backend registered for that scope, and no `pid`. The backend must
declare VM metadata with PID0/addressBits0. This session has no host process
target, OS thread identity or single process address width. VM agents receive
`--pipe` and configured arguments; process agents also receive `--pid`.
Use `veh_virtual_machine` for explicit whole-VM control and bounded vCPU records.
Physical memory read/write is available when advertised; search/dump needs a
server operation and is unavailable in VM scope. Guest process attachment still
uses `target_scope="guest"` and a validated nonzero guest PID. A backend advertises
commands per connection, so one that serves process commands for a guest PID may leave
them out of a VM session; `backend.unsupported` and the unavailable error follow the
advertised commands of the current session.
