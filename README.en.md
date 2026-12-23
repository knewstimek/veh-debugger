# VEH Debugger for VSCode

[한국어](README.md) | **English**

An in-process Windows debugger built on **VEH (Vectored Exception Handler)**. Breakpoints, hardware watchpoints, memory/register inspection, pointer-chain and runtime call tracing -- **every debugging operation is exposed as a callable, headless primitive.** With no GUI to drive, an AI agent calls them directly as MCP functions; a human uses the same engine through DAP in VSCode.

## Module and symbol selection

Use `veh_symbolize(name="Function", max_results=10)` to list symbol candidates. Candidates and `veh_modules` include image paths, bases and available 32/64-bit widths; unavailable widths remain unknown. Select duplicate images with `module_base="0x..."` or use `0xBASE!Function` in address expressions. Ambiguous names are never resolved by choosing the first match. External backends must support these queries; selecting an image does not switch the session's execution mode.

Persistent comments and labels use the existing `veh_symbolize(analysis=...)` interface and appear in MCP disassembly/symbol results. A chosen local directory holds JSON notes with build isolation, code-change markers and revision-checked edits. See [analysis notes](docs/ANALYSIS_NOTES.md).

`veh_disassemble(address="...")` returns 20 instructions by default. At the current stop PC, supporting backends automatically select the observed 32/64-bit context; elsewhere process width is the default. Only override with a stopped `threadId` or explicit `address_bits=32|64` when needed, never both. The result's `addressBits` reports the selected mode. See [mixed-mode context](docs/REGISTER_CONTEXT.md).

`veh_enum_locals(threadId=...)` selects the top frame. For caller locals, copy that `veh_stack_trace` frame's `address` into `instructionAddress` and pass its `frameBase` together. A stack `returnAddress="0x0"` means no usable return address was recovered. A valid empty scope returns `variables=[]`; invalid addresses and backend failures return `error`.

## Why VEH

It doesn't use the Windows Debug API. Instead of `DebugActiveProcess` / `NtSetInformationThread`, it catches exceptions from inside the target via VEH, so `PEB.BeingDebugged` stays 0. The PEB/NtQuery-based anti-debug checks in Themida and VMProtect don't see the debugger. (Kernel anti-cheats that scan for VEH registration itself, like EAC, are the exception.)

Being in-process has a second effect. A Windows Debug API debugger attaches only one per process, but VEH attaches **alongside an x64dbg session already on the target**. Analyze with a kernel/user debugger while running watchpoints through VEH.

## Control paths: DAP and MCP

The same debugging engine is exposed through its supported client interfaces.

- **DAP**: directly in the VSCode debug panel. Source BPs, stepping, disassembly, register editing.
- **MCP**: Claude, Cursor, OpenCode, Codex, and other agents call the exposed debugging tools directly. No GUI in the loop -- the agent composes and automates debugging operations as functions, *programming* the debugger rather than *driving* it.

## Scenarios

How a natural-language request unfolds into a tool sequence.

**Break inside a module the moment it loads**

Stop the instant Game.dll is mapped, then set a BP inside it.
```
veh_set_module_breakpoint(module="Game.dll")   # stop on load
veh_continue(wait=true)
veh_set_breakpoint(address="Game.dll+0x1234")
veh_continue(wait=true)
veh_registers(threadId=...)
```
Catches modules that only appear after unpacking, and lazily-loaded DLLs, at load time. The `module+RVA` address needs no ASLR base math.

**Find what writes to an address (Find What Writes)**

Find the instruction that wrote to a watched address.
```
veh_set_data_breakpoint(address="0x...", type="write", size=4, condition="value != 0")
veh_continue(wait=true)
veh_registers(threadId=...)            # RIP of the writing instruction
veh_disassemble(address=<RIP above>)
```
DR0~DR3 hardware watchpoints -- no INT3 planted in code, so integrity checks don't trip. `value != 0` skips zero-write noise.

**Trace register changes over N steps**

Collect only the steps where EAX changes over 100 steps.
```
veh_trace_register(threadId=..., register="eax", max_steps=100)
```
The step loop runs inside the target DLL, so there's no IPC round-trip per step. Returns only the steps where the value changed.

**Resolve a pointer chain in one call**

Follow offsets from a base to read the final value.
```
veh_read_pointer_chain(base="game.exe+0x1F00", offsets=[0x10, 0x8, 0x34], size=4)
```
Dereferences each hop (4/8-byte pointer size auto-detected) and returns every hop plus the final value. Replaces one round-trip per hop with a single call. HP/coordinate/entity pointer tracking.

**Batch-resolve obfuscated imports**

Resolve where a set of thunk addresses actually land.
```
veh_resolve_imports(threadId=..., addresses=[...], follow_exceptions=true, system_only=true)
```
Steps from each thunk into the DLL to find the real API (up to 2000). `follow_exceptions` handles exception-based obfuscation. Reconstructs imports on binaries with a mangled IAT.

**Collect runtime call targets on a packed binary**

Gather where call sites actually land at runtime over 5 seconds.
```
veh_trace_calls(addresses=[...], duration_sec=5, resolve=true, system_only=true)
```
Collects the runtime target address + API name for each call/jmp. `resolve=true` follows thunks/trampolines to the end. For IAT reconstruction on packed binaries.

**Discover an unknown protected-code path**

Stop at the protected-code entry, then collect basic-block and edge coverage until execution leaves the range or a safety limit is reached.
```
veh_trace_basic_blocks(threadId=..., start="game.exe+0x12000", end="game.exe+0x14000",
                       max_steps=100000, timeout_ms=10000, follow_exceptions=true,
                       collect_memory_writes=true, max_memory_writes=4096,
				       collect_memory_reads=true,
				       collect_memory_events=true, max_memory_events=8192,
				       collect_register_events=true, max_register_events=8192,
				       collect_events=true, max_events=8192, events_output="file",
				       collect_code=true, max_code_bytes=262144, max_code_versions=4096,
                       dependency_sources=["rcx", {"address":"game.exe+0x5000","size":4,"label":"input"}])
```
Process traces default to `output_mode="file"`: the complete result is saved to a unique JSON file under the MCP host temporary `veh-mcp-artifacts` directory, and the response contains its path, SHA-256, size, counts, stop reason, drops and truncation state. Explicit `output_mode="inline"` returns full JSON up to 64KiB; larger replies are saved to a file and return its path, size and hash. Callers own artifact retention and cleanup. The long-capture example separately selects `events_output="file"`; supported local backends then use a file-byte budget instead of inline event-count caps.

Wire12 process backends lazily decode entered blocks. `max_steps` (default 1,000,000 executions) and `max_decoded_instructions` (default 1,000,000 cache entries) are independent; large execution limits also accept exact strings. Check `backend.basicTrace` for support and `resource_limits` for applied values. See [options, memory limits and compatibility](docs/TRACE_LAZY_DECODE.md).

The target DLL performs TF single-stepping and bounded aggregation internally, with no per-instruction MCP traffic. Results include unique blocks/edges, register deltas, hot paths, and indirect targets. With `collect_memory_writes=true`, pre/post values are compressed into at most `max_memory_writes` unique transitions; writes to executable pages are linked to later execution of the changed range. REP operations, operands wider than 16 bytes, and FS/GS-relative writes are counted in `unsupported_memory_writes` instead of being reported inaccurately. Register/stack snapshots are captured at initial entry and newly observed edges, and handled exception continuations become exception edges. The tool traces one VEH-stopped thread and has the same result shape in direct, `veh_batch`, and breakpoint-action use.

For path-only work, `collect_snapshots=false` skips first block/edge and exception register/stack capture and snapshot buffers. `stack_bytes=0` skips only stack bytes; instruction-level `collect_register_events` remains separate. A trace that records from the stop (no start/collect condition, `occurrence_window` or `target_window`) returns the SSE state before its first step as `entry_vector_state={mxcsr, xmm}`: 16 128-bit XMM values on x64, 8 on x86. The field is omitted when the backend lacks it or the context holds no such state.

`compress_paths=true, collect_code=true` losslessly encodes consecutive observed repeated paths in inline/file events, preserving order, branch choices, repetition counts and sequence stride. Collection gaps, loss, exceptions and observed code-version changes separate runs. It reduces records, not TF exceptions; code capture still has a cost. Ordered memory/register events and target windows are incompatible, and the VEH implementation refuses active HW-breakpoint conflicts before execution. These collection policies require explicit backend support. See [usage and backend adoption](docs/DEVELOPMENT_TOOLS.md#basic-block-collection-policies-and-repeated-paths).

The full saved result (or explicit inline response) declares `schema_version=4`, `mode=aggregated`, and `thread_id`, making the aggregation semantics and thread scope explicit. Aggregate data alone cannot reconstruct execution order. With `collect_events=true`, event-schema-v1 `events` record the initial block entry and every subsequent block transition in execution order, each with its trace-step `sequence` and OS `thread_id`. This is a basic-block-transition stream, not an instruction stream. If `max_events` is exceeded, aggregate collection continues while `events_truncated=true` and `ordering.complete=false` explicitly mark the partial stream.

Hardware instruction events are available through `collect_hardware_events=true` on a capable backend. Select MOV CR, RDMSR/WRMSR and scalar IN/OUT with `hardware_kinds=["control_register","msr","io_port"]`; omission requests all three. The built-in VEH DLL does not advertise this collection. Process capture uses the existing attach path and independent IPC capability; KD capture requires `veh_kd_connect`, a halted target and `execution_context="kd"`. A process backend can also expose kernel-range capture through its existing attach path.

```json
{"execution_context":"kd","start":"0xFFFF800000001000","end":"0xFFFF800000002000","max_steps":10000,"collect_hardware_events":true,"hardware_kinds":["control_register"],"follow_exceptions":false}
```

Hardware capture returns file receipts with schema3 events in `event_file`; KD also preserves instructions in `capture_file`. Read saved events with `operation="read_events"` or `"analyze_events"` plus `event_file`, and saved KD instructions with `operation="read_capture"` plus `capture_file`, including after disconnect. Unknown values remain null; exact 64-bit values/counts remain strings. `storage_complete` and `capture_complete` distinguish durable files from a complete capture: reaching `max_steps` can leave a valid stored prefix. KD execution is direct-only; immutable reads and analysis support batch/actions. For process hardware capture, set `follow_exceptions=false`, keep snapshots enabled and path compression disabled. KD supports snapshot-free records and independently negotiated peer execution. See [hardware tracing](docs/TRACE_HARDWARE_PROTOCOL.md) and [KD hardware transport](docs/KD_HARDWARE_TRACE_PROTOCOL.md).

The trace IPC negotiates request/header sizes and capabilities while preserving wire10/11 and legacy layouts, preserving array offsets when a running MCP server and a newly injected DLL straddle a deployment. When the current collector rejects startup, `failure` reports status, a specific reason, the stopped-state decision, normalized IP/start/end, decode success, and the decoded-instruction count.

`collect_memory_events=true` also enables ordered block events and retains per-occurrence reads and writes in the same trace-step sequence space. Every `memory_events` record carries the thread, instruction, effective address, size, logical `access_index`, read value or write before/after values, and dependency origins. Exceeding the independent `max_memory_events` budget keeps aggregate tracing active while `memory_events_truncated`, the exact `memory_events_dropped` count, and `memory_ordering.complete=false` expose the loss. Kind plus access index distinguishes multiple operands and read-modify-write accesses within one instruction occurrence.

`collect_register_events=true` also enables ordered block events and retains every normally completed instruction occurrence in the active collection window. Each `register_events` record uses the shared sequence and includes the OS thread, instruction address, and before/after values for changed GPRs, SP, and EFLAGS; an empty `changes` object still preserves an unchanged occurrence. Faulting instructions remain in the exception stream rather than receiving a guessed completed delta. Exceeding the independent `max_register_events` budget reports `register_events_truncated`, an exact `register_events_dropped` count, and `register_ordering.complete=false`.

`collect_code=true` also enables ordered events and retains runtime block bytes as unique `(block, version)` records. Event-schema-v2 `code_version` fields identify bytes observed at block entry. Wire12 checks cached instruction bytes before reuse and re-decodes changed lengths and operand semantics. It does not atomically freeze code changes by other threads, so arbitrary concurrent self-modifying code is not guaranteed complete. Path compression uses event schema3. The default `code_output="inline"` retains the existing `code_versions` JSON shape and allows `max_code_bytes` up to 16 MiB.

Large VM traces can select `code_output="file"`. The VEH path writes only to a preallocated ring while a separate writer sends configurable 256 KiB–8 MiB `code_chunk_bytes` frames (4 MiB default) over a one-shot data pipe to the MCP process. MCP writes a portable little-endian `.vtc` artifact and returns its path, size, SHA-256, and actual byte/version/chunk counts. File mode allows `max_code_bytes` up to 400 MiB, never overwrites an existing destination, and creates a unique host-temp file when `code_output_path` is omitted. Budget or backpressure exhaustion keeps aggregate tracing active while setting `code_truncated=true` and `code_capture.complete=false`. The artifact uses 64-bit offsets so an Analyzer on another OS can consume Windows x86/x64 captures.

Use `output_file` to select a new result path and `output_format="json"|"jsonl"` to choose the encoding; the format also applies to automatically generated paths. Existing files are never overwritten, and direct, `veh_batch`, and breakpoint-action calls share the default file/receipt policy. Explicit `output_mode="inline"` cannot be combined with `output_file` or `output_format`. Result-file transport does not change backend collection or event-count limits. Remote results are saved on the MCP host too, while target-side `events_output="file"` pipes remain unsupported remotely. `occurrence_window={address,from,to}` collects entry-to-entry cycles from immediately before visit N through immediately before the visit after M. This gate is AND-composed with `start_condition` and `collect_condition`; `to=0` leaves the upper bound open.

For one handler occurrence, `target_window={address,occurrence,before_steps,after_steps}` retains a bounded ordered pre-trigger ring and post-trigger interval. `veh_targeted_capture` applies per-input batch setup in one attached session, embeds a TEB/FS/GS plus selected-memory environment snapshot, and writes one unique JSON artifact per input. Its compact report includes path, SHA-256, size, event counts, exact drops, truncation, and occurrence-match state. This matrix orchestrator is called directly rather than nested in `veh_batch` or a breakpoint action; the underlying target window supports direct/batch/action parity.

For function-scoped evidence, set `stop_on_return=true`. The trace fixes the entry stack pointer and return address, single-steps through execution outside the decoded range while excluding external memory/register/code events, and reports `stop_reason="function_return"` plus a return snapshot when snapshot collection is enabled and the original frame returns. An in-range return also records its concrete return edge; an external return remains filtered. The range may be left by a call, a return or a jump (a protected import thunk that returns into the API, a tail jump): while the entry return slot is still on the stack the outside code is followed, and collection resumes when execution is back in the range at or above the stack pointer it left with. The `block_entry` event of that resumption names the `snapshot` of the state the outside code left. A tail jump whose target returns to the original caller also ends with `function_return`. `left_range` remains for a transfer that leaves after the return slot was consumed. External execution still consumes `max_steps` and `timeout_ms`.

`start_condition`, `stop_condition`, and `collect_condition` accept forms such as `r12 == 0x1234`, `[r13-8] != 0`, or `rip < 0x140000000 || rip >= 0x150000000`. Comparisons are `== != < <= > >=`; memory width can be written as `byte/word/dword/qword [reg±offset]` and defaults to pointer width. Up to four clauses may use one logical operator (`&&` or `||`); mixing both is rejected. Addresses are classified, when available, as `image`, `mapped`, `private`, or `stack` with protection/guard metadata. `loop_folds` reports measured re-entry candidates without claiming dispatcher semantics. Exception events include code, fault RIP/address, continuation, and fault/continuation snapshots. The actual SEH handler address is not guessed because this trace does not reliably observe it.

---

### Detailed caller capture (MCP)

Check `veh_trace_callers(mode="detailed", operation="status")` for availability on the attached target architecture. On a supporting backend, `start` accepts a function-entry `address`, `stack_bytes`, exact decimal-string `max_hits`, `duration_ms` and register `filters`. Keep the returned string `trace_id`: `stop` freezes the capture, `read` with a positive `max` (for example 64) pages records, and `export` saves all records as JSON/JSONL. The default `max=0` returns only a summary. Pass the exact returned `nextCursor` string as `cursor` for the next page; a page over 64 KB is saved to a file: that reply has `output_file` and no `records`, and `nextCursor` is already past them, so read the file. Optional `output_file={path,format}` chooses a new host file; the caller owns retention and cleanup.

When `status` shows `protocol_version` 2, `scope="kernel"` also records entries of a kernel function, whichever process or system thread makes them, and each record names the PID and TID of the thread that was running (`null` if it could not be read). Several captures can run at once (`maxCaptures`), and `read` returns the records so far without a stop. If the 4 KiB page of the function runs often, the target slows down accordingly; `max_page_passes` sets a limit that ends only that capture while the target keeps running.

Detailed collection never resumes or pauses the target. The built-in VEH DLL does not provide this mode; raw stacks/registers do not guarantee complete unwinding or typed argument decoding. See [options and the backend contract](docs/CALLER_CAPTURE_PROTOCOL.md).

Function-breakpoint module guards can resume automatically after a loader-safe binding pass when the backend provides [stop identity v1](docs/STOP_IDENTITY.md). The adapter conditionally releases only its own exact internal hold; changed/user stops remain stopped. Older backends retain the explicit pause/continue path. Public DAP/MCP arguments are unchanged.

Page-exception data watches use existing `veh_set_data_breakpoint(address="0x...", method="page", type="write", size=4)` and `veh_remove_data_breakpoint(id=...)`. This optional local VEH mode uses no DR slots, stops before the attempted instruction and supports direct/batch/actions. It supports private data pages only and reports `coverage="best_effort"`: peer threads are held during the one-instruction retry, but guard dispatch, internal threads and kernel accesses can still escape observation. Software INT3 stays installed while stopped; DR watches cover supported Windows thread starts before user code. See [page watches](docs/PAGE_BREAKPOINTS.md) for limits and restoration.

## Features

- **VEH-based**: Uses VEH instead of Windows Debug API - bypasses PEB/NtQuery-based anti-debug checks (Themida, VMProtect, etc.)
- **Full DAP support**: Works with VSCode, MCP debug tools, and any DAP-compatible client
- **MCP tool server**: Exposes debugger operations directly to AI agents (Claude, Cursor, OpenCode, Codex, etc.)
- **TCP mode**: Remote debugging via `--tcp --port=PORT`
- **Remote access**: `--remote` / `--bind=0.0.0.0` for VM/network debugging
- **32/64-bit**: Debug both x86 and x64 processes (separate 32-bit DLL build; WoW64 injection for 32-bit targets)
- **Software breakpoints**: INT3 (0xCC) patching with original byte masking in ReadMemory
- **Conditional breakpoints**: Break on condition (e.g. `RAX==0x1234`, `*0x7FF600!=0`)
- **Hit count breakpoints**: Break on Nth hit
- **Log points**: Log to Debug Console without stopping (e.g. `RAX={RAX}, ptr={*0x7FF600}`)
- **Hardware breakpoints**: DR0-DR3 (memory read/write watch = Find What Writes/Accesses)
- **PDB symbols**: Source file/line mapping, function name breakpoints
- **PDB O(1) StepOver**: Uses `SymGetLineFromAddrW64` to compute next source line address - single temp BP instead of O(n) single-steps
- **Register editing**: Double-click register values in Variables panel to modify
- **Disassembly**: Zydis x86/x64 disassembler (default) + built-in lightweight decoder (fallback)
- **Memory read/write**: DAP readMemory/writeMemory support
- **Detach/re-attach**: DLL pipe server stays alive after detach, allowing re-attach without restarting the target
- **Static CRT build**: No vcruntime dependency when injecting DLL

## Architecture

```
VSCode / DAP Client                Claude / AI Agent
    ↕ DAP (stdin/stdout or TCP)        ↕ MCP (stdin/stdout, JSON-RPC 2.0)
veh-debug-adapter.exe              veh-mcp-server.exe
    ↕ Named Pipe IPC                   ↕ Named Pipe IPC
    └──────── veh-debugger.dll (inside target process) ────────┘
```

### Components

| Component | Role |
|-----------|------|
| `veh-debugger.dll` (`vcruntime_net.dll`) | Injected into target. Registers VEH handler, manages breakpoints, queries threads/stack/memory |
| `veh-debug-adapter.exe` | DAP protocol server. DLL injection, Named Pipe IPC, JSON-RPC processing |
| `veh-mcp-server.exe` | MCP tool server. Exposes debugging operations directly to AI agents |
| VSCode Extension | launch.json schema, adapter path configuration (minimal wrapper) |

## Build

### Requirements
- Windows 10+ x64
- CMake 3.20+
- Visual Studio 2022 (MSVC)
- Node.js 18+ (for VSCode extension, optional)

### C++ Build (64-bit)

```bash
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

Output:
- `build/bin/Release/veh-debug-adapter.exe` — DAP adapter
- `build/bin/Release/veh-mcp-server.exe` — MCP tool server
- `build/bin/Release/vcruntime_net.dll` — VEH debugger DLL

### C++ Build (32-bit DLL)

Required for debugging 32-bit processes:

```bash
cmake -B build32 -G "Visual Studio 17 2022" -A Win32
cmake --build build32 --config Release --target veh-debugger
copy build32\bin\Release\vcruntime_net32.dll build\bin\Release\
```

### VSCode Extension Build

```bash
cd extension
npm install
npm run compile
```

## Usage

### 1. VSCode (stdio mode)

Add to `.vscode/launch.json`:

**Launch**
```json
{
    "type": "veh",
    "request": "launch",
    "name": "VEH Debug - Launch",
    "program": "C:/path/to/target.exe",
    "args": ["arg1", "arg2"],
    "stopOnEntry": true,
    "runAsInvoker": false
}
```
- `runAsInvoker`: Bypass UAC elevation prompt by running with current privileges (default: false)
- `injectionMethod`: `auto` (default), `createRemoteThread`, `ntCreateThreadEx`, `threadHijack`, `queueUserApc`, `importTable` (see DLL Injection Methods)
- `restoreImports`: `importTable` only; restore the original import directory after load (default: false)

**Attach**
```json
{
    "type": "veh",
    "request": "attach",
    "name": "VEH Debug - Attach",
    "processId": 1234
}
```

**Wait for a new local process**

```json
{
    "type": "veh",
    "request": "attach",
    "name": "VEH Debug - Wait for Process",
    "processName": "test_target.exe",
    "attachTimeoutMs": 10000,
    "attachPollIntervalMs": 50
}
```

Start this configuration before starting the target. The adapter matches the executable filename case-insensitively, skips instances already running when the wait begins, and attaches when a new instance's loader is ready. If one scan finds several new instances, select one by `processId`.

The timeout defaults to 10,000 ms, and the polling interval defaults to 50 ms. Omit `processId` when using `processName`. MCP accepts the same options through `veh_attach(processName="test_target.exe", attachTimeoutMs=10000, attachPollIntervalMs=50)`.

### 2. TCP Mode (Local)

```bash
veh-debug-adapter.exe --tcp --port=4711
```

### 3. TCP Remote Mode (VM/Network)

```bash
# On target machine (bind to all interfaces)
veh-debug-adapter.exe --tcp --port=4711 --remote
```

Connect from external DAP client to `<target-ip>:4711`.

**Security note**: `--remote` binds to all network interfaces. Only use on trusted networks or restrict via firewall.

> Any DAP-capable client can connect to the adapter over TCP -- e.g. the agent-tool `debug` tool via `debug(operation: "launch", address: "localhost:4711", ...)`.

### 4. MCP Tool Server (AI Agent Control)

Separate MCP server for AI agents to control the debugger via function calls.

**Auto-install (recommended)**
```bash
# Install to all supported agents
veh-mcp-server.exe --install

# Install to specific agent
veh-mcp-server.exe --install claude-code
veh-mcp-server.exe --install opencode
veh-mcp-server.exe --install cursor

# Uninstall
veh-mcp-server.exe --uninstall
```

Supported agents: `claude-code`, `claude-desktop`, `cursor`, `windsurf`, `codex`, `opencode`

| Agent | Config File | Format |
|-------|------------|--------|
| Claude Code | `~/.claude/settings.json` | JSON (`mcpServers`) |
| Claude Desktop | `%APPDATA%/Claude/claude_desktop_config.json` | JSON (`mcpServers`) |
| Cursor | `~/.cursor/mcp.json` | JSON (`mcpServers`) |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | JSON (`mcpServers`) |
| Codex CLI | `~/.codex/config.toml` | TOML (`mcp_servers`) |
| OpenCode | `~/.config/opencode/opencode.json` | JSON (`mcp`) |

**Manual install** (edit the config file directly)

Claude Code / Claude Desktop / Cursor / Windsurf (JSON):
```json
{
  "mcpServers": {
    "veh-debugger": {
      "command": "C:/path/to/veh-mcp-server.exe",
      "args": ["--log=veh-mcp.log"]
    }
  }
}
```

Codex CLI (TOML):
```toml
[mcp_servers.veh-debugger]
command = "C:/path/to/veh-mcp-server.exe"
args = ["--log=veh-mcp.log"]
enabled = true
```

[OpenCode](https://opencode.ai/docs/mcp-servers/) (global config)

`--install opencode` and `--uninstall opencode` edit strict JSON. An absolute `XDG_CONFIG_HOME` replaces `~/.config`. For `opencode.jsonc` with comments or trailing commas, edit manually. Merge `veh-debugger` into the existing `mcp` object and adjust the executable path.

```json
{
  "mcp": {
    "veh-debugger": {
      "type": "local",
      "command": ["C:/path/to/veh-mcp-server.exe"],
      "enabled": true
    }
  }
}
```

Restart the agent/IDE after configuring to activate.

The default `lite` profile eagerly exposes only `veh_toolbox` plus launch/attach/continue/batch/terminate/registers, reducing the tool-schema cost on each request. Use `veh_toolbox` to search, describe, then call other tools; automation that already knows a hidden tool name can still call it directly. Select `--profile=interactive` for breakpoint/inspection work or `--profile=capture` for trace/checkpoint work. Use `--profile=analysis` for 41 advanced analysis tools, `--profile=vmguest` for the same tools plus guest process discovery, VM control, kernel/physical memory, events/hooks and address-space analysis (51), or `--profile=full` for the complete inventory. See [profile contents and limits](docs/DEVELOPMENT_TOOLS.md#mcp-exposure-profiles-and-lazy-toolbox). Exposure does not imply backend support.

### Agent skill

Choose the optional skill for the current connection: [veh](skills/veh/SKILL.md) for the built-in user-mode VEH DLL, or [veh-backend](skills/veh-backend/SKILL.md) for an external backend and its supported process, kernel or VM scopes. Each is self-contained; copy only the chosen folder into your agent's supported skills directory. You may keep both installed when using both connection types; select the matching skill for each operation. Both use public MCP contracts, require no proprietary backend source, and evolve through verified session feedback.

### External backends and VM guest attachment (MCP)

When both `backend` and `agent` are omitted, launch/attach defaults to local
`backend="veh"` and injects the VEH DLL into a host process. Registered `remote`
profiles connect MCP over pinned TLS with one authentication per connection.
The shipped `veh-remote-runner.exe` starts the configured backend, creates host
targets and owns bounded reconnect leases on the analysis VM. For VirtualBox/WHPX,
install the runner on the analysis host VM, outside the inner analyzed guest.
Remote guest launch remains unsupported. Remote selection adds no eager MCP tools or
per-command tokens. See [remote transport](docs/REMOTE_TRANSPORT.md).

Select an
external backend by registered `backend` name or explicit `agent` executable.
Check the attach response's `backend.unsupported` for command availability;
`noTargetFootprint` alone does not identify guest scope or imply tool parity.
Capabilities report command/feature support, not maximum, used or remaining
breakpoint slots. A backend that returns `LimitReached` on a full breakpoint table
produces an explicit no-free-slot error; remove an existing breakpoint before retrying.

`backend.unsupported` describes the **current connection**, not the backend type: the
same backend can serve different tools in another `target_scope`, so check it again
after reconnecting. For a hypervisor backend it names the tools below the OS one by one
(`hidden_hook`, `events`, `address_space`, `transparency`, `msr`, `cpuid` and others);
for the default VEH DLL the single name `system_inspection` stands for all of them. A
backend can still refuse an argument combination of a tool that is not listed.
`hiddenBreakpoints` means that `veh_set_breakpoint` leaves the target's code bytes
unchanged; it says nothing about `veh_hidden_hook`.

Register a VM backend in `veh-backends.json` beside the server, or select another
file with `VEH_BACKENDS`. Relative executable paths resolve from that file's
directory. Supply the backend's VM selection/connection arguments in `args`.

```json
{"guest-lab":{"path":"guest-backend.exe","args":[],"target_scope":"guest"}}
```

Then call `veh_attach(pid=1234, backend="guest-lab")` for an existing guest PID.
Explicit selection uses `agent`, `agent_args` and `target_scope="guest"`.
The backend validates guest PID and 32/64-bit metadata; guest sessions open no
host target process handle and install no host PID monitor. Satisfy backend
prerequisites first, including a paused VM when required. This interface does
not provide guest process enumeration/selection.

**Guest MCP launch requires a registered local backend with `target_scope: "guest"` and `guest_launch: true`.**
Guest program/args/cwd/env stay in the guest. A nonce-bound receipt, PID/TID, address width and actual stopped entry PC must agree before success. `stopOnEntry=false` continues once after validation. Ambiguous creation retains the request and blocks replay; only an exact no-submission receipt permits retry. Inline agents, remote guest/VM creation, runAsInvoker and non-default injection policies are refused. DAP remains attach-only. Unconfigured guest launch rejects before
host process creation or replacement of an existing session. Stop/step/trace
commands depend on the selected backend's capabilities. These options belong
to MCP and do not add guest configuration to the VSCode DAP launch schema.
Inspect live tool help with
`veh_toolbox(operation="describe", tool="veh_attach")`.

### Whole-VM attachment and control (MCP)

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
uses `target_scope="guest"` and a validated nonzero guest PID.
A VM session has no selected process, so a backend may leave out process commands such
as `veh_hidden_hook`, `veh_event` and `veh_address_space`; attach to a guest PID for
those. `veh_hidden_hook` and `veh_event` never fill in the attached PID: pass `pid`.

**MCP Tools**

The table below documents the complete public tool surface. Treat the running server's MCP `tools/list` response as the authoritative eager inventory for its active profile.

| Tool | Args | Description |
|------|------|-------------|
| `veh_toolbox` | `operation, tool?, arguments?, profile?, query?, schema_handle?` | Lazy gateway for tools not eager in the active profile. Search, describe, and call tools; reuse a `describe` response's `schema_handle` for a short unchanged check. |
| `veh_virtual_machine` | `operation, cpu?, max_instructions?, duration_ms?, cpl_mask?, cr3_roots?, rip_begin?, rip_end?` | Explicit whole-VM control and paused-vCPU trace; manual calls only |
| `veh_attach` | `pid?, processName?, attachTimeoutMs?, attachPollIntervalMs?, backend?/agent?, agent_args?, target_scope?` | Local VEH attaches by PID or waits for a new process. Guest attach requires a PID and backend validation. VM attachment omits the PID. An attached target stops at its own faults, such as an access violation, even when it handles them, until `veh_continue`. To keep it running, pass the codes in `ignore_exceptions` of `veh_continue`, or put the backend's own argument that turns exception stops off, if it has one, in `args` of its registration. |
| `veh_launch` | `program, args?, stopOnEntry?, cwd?, env?, injectionMethod?, restoreImports?, backend?/agent?, target_scope?` | Create/attach a host process with optional cwd/env; registered local guest_launch backends support verified guest entry launch; remote guest/DAP remain attach-only |
| `veh_detach` | `abandon?, expected_session_generation?, expected_pid?` | Normal detach retains the session on cleanup failure. After failed detach, explicit identity-guarded abandonment retires only a local external attach session, without backend control commands; cleanup and target state remain unconfirmed. See [recovery contract](docs/DEVELOPMENT_TOOLS.md). |
| `veh_terminate` | `exitCode?` | Kill the target from **inside** (the injected DLL calls `TerminateProcess` on its own process). Works even on self-protected targets that deny external `taskkill`/`OpenProcess` (deny-DACL or higher integrity), since a process's own handle always has terminate rights. Auto-detaches afterward. Replaces the `WM_CLOSE->detach->taskkill` dance. |
| `veh_set_breakpoint` | `address, condition?, hitCondition?, logMessage?, action?` | Software BP. `action` auto-executes on hit (veh_batch format) |
| `veh_remove_breakpoint` | `id` | Remove software BP |
| `veh_set_source_breakpoint` | `source, line, condition?, hitCondition?, logMessage?` | Source file + line BP (PDB required; unresolved modules kept `pending` and bound automatically on module load) |
| `veh_set_function_breakpoint` | `name, condition?, hitCondition?, logMessage?` | Function name BP (PDB required; unresolved modules kept `pending` until module loads) |
| `veh_list_breakpoints` | - | List active SW/HW breakpoints |
| `veh_set_data_breakpoint` | `address, type?, size?, method?, condition?, hitCondition?, action?` | Hardware by default (write/readwrite/execute); local VEH page mode supports write/readwrite. Value conditions require hardware. `condition`'s `value` token = current value at the watched address (e.g. `value != 0` filters zero-write noise); `hitCondition:"5"` stops only on the 5th hit |
| `veh_remove_data_breakpoint` | `id` | Remove HW BP |
| `veh_set_module_breakpoint` | `module, enabled?, clear?` | Stop when a module (DLL) whose name matches is loaded (case-insensitive substring, e.g. `"D2Common"`). Freezes the loading thread right after the module is mapped (LdrRegisterDllNotification; no INT3/patching) so you can set BPs inside it or dump it. Fires after the module's DllMain on modern Windows. `enabled:false` removes a pattern, `clear:true` clears all |
| `veh_execution` | `operation?, threadId?, address?, enabled?` | Confirmed thread state, selected-thread run-to, temporary ownership cancellation and opt-in stop notifications; lazy discovery |
| `veh_value_freeze` | `operation?, address?, data?, interval_ms?, lease_seconds?, id?` | Bounded periodic value-write leases; at most 16 jobs/64 bytes each, requiring read and write support; distinct from thread freezing |
| `veh_continue` | `threadId?, wait?, timeout?, pass_exception?, ignore_exceptions?` | Continue. `ignore_exceptions=[0x80000003]` auto-passes specific exceptions to SEH |
| `veh_step_in` | `threadId` | Step Into |
| `veh_step_over` | `threadId` | Step Over |
| `veh_step_out` | `threadId` | Step Out |
| `veh_pause` | `threadId?` | Pause |
| `veh_threads` | `action?, threadId?` | List threads by default; `freeze`, `thaw`, or forcefully `terminate` an explicit thread. Freezes persist across continue until thaw/detach. Controls require an explicit `threadId`; only `thaw` with explicit ID 0 releases all freezes. Malformed or unconfirmed control replies are errors. Termination requires backend support and is excluded from breakpoint actions; it can leave target locks held. |
| `veh_stack_trace` | `threadId, maxFrames?` | Stack trace with `address`, `frameBase` and `returnAddress`. For PDB-less modules, parses the PE export table directly for accurate function names (instead of DbgHelp's inaccurate `OrdinalNNNNN` labels) |
| `veh_enum_locals` | `threadId, instructionAddress?, frameBase?` | Enumerate locals/parameters in a stopped thread's stack frame (name/type/address/value). Auto-detects the top frame if omitted (PDB required) |
| `veh_display_type` | `type, address?, depth?, max_members?` | PDB struct layout like WinDbg `dt` (offsets, types, sizes, bitfields, base classes, nested members); with `address`, also scalar/pointer/enum/bitfield values. Accepts `module!Type` (PDB required) |
| `veh_symbolize` | `address`/`addresses` or `name, max_results?` | Name search lists up to 10 candidates with ambiguity/truncation; only a complete unique match auto-resolves. Addresses to `module!function+offset` (PDB symbol, else export, else module+RVA) plus source file/line. Up to 256 |
| `veh_registers` | `threadId` | Read registers |
| `veh_set_register` | `threadId, name, value` | Modify register value |
| `veh_evaluate` | `expression, threadId` | Evaluate register/memory/pointer/segment (`[reg+offset]`, `gs:[0x60]`, etc.) |
| `veh_read_memory` | `address, size` | Read memory (hex) |
| `veh_read_pointer_chain` | `base, offsets[], derefFinal?, size?` | Follow a multi-level pointer chain in one call (no per-hop round-trips). Dereferences `*(cur+offset)` at each hop (auto-detects 4/8-byte pointers for x86/x64), returns every hop and the final resolved address. `derefFinal:false` returns the final address without the last deref; `size>0` also reads bytes at the resolved address |
| `veh_write_memory` | `address, data` or `patches` | Write memory. Batch: `patches=[{address,data},...]` |
| `veh_dump_memory` | `address, size, output_path` | Dump memory to binary file (up to 64MB) |
| `veh_memory_map` | `start?, end?, module?, include_free?, max_regions?` | Virtual memory regions (state/protection/type/owning module); `next_start` continues a truncated map |
| `veh_protect_memory` | `address, size, protection, method?` | Change page protection inside the target and return the previous protection. Supports `api` (default), `nt`, and `syscall`; an unavailable syscall falls back to nt, and a hypervisor backend always uses nt (`requested_method` and `note` then say so) |
| `veh_search_memory` | `pattern` or `string` or `value`, `start?, end?, module?, writable?, executable?, type?, alignment?, max_results?` | Memory search inside the target: AOB (`??`, `4?` wildcards), string (ascii/utf8/utf16), numeric value. Breakpoint bytes compare as original code |
| `veh_value_scan` | `operation, value_type?, compare?, value?, value2?, ...` | Value scan first/next, undo, results, status, cancel and reset. V2 supports async completion events, counts above 32 candidates, budgeted temporary disk storage and baseline undo. [Usage/backend contract](docs/VALUE_SCAN.md) |
| `veh_assemble` | `code, address?, arch?, write?` | Assemble Intel-syntax x86/x64 (AsmJit+AsmTK) at an address: relative jmp/call/rip offsets computed, `;`/newline separated, labels, decoded listing. `write:true` patches the target. Works without a target |
| `veh_allocate_memory` | `size?, protection?` | Allocate memory in target (VirtualAlloc) |
| `veh_free_memory` | `address` | Free allocated memory (VirtualFree) |
| `veh_execute_shellcode` | `shellcode, timeout_ms?` | Execute shellcode (alloc RWX + copy + CreateThread + wait + free) |
| `veh_modules` | - | List modules |
| `veh_disassemble` | `address, count?, threadId?, address_bits?` | Automatic current-stop mode, process width elsewhere; optional overrides are mutually exclusive. Returns `addressBits` (Zydis) |
| `veh_exception_info` | - | Last exception info |
| `veh_trace_register` | `threadId, register, mode?, value?, max_steps?` | Trace register changes (DLL-internal step loop, zero IPC overhead) |
| `veh_trace_memory` | `address?, size?, timeout_ms?, duration_ms?, access?, max_entries?, operation?, ranges?, max_page_passes?, trace_id?, cursor?, max?` | First-write detection by default; `duration_ms` selects write or combined read/write collection; `operation` runs a long trace of many ranges on supporting backends |
| `veh_resolve_imports` | `threadId, addresses, max_steps?, follow_exceptions?, system_only?, target_modules?` | Batch-resolve obfuscated imports (step from thunk to DLL, up to 2000) |
| `veh_batch` | `steps, inputs?, input_variable?, stop_on_error?` | Execute commands and repeat them sequentially per input in one session, with references/control flow plus per-input status, counts, first failure, trace summaries, and artifact metadata. |
| `veh_trace_callers` | `mode?, operation?, address?, duration_sec?, duration_ms?, trace_id?, scope?, stack_bytes?, max_hits?, max_page_passes?, filters?, buffer_records?, buffer_bytes?, cursor?, max?, output_file?` | Default standard caller counts (`duration_ms` wins). Detour adds [instrumentation summaries/pages](docs/INSTRUMENTATION.md); detailed adds [hit-time registers/raw stacks, kernel functions, filters, limits and file export](docs/CALLER_CAPTURE_PROTOCOL.md). Optional modes require backend support. Standard VEH resumes/pauses; detour/detailed preserve execution state. Complete stack unwinding is not guaranteed |
| `veh_trace_calls` | `addresses, duration_sec?, duration_ms?, resolve?, system_only?` | Monitor where call/jmp instructions go at runtime. Sets BPs on call sites, runs program for N seconds, collects actual targets with API names. `resolve=true`: follow thunks/trampolines in natural call context to final API (handles exception-based obfuscation). `system_only=true`: return only system DLL targets. For IAT reconstruction on packed binaries. |
| `veh_trace_basic_blocks` | `threadId, start, end, ..., collect_hardware_events?, hardware_kinds?, collect_snapshots?, compress_paths?, stop_on_return?, collect_events?, collect_memory_events?, collect_register_events?, collect_code?, output_mode?, output_file?, output_format?, events_output?, ...` | Result file plus receipt by default; explicit `output_mode="inline"` returns full JSON. Bounded trace with optional function-return scope and ordered block/code/memory/register-occurrence streams, block/edge coverage, memory observations, dependencies, summaries, regions, and exceptions. |
| `veh_targeted_capture` | `inputs, steps?, trace, trigger, window, environment?, output_directory, stop_on_error?` | Apply per-input setup and write occurrence-centered ordered trace/environment artifacts; only nonzero traces completed by the requested target-window stop count as successful. |
| `veh_checkpoint_create` | `threadId, regions?, capture_teb?, teb_size?` | Capture GPR/flags (plus x64 XMM), TEB and FS/GS environment, and selected memory. Optional TEB bytes are comparison-only OS-managed state; stack regions identify the safe logical restore range from saved SP upward. |
| `veh_checkpoint_restore` | `id` | Restore context and selected memory while the original thread is VEH-stopped; preserve live VEH stack frames below saved SP, refuse changed mappings, and attempt rollback on failure. |
| `veh_checkpoint_diff` | `id, other_id?` | Compare a checkpoint with current state or another checkpoint and return register and changed-memory spans. |
| `veh_checkpoint_delete` | `id` | Delete a checkpoint and release its server-side memory budget. |

**Memory access collection**

`veh_trace_memory` keeps its original first-write mode when `duration_ms` is
omitted. Only `address` is required; `size` defaults to 4 bytes and
`timeout_ms` to 10000. Add `duration_ms` to collect location counts while
execution continues (10-60000 ms); this mode ignores `timeout_ms`.
`access` defaults to `write`; `readwrite` combines reads and writes without
classifying individual hits. Read-only collection is unsupported.
`max_entries` defaults to 64 (maximum 1024); hits at unretained locations count
in `dropped_hits`.

```json
{"address":"sample.exe+0x2000"}
{"address":"sample.exe+0x2000","duration_ms":1000,"access":"readwrite"}
```

On the VEH backend, collection uses one hardware data-breakpoint slot and requires
size-aligned addresses. `instructionAddress` is the **post-access IP**, marked
`addressIs="next_instruction"`; first-hit registers are also post-access.
Results aggregate counts by that location, rather than retain every hit's context.
This is VEH hardware-breakpoint collection; external backends must implement
`TraceMemoryCollect` to support it.

**Memory traces** (backends that show `available` in `operation="status"`; the built-in VEH DLL does not)

`operation="start"` watches up to 16 `ranges` at once and returns immediately.
Nothing stops. A kernel address is watched in every process and system thread.
`read` works while the trace runs and lists each accessing instruction once, with
its hit count, the first access's PID/TID, registers, top 8 stack values and time,
and the time of the last access. `stop` keeps the result readable. `duration_ms`
defaults to 60000; 0 runs until `stop`. On such a backend, collection with
`duration_ms` also accepts `access="read"` and any `size` within one 4 KB page.

```json
{"operation":"start","duration_ms":3600000,"ranges":[{"address":"0xFFFFF80012348020","size":16,"access":"read"}]}
{"operation":"read","trace_id":"70"}
```

Every instruction that uses a watched page runs slower, whichever bytes it uses.
`pagePasses` in `read` counts them; `max_page_passes` ends a range at a limit.
Contract: [memory trace](docs/MEMORY_TRACE_PROTOCOL.md).

> **Non-stop inspection (no target stop required)**: `veh_read_memory` / `veh_read_pointer_chain` / `veh_write_memory` / `veh_dump_memory` / `veh_disassemble` / `veh_modules` / `veh_memory_map` / `veh_protect_memory` / `veh_search_memory` / `veh_value_scan` / `veh_symbolize` / `veh_display_type` work while the target is **running** (serviced by a dedicated pipe thread inside the DLL -- other threads are never frozen). You don't need a breakpoint or a detach/attach round-trip to read live values during GUI interaction. In contrast, `veh_registers` / `veh_stack_trace` / `veh_enum_locals` / `veh_step_*` need a thread context, so they only work when stopped at a breakpoint or after `veh_pause`.

> **Tip**: Address arguments accept hex (`"0x401000"`), decimal (`4198400`), or **module+RVA** (`"crackme.exe+0x1000"`). Module+RVA eliminates manual ASLR base calculation.

Ordinary KD `veh_trace_basic_blocks(execution_context="kd", run_peer_cpus=true)` explicitly
allows peer CPUs to run during selected-CPU instructions after separate v2 policy
negotiation. The default remains false; collection still observes one CPU, not a
migrating OS thread. Unknown code or completion stops capture and preserves raw
facts with explicit incomplete metadata. See [KD trace protocol](docs/KD_TRACE_PROTOCOL.md)
for negotiation, all-CPU halt requirements, artifacts and backend VM qualification.

### Command-line Options

**veh-mcp-server.exe**

| Option | Description |
|--------|-------------|
| `--install [AGENT]` | Register the MCP server in AI agent configs (all or specific) |
| `--uninstall [AGENT]` | Remove the MCP server from AI agent configs |
| `--profile=PROFILE` | Eager tool exposure: `lite` (default), `interactive`, `capture`, `analysis`, `vmguest`, or `full` |
| `--log=FILE` | Log file path |
| `--log-level=LEVEL` | Log level: debug, info, warn, error |
| `--help` | Print help |

**veh-debug-adapter.exe**

| Option | Description |
|--------|-------------|
| `--tcp` | TCP transport mode (default: stdin/stdout) |
| `--port=PORT` | TCP port number (default: 4711) |
| `--remote` | Bind to 0.0.0.0 (allow remote connections) |
| `--bind=0.0.0.0` | Same as `--remote` |
| `--log=FILE` | Log file path |
| `--log-level=LEVEL` | Log level: debug, info, warn, error (default: info) |
| `--help` | Print help |

## DAP Commands

| Category | Commands |
|----------|----------|
| Lifecycle | initialize, launch, attach, disconnect, terminate |
| Breakpoints | setBreakpoints, setFunctionBreakpoints, setExceptionBreakpoints, setInstructionBreakpoints, setDataBreakpoints, dataBreakpointInfo |
| Execution | configurationDone, continue, next, stepIn, stepOut, pause |
| State | threads, stackTrace, scopes, variables, evaluate |
| Memory/Disasm | readMemory, writeMemory, disassemble |
| Misc | modules, loadedSources, exceptionInfo, completions, source, cancel, gotoTargets |

## Launch Debugging

Same as "Start Debugging" in Windows debuggers. Supported by both DAP (`launch` request) and MCP (`veh_launch`).

How it works:
1. `CreateProcess` + `CREATE_SUSPENDED` — create the process in suspended state
2. DLL injection — register VEH handler, start Named Pipe server
3. If `stopOnEntry=true`, keep suspended at entry point; if `false`, `ResumeThread` to continue

For already running processes, use `attach` / `veh_attach`.

## DLL Injection Methods

Supported injection methods (auto-selected):

1. **CreateRemoteThread** — Default method
2. **NtCreateThreadEx** — For protected processes
3. **Thread Hijacking** — Hijack existing thread
4. **QueueUserAPC** — APC queue method

Launch-only `injectionMethod="importTable"` is never auto-selected. It prepends the DLL to the suspended EXE's import table so it loads before the EXE's static DLLs. Use it when a static DLL blocks thread start or DLL loading and the other methods fail. `stopOnEntry` still applies. With `restoreImports=true` the DLL restores the original import directory as soon as it loads. The DLL path must be ASCII or have an 8.3 name.

## Disassembly

- **Zydis backend** (default): Full operand display (`mov rax, qword ptr [rbp-0x10]`)
- **Simple backend** (fallback): Mnemonic only (`mov`, `call` — no external dependency)
- Abstracted via `IDisassembler` interface, created by `CreateDisassembler()` factory

## Troubleshooting

### DLL Injection Fails
- Run VSCode/adapter as Administrator
- Check target process bitness (32/64) — DLL must match
- Check if antivirus is blocking injection

### Pipe Connection Timeout
- Default timeout is 7 seconds
- Check progress with log: `--log=debug.log --log-level=debug`

### Breakpoints Not Hitting
- Ensure PDB file is next to the target EXE
- Without PDB, only address-based BP (`setInstructionBreakpoints`) works
- Hardware BP limit: 4 simultaneous

### Remote Connection Fails
- Verify `--remote` or `--bind=0.0.0.0` option is used
- Check firewall for the port
- Check VM network adapter is in bridged mode

## Dependencies

| Library | Usage | License |
|---------|-------|---------|
| [nlohmann/json](https://github.com/nlohmann/json) | JSON parsing (header-only) | MIT |
| [Zydis v4.1](https://github.com/zyantific/zydis) | x86/x64 disassembly (vendored in third_party/) | MIT |
| [AsmJit](https://github.com/asmjit/asmjit) + [AsmTK](https://github.com/asmjit/asmtk) | `veh_assemble` text assembler (x86 back end vendored in third_party/) | Zlib |

## License

MIT License
