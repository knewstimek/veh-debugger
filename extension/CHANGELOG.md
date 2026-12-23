# Changelog

## Unreleased

### Added

- Added OpenCode support to `veh-mcp-server --install opencode` and `--uninstall opencode`, with manual JSONC setup instructions.

- `veh_trace_basic_blocks` returns `entry_vector_state` (MXCSR and XMM0-15, XMM0-7 on x86) for a trace that records from the stop, so a replay can start from the SSE state the thread had. Backends advertise the new `GetVectorState` IPC command (0x0029) through `GetCapabilities`; older backends simply omit the field.

- The attach response's `backend.unsupported` names each tool below the OS that a hypervisor backend does not serve in the current `target_scope`: `processes`, `kernel_modules`, `system_memory`, `translate`, `address_space`, `hidden_hook`, `events`, `transparency`, `msr`, `cpuid`, `port_io`, `idt`, `apic` and `pci`. Before, such a tool was refused although the list did not mention it. The VEH DLL still reports the single name `system_inspection`.

- `veh_trace_callers` with `mode=detailed` records kernel function entries (`scope=kernel`) from every process and system thread, on backends that support version 2 of the capture protocol. There it also keeps several captures at once, reads records while a capture runs, reports the thread and page table of each hit, runs for up to 24 hours and can stop on a page-pass limit (`max_page_passes`). Older backends keep the previous limits and refuse the new options.

- `veh_trace_memory` with `operation` runs a memory trace on backends that support it: `start` watches up to 16 ranges for up to 24 hours without stopping anything, kernel addresses in every process and system thread, `read` lists the accessing instructions while it runs, and `stop` keeps the result. Each instruction has its hit count, the PID/TID, registers, top 8 stack values and time of its first access, and the time of its last. On such a backend, collection with `duration_ms` also accepts `access=read` and any size within one 4 KB page.

### Fixed

- A `veh_trace_memory` collection that the backend refuses says why, when the backend gives its reason, instead of only `backend execution error`.

- A system tool refused in a hypervisor backend session no longer says to attach with a hypervisor backend. The error names the connected backend and its scope, and in VM scope says how to attach to a guest process instead.

- `veh_hidden_hook` and `veh_event` refusals name the arguments the backend judged. When `pid` was omitted they also give the attached PID to pass, because `pid` 0 selects the kernel or any process. The tool descriptions state this and that support depends on the backend and its scope.

- `veh_trace_callers` with `mode=detailed` no longer rejects a whole page or export because the thread of one record had already ended. Its `tid` is `null`.

- A `veh_trace_callers` reply with `mode=detailed` whose records went to a file says so in `note`. `nextCursor` was already past those records, so a reader that did not look at `output_file` skipped them.

- Requests to a remote backend wait at least 30 seconds for the reply, as those to a local guest backend already did. They gave up after 3 seconds, so a short stall of the network failed them, and later requests of the same kind were refused until the late reply came.

- A session no longer breaks when a reply reaches the pipe at the moment a wait for it times out. The bytes that had arrived were dropped, the next ones were read as a new header, and the connection closed. A client that asked every 5 seconds met this most easily, because that wait is also 5 seconds. The debugger DLL had the same fault on its side of the pipe.

- `veh-remote-runner` no longer drops the connection right after a command that ran about as long as its idle limit. The limit now counts from the end of the command, because the frontend sends no heartbeat while a command runs. It is 3 heartbeat intervals (30 seconds by default) instead of 1.5, the same as the frontend's limit for a silent runner.

- `veh_protect_memory` says when the backend used another method than the requested one (`requested_method` and `note`). A hypervisor backend uses `nt` for every method, and only the `method` field showed it.

- A refused `veh_trace_callers` filter names the entry and the field at fault, and says that `mask` and `equals` need the `0x` prefix.

- When a remote connection closes, the error gives the reason and says to attach again within 60 seconds to continue the same work. `veh-remote-runner` writes why a connection or a work ended to the backend's `stderr_file`.

- When a backend does not confirm its cleanup, the `veh_detach` message says that the target, or its VM, may still be paused. `backendCleanupConfirmed` is `false` there, as before.

- `attachTimeoutMs` or `attachPollIntervalMs` without `processName` on a backend attach is refused by naming those options. The error spoke of process-name attach, which the caller had not asked for.

- The `veh_attach` description says that an attached target stops at its own faults, such as an access violation, until `veh_continue`. `ignore_exceptions` of `veh_continue` names the codes to pass on without stopping.

## 1.3.1 - 2026-12-05

### Added

- Local VS Code attach and MCP `veh_attach` can wait for a new instance of an executable. Set `processName` to its filename, omit the PID, and optionally set `attachTimeoutMs` (10,000 by default) and `attachPollIntervalMs` (50 by default). Existing instances are skipped.

### Changed

- Release publishing keeps a verified GitHub release when Marketplace rejects an expired publisher PAT and reports the skipped Marketplace upload.

## 1.3.0 - 2026-12-05

### Added

- Launch-only `injectionMethod="importTable"` (MCP `veh_launch`, DAP `launch`) prepends the VEH DLL to the suspended EXE's import table so it loads before the EXE's static DLLs. Use it when such a DLL blocks remote threads or DLL loading. The launch succeeds when the DLL's pipe comes up (up to 15 s, failing at once if the target exits), even if the target holds the initialization thread. `stopOnEntry` is unchanged. Optional `restoreImports=true` makes the DLL restore the original import directory as soon as it loads. DAP attach rejects these launch-only options. The method is never auto-selected and the DLL path must be ASCII or have an 8.3 name. Covered on x64, x86 and WoW64 by `test/test_mcp_import_preload.py`.

- Add independent `skills/veh` (built-in user-mode VEH DLL) and `skills/veh-backend` (external backend) agent skills. Load only the matching skill; each includes exception handling, execution evidence, cleanup and verified feedback without proprietary backend source. The backend skill distinguishes EPT execution hooks from direct code writes and forbids silently substituting the requested method. It also clarifies that exception auto-forwarding does not establish disabled observation or imply an observer-disable capability.

- Expand `--profile=vmguest` from 43 to 51 eager tools with `veh_system_memory`, `veh_hidden_hook`, `veh_event`, `veh_event_records`, `veh_transparency`, `veh_address_space`, `veh_translate` and `veh_kernel_modules`. The shared `analysis` inventory remains unchanged; operations still require backend support.
- `veh_processes` accepts `backend` when no session is attached: it queries a VM-scope backend once and leaves no session, so finding a guest PID no longer needs a VM attach/detach round trip.
- Remote runner profiles accept an optional per-backend `stderr_file` that appends agent stderr to a local log on the analysis host; it is never sent to clients.
- Startup diagnostic detail `backend_busy` (`backend_unavailable`) for an agent that serves one session at a time. The attach error tells the user to detach first.
- Register validity v1 (`kCapRegisterValidityV1 = 1 << 12`, opt-in): a backend can return a partial context, for example only RIP/RSP/RFLAGS/selectors for a thread held in the kernel by a whole-VM pause. `veh_registers` shows unreadable fields as `null` with `partial: true`. Evaluation and checkpoints refuse partial contexts, and writes to unreadable registers fail with `InvalidState`. `veh_set_register` now reports the backend status.
- `veh_stack_trace` frames include `offset`, the position inside `function`. It comes from one `Symbolize` batch per stack and is shown only when both name the same function. Backends keep sending bare function names.
- Failure reason v1 (`kCapFailureReasonV1 = 1 << 13`, opt-in): a backend can append its own reason to a failed `WriteMemory`, `AllocateMemory`, `FreeMemory`, `ProtectMemory` or `ExecuteShellcode` reply. The reason appears after the error message, for example `VirtualAlloc failed in target process: The process is stopped as a whole; continue thread 0 first`. Malformed suffixes are ignored, and other replies keep their legacy shape.
- VM state `Fatal` (wire value 4): `veh_virtual_machine status` reports `fatal` for a VM halted by an unrecoverable error. Backends refuse commands that need it to run with `InvalidState`.
- `veh_kd_connect` accepts `reply_timeout_ms` (default 5000), the wait for each stub reply; monitor commands and the breakpoint retry wait twice it.
- Remote profiles: frontend `remote.heartbeat_ms` (default 10000) sets the heartbeat interval and is sent to the runner, which now drops an idle connection after 1.5 intervals instead of a fixed 15 s. Runner backend entries accept `detach_timeout_ms` (default 3000), the wait for the agent's Detach/Shutdown acknowledgement.

### Changed

- The default `lite` tool list keeps the same tool names. Its schema budget increases to 8,200 bytes to accommodate the new launch options.

### Fixed

- `veh_trace_basic_blocks` on an x86 (WoW64) target no longer ends the target when the traced function calls an API that reaches a system call (file, registry, wait and other kernel services). A single step into ntdll's transition to 64-bit code terminated the process, and the trace failed with `control_reader_aborted`. The trace now runs the system call without the trap flag, stops the thread with a free debug register where it returns, and steps on from there. Covered on x64 and x86 by `test/test_trace_system_call.py`.

- Injection could report `LoadLibrary returned invalid module handle` for a DLL that had loaded, when the target's loader changed its module list during the check (`CreateToolhelp32Snapshot` `ERROR_BAD_LENGTH`). The check now retries the snapshot as documented.

- A single step over `CPUID` no longer runs the next instruction too on a machine whose hypervisor intercepts `CPUID` (Hyper-V with virtualization-based security), which raised the single-step trap one instruction late. `veh_trace_basic_blocks` lost that instruction's step and merged both register changes into one event, and a user step, a breakpoint's step-over of its own instruction and the other trap-flag steps went one instruction too far. Where the debugger resumes a thread with the trap flag at a `CPUID`, it now runs that `CPUID` itself with the thread's leaf and subleaf and handles the trap the processor raises after it; a trap flag of the program's own still runs the `CPUID` on the processor. `RDTSC` and `XGETBV` were not affected. Covered on x64 and x86 for `veh_step_in`, a step from a breakpoint on a `CPUID`, and direct, batch and breakpoint-action traces with inline and file events.

- A remote backend agent that exits during startup is reported at once with its exit code; the runner first waited out its 5 s pipe-connect or 3 s Ready deadline.

- `veh_step_in`/`veh_step_over` from a software-breakpoint stop ran two instructions: the one under the breakpoint and the next. The step now ends after the instruction under the breakpoint. A breakpoint condition hit by that instruction still reports first. Covered on x64 and x86.

- A `PUSHF`/`PUSHFD`/`PUSHFQ` that `veh_trace_basic_blocks` single-steps no longer stores the trace's trap flag: the flags image on the stack, and the memory event recording it, hold what the untraced program stores. A protector VM that mixes the flags into its state took another path under the trace than without it, so a capture of it could not be replayed. Covered on x64 and x86 for direct, batch and breakpoint-action traces, inline and file events, including a trace whose entry breakpoint is armed again over the `PUSHF` it just ran.

- A `veh_trace_basic_blocks` failure with file event output reported only `control_status_error`, so a trace the target refused to start looked like a broken stream. It now carries what the backend answered, as an inline-event failure does: `status_code`, `start_failure` (for example `start_rejected` when the target cannot start the trace's writer threads) and `backend_reported` (stop reason, steps executed, final address). Covered for direct and batch calls.

- Enforce `max_steps` before following a range-exit transfer into external code, so a function-scoped trace cannot execute one extra outside instruction after reaching its step budget. Cover direct, batch and breakpoint-action paths.

- `veh_trace_basic_blocks.stop_on_return` follows execution that leaves the range by a return or a jump, not only by a call. A protected import thunk that returns into the API ended the trace with `left_range` in the middle of the function; it now runs on to `function_return`, and a tail jump whose target returns to the original caller ends with `function_return` too. Collection resumes when execution is back in the range at or above the stack pointer it left with, so a callback into the range stays filtered. The `block_entry` event of a resumption carries `snapshot`, the index of the register snapshot taken there.
- A trace started at an armed software breakpoint captured the breakpoint's `INT3` as the code of its entry block (a one-byte `cc` block instead of the entry instructions). The breakpoint is now disabled before the entry block is decoded and its code captured.
- Recover an unusable local external attach session after failed detach with explicit, session-generation/PID-guarded `veh_detach(abandon=true)`. Retire only frontend state without sending backend control commands or killing the runner; report backend cleanup as unconfirmed. Ordinary detach refusal still retains the session.
- Preserve backend status-only VM-control errors instead of replacing them with `Invalid VM control response`; incomplete successful replies remain invalid.

- A timed-out backend request no longer disables the whole session. Only that request fails, its late reply is discarded, and the same command is refused until that reply arrives, while other requests and heartbeat liveness continue. A failed pipe write still invalidates the stream.
- `veh_pause` and `veh_continue` report the backend status or the transport failure (for example `Continue: operation refused in the current target state`) instead of a generic IPC exchange failure.
- Remote detach can now confirm backend cleanup. The resident relays the agent's Detach status before closing the work, and an agent exiting right after its acknowledgement no longer drops that relay. A missing, late or failed acknowledgement still reports `backendCleanupConfirmed: false`.
- The DAP call stack showed the module RVA after the function name (`ntdll!SleepEx+0x9E5C0`). It now shows the offset inside the function, or the bare name when it cannot be confirmed.
- Stack traces wait up to 30 seconds for the backend, like symbol lookups, instead of 3. A deep stack or a first PDB load no longer times out.
- `veh_terminate` and DAP terminate on an out-of-process backend now wait up to 60 seconds for its reply and succeed only on `Ok`. On `Error`, a malformed reply or a timeout, the session stays attached and the error says the exit was not confirmed. Before, MCP reported success and detached without reading the reply.
- A whole-target pause (thread 0) now ends with `veh_continue` on all threads. Before, a backend that listed only real thread ids as resumed left the old pause stop cached, and the next `veh_continue wait` returned it.
- Preserve fatal memory-gap diagnostics and known execution facts when artifact export also fails; retain both capture and export errors, stop batch/action continuation and preserve existing destination files.
- Require complete captured data for targeted-input success; preserve budget-truncation failure through batch results instead of marking partial artifacts complete.
- Preserve ENTER read-after-write values and access order for overlapping frame chains; skip XRSTOR payload reads for INIT components while retaining required MXCSR reads. Propagate fatal trace failures through nested batches and targeted inputs, and keep memory/hardware completion flags consistent with capture gaps.
- Fill collector memory-capture gaps for wide operands, FS/GS-relative addresses, MMX/SSE/AVX masked accesses, VSIB indices, bit-string and XLAT indexing, nested ENTER frames and variable XSAVE areas. Prepare the first access on the traced thread using its live vector context. Preserve the existing event format by splitting large values into 16-byte records.
- Return `memory_capture_incomplete` errors for uncollected accesses across direct, batch and breakpoint actions, preserving partial artifacts and exact counters so error-stopping chains reject incomplete memory.
- Capture implicit MOVS/STOS/LODS/CMPS/SCAS memory accesses for every REP iteration, including reverse direction, early comparison termination and zero-count/address-size cases. Preserve the existing event format and direct/batch/breakpoint-action behavior.
- Trace completeness now accounts for unsupported memory accesses and incomplete dependencies in inline results and compact artifact receipts; successful file storage no longer hides these gaps. Failed runtime value snapshots also mark requested dependency tracking incomplete.

## 1.2.5 - 2026-11-08

### Changed

- **Thread control in MCP** -- extend existing `veh_threads` with optional `action=list|freeze|thaw|terminate`; preserve default listing. Remove the separate `veh_freeze_thread` tool; freeze/thaw use `veh_threads`. Termination uses the existing backend command, validates native thread ownership, waits for exit and clears stopped/frozen/page-retry state. Direct/batch calls support termination; breakpoint actions support list/freeze/thaw only.

- **Native breakpoint thread coverage** -- keep software INT3 installed while stopped; hold peer threads during instruction retry and restore INT3/page protection before releasing them, preserving Pause/Freeze state. Page watches retain best-effort coverage.
- **Hardware watch reliability** -- apply DR watches at supported Windows thread entry before user code, report partial application/removal failures, preserve hardware hits during software breakpoint retry, and clear parked/live DR state on detach.
- **VEH page data breakpoints** -- `veh_set_data_breakpoint(method="page")` optionally uses shared PAGE_GUARD pages and per-thread TF rearm without DR slots. Pre-instruction fault address/type/registers, same-page reference counting, immediate rearming on remove/recreate at a parked stop, step/DR stop preservation and cleanup use existing direct/batch/action paths. Private single-page ranges only; coverage is explicitly best effort during guard/rearm windows. Unsupported external peers are refused. Hardware remains the default.
- **Mixed-mode inspection** -- optional register-context v1 negotiation separates stopped code width from process bitness. Disassembly selects the current stopped context automatically on supporting backends, with mutually exclusive `threadId`/`address_bits` overrides and an `addressBits` result. Legacy layouts and connections remain supported.
- **Detailed caller capture (MCP)** -- optional capability-gated caller-capture v1 adds hit-time integer registers and raw stack prefixes, exact timestamps, bounded register filters, hit/time/storage limits, immutable pages and JSON/JSONL exports through `veh_trace_callers(mode="detailed")`. Direct, batch and breakpoint actions share the contract. Existing standard/detour modes and wire formats remain unchanged; collection requires backend support. Complete stack unwinding and typed arguments are not implied.
- **Guest MCP entry launch** -- registered local guest backends can opt in with `guest_launch=true`. Validate nonce-bound creation receipts and actual PID/TID, address width and stopped entry registers before reporting success; continue once for `stopOnEntry=false`. Preserve uncertain requests without replay. DAP and remote guest launch remain unsupported.
- **Bounded ordered trace output** -- local captures above256 steps default to event files except target windows; explicit event-inline collection remains available. JSON replies above64KiB return an artifact receipt, including explicit inline requests. File receipts distinguish storage completion from capture completion. Preserve verified schema1 record prefixes on transfer failure with unknown execution totals/final PC; the reader requires `--allow-incomplete`.
- **Mixed-width symbol candidates** -- enumerate native image symbols in WoW64 sessions and accept unambiguous module stems such as `sample+10`; execution and memory access retain the session address-width gate.
- **Annotation write preconditions** -- `expected_identity` binds address-based set/delete to the observed build, module base and lifetime epoch; mismatches preserve stored records across direct, batch and breakpoint actions.
- **Process trace resource budgets** -- capability-gated wire12 decodes entered blocks lazily, checks changed instruction bytes before reuse, accepts large ranges and 64-bit execution ceilings, and exposes an independent `max_decoded_instructions` cache budget (default1,000,000). Process execution defaults to1,000,000 steps; explicit long timeouts and event files remain independent. Cache exhaustion stops precisely before an uncached instruction. x86 retains its address-space limits; unsupported peers reject new options before execution. See [lazy trace contract](../docs/TRACE_LAZY_DECODE.md).

### Fixed
- **x87 assembly round trips** -- accept explicit ST0 destinations in FCMOV instructions printed by the disassembler, including labelled and uppercase input. Preserve one-operand shorthand and reject other destinations; direct, batch and breakpoint-action assembly agree on x86/x64.
- **Concurrent trace inspection** -- standard caller/call collection no longer owns the ordinary pipe request lane. Route trace and inspection replies separately, preserve concurrent hypervisor stops and suspended launch threads, and fail outstanding requests safely on disconnect or timeout. Hypervisor collection releases command admission while pinning the session; session replacement returns an explicit error until collection ends. A backend must also service commands during collection.
- **Explicit backend attachment** -- fail external backend attach/launch when capability negotiation fails or the agent exits; never report the legacy DLL default as a successful external session.
- **WoW64 kernel detours** -- accept canonical x64 kernel addresses for hypervisor instrumentation independently of process bitness, while retaining user-address width checks. MCP arguments and IPC layouts are unchanged.
- **Clean runtime packages** -- VSIX packaging includes only the five shipped runtime files; local rollback copies and undeclared runtime files are excluded and rejected by archive validation.
- **Thread-control validation** -- require an explicit ID for new thread control actions, including ID 0 for thaw-all. Reject invalid or overflowing thread IDs and malformed/unconfirmed freeze receipts instead of releasing unrelated freezes or reporting success. Unsupported controls return explicit errors.
- **Captured local bytes** -- MCP and DAP show captured aggregate/vector bytes instead of an unreadable placeholder. Partial values report captured/declared byte counts and never become zero-padded scalars; MCP also exposes raw `valueBytes`, `valueSize` and known-size `valueTruncated`. Complete scalar formatting is preserved, including 32-bit pointers on a 64-bit adapter.
- **Local-variable address validation** -- malformed, negative, overflowing or non-integral explicit frame addresses now return an actionable error before IPC instead of silently selecting the top frame. Omitted/zero addresses keep automatic selection; direct, batch and breakpoint actions agree.
- **Inspector results** -- preserve empty local scopes as success and backend/malformed-reply failures as errors across MCP/DAP. Format integer/pointer locals at their reported width and use the correct parameter flag. Stack frames preserve backend `frameBase` and `returnAddress` (zero means no usable return address), including nested calls; wire layouts stay unchanged.
- **Import-probe errors** -- backend failures remain errors through direct, batch and breakpoint-action paths rather than appearing as successful empty analyses.
- **POP to stack-addressed memory** -- memory write events of `pop [rsp]` / `pop [esp+disp]` report the address after the stack-pointer increment, as the CPU stores it; they were one slot low (the read slot), so traces showed the popped slot rewritten and the real destination untouched.
- **Deferred module guard continuation (DAP)** -- optional stop-identity v1 lets the adapter release only its own internal module-load hold after a loader-safe breakpoint binding pass. Atomic conditional continuation preserves replaced/user/exception stops and rapid restops; missing proof keeps explicit pause behavior. Legacy messages and public MCP/DAP arguments remain unchanged. Backend implementation is required.
- **Caller-capture availability** -- detailed status checks the attached target's address width, so an x86-only collector no longer appears available for an x64 target. Unsupported starts remain blocked before collection.
- **Rejected kernel steps** -- after an explicit target error, confirm the halted state before permitting register repair; keep completed steps unchanged. A missing stop notification still triggers no speculative query, and a failed halt confirmation keeps register access blocked.
- **Interrupted process steps** -- step-in, normal step-over and step-out finish promptly on same-thread exceptions, breakpoints and exits. Return the actual stop reason with `stepCompleted=false` and consume only the reported stop; preserve unrelated pending stops. An interrupted step in a breakpoint action skips automatic continuation.
- **Kernel step confirmation** -- a missing step notification returns an error without speculative stop-query/register requests. Register-read failures after a confirmed stop remain errors instead of successful empty-RIP results.
- **Kernel exception step counts** -- optional versioned stop metadata preserves exception vector, error code and fault address. Stop step batches on exceptions; faults and uncertain/partial progress add zero steps, while confirmed traps add one. Preserve legacy ordinary step replies.
- **Kernel NAK recovery** -- honor ACK-mode negative acknowledgments by retransmitting the identical unacknowledged frame up to three times within the existing wait budget. Accepted frames and timed-out commands are not replayed; repeated rejection requires reconnecting. DBGC register reads no longer issue its unsupported `regs` monitor command.
- **Kernel handshake capabilities** -- request no-ACK negotiation only when `qSupported` explicitly advertises `QStartNoAckMode+`. ACK-only peers no longer risk blocking the stop query behind an unanswered optional probe. Failed handshakes retain bounded diagnostics and protocol context.
- **Kernel register-write diagnostics** -- failed DBGC write verification now reports monitor completion, the separate readback reply and a bounded protocol trace. Monitor failures retain the same trace for live packet-alignment investigation.
- **Kernel replies after timeouts** -- retain the unfinished request/monitor response and finish consuming it before another command can be sent. Late valid data can no longer become another memory address's result. Waiting consumes the next operation's existing timeout budget; no new writes are submitted while the old response remains incomplete. Out-of-band interrupt recovery remains available, and reconnect preserves sessions whose breakpoint cleanup failed. A no-ack checksum failure requires a new connection. Monitor failures include a bounded diagnostic identifying invalid output, an error reply or an incomplete exchange.
- **Unavailable kernel registers** -- honor RSP `x` digits as unavailable register values, preserving other register offsets and values. Return missing register names in `unavailable_registers`; a missing instruction pointer prevents submitting a step. Malformed encodings remain errors.
- **Kernel command failure boundaries** -- report monitor errors, drain malformed console output through its terminal reply, strictly decode memory/register hex and reject invalid write/address/value inputs. Short memory reads stop at their contiguous prefix instead of joining bytes across a gap. Explicit step CPU IDs use RSP hexadecimal numbering with validated selection; register writes refuse a running target.
- **Kernel stop validation** -- handshake and stop queries require T/S plus a valid hexadecimal signal before reporting a halted machine. Request, monitor and stop waits share the classifier; acknowledgements, malformed stops and exit replies cannot satisfy the initial halt check.
- **Kernel monitor response alignment** -- skip and retain duplicate or late T/S stop notifications while collecting monitor output through its terminal reply. This preserves DBGC detection and subsequent responses on multi-CPU stubs; the required command trailing space is unchanged.
- File-mode traces preserve the injected DLL's actual startup failure and structured diagnostics instead of incorrectly reporting file output as unsupported.
- **Continue stop identity** -- recheck a stop's local receipt identity after backend state probes. A newer same-thread stop supersedes an older cached or in-flight event, keeping the returned exception stop aligned with exception information without sending another Continue.
- **Early-close trace streams** -- event and code artifact receivers drain queued bytes when a producer writes and closes before connection acceptance (`ERROR_NO_DATA`). Completion, hash and record validation still determine whether an artifact is complete.

## 1.2.4 - 2026-11-01

### Changed
- **Hardware trace discovery and usage** -- synchronize Korean/English/extension READMEs, extension description, CLI help and MCP descriptions for process/KD hardware capture, file receipts and offline read/analysis routes. Clarify independent KD negotiation and capability-based process/kernel admission.
- **Trace stream completion and limits (MCP)** -- distinguish a confirmed EOF from a cancelled drain before publishing schema3 artifacts; preserve incomplete raw prefixes on cancellation. Enforce negotiated per-instruction hardware limits, reject malformed basic path payloads in offline reads, and allow ordinary guest file event captures to keep their requested timeout up to30minutes without enabling hardware collection.
- **File-backed basic-block results (MCP)** -- process `veh_trace_basic_blocks` defaults to a generated JSON artifact and compact path/hash/count/drop/truncation receipt. Set `output_mode="inline"` for the existing full response, or choose `output_file` and JSON/JSONL explicitly. Direct, batch and breakpoint actions share the policy. Backend collection and event limits are unchanged; `events_output="file"` remains explicit for supported ordered-event streaming.

### Added
- **KD hardware capture runtime (MCP)** -- connect `veh_trace_basic_blocks(execution_context="kd", collect_hardware_events=true)` to independent TraceHW v1 negotiation, paginated instruction/hardware streams, paired durable resume ACKs and terminal release. Preserve partial files and exact uncertainty/stop metadata, and support offline instruction/event reads and analysis through direct calls, batches and actions. Existing KD v2 packets and default capture behavior remain compatible. Shared80-byte CR/MSR/I/O events retain exact and uncertain-result semantics; ordinary host/process hypervisor IPC connections now negotiate hardware capability without requiring guest target scope.
- **Hardware instruction trace frontend (MCP)** -- extend `veh_trace_basic_blocks` with strict hardware-kind selection, separate v1 capability/capture IPC and schema3 event files while preserving ordinary wire10/11 and schema1/2 behavior. Saved hardware events support bounded `read_events` pages and `analyze_events` summaries through the same tool, including batch/actions. Exact 64-bit values, unknowns, execution-count lower bounds and separate storage/capture completion survive partial results and export errors. The versioned `hardware_collection` receipt and `SCOPE_EXIT` reason preserve completed scope-changing instructions and distinguish address-space, CPL, thread, RIP-range and unavailable-identity exits. See [hardware trace](../docs/TRACE_HARDWARE_PROTOCOL.md).
- **Opt-in KD peer execution (MCP)** -- `run_peer_cpus=true` requires separate v2 policy negotiation and keeps collection on the selected CPU while peers run during each instruction. Default behavior and v1 stay unchanged. Exact applied flags are validated across chunks; uncertain code/completion ends capture with preserved raw facts, explicit unknown-code pages or execution-count lower bounds. Incomplete captures retain files with separate storage/capture completion metadata; E23 never substitutes a stale final PC. Execution remains direct-only; saved pages retain batch/action parity. Peer execution remains an explicit capability-gated option.
- **Kernel basic-block capture (MCP)** -- `veh_trace_basic_blocks(execution_context="kd")` uses an explicitly connected, halted-machine backend to capture one CPU across user/kernel transitions, with bounded blocks, observed edges, code and optional register snapshots. RSP version1 preserves its 4,096-step contract; optional version2 streams up to 5,000,000 logical steps through fixed chunks into portable raw artifacts with bounded summaries and offline pages. Unsupported policies fail before execution. Other CPUs stay halted by default, pending exceptions prevent a second capture, and incomplete results never imply an unobserved path. KD execution remains direct-only; pure artifact reads also support attached process batches and breakpoint actions. Explicit JSON/JSONL exports retain the `output_file.path`/`format` object contract, paths reject NUL/control characters before effects, and read responses stay within 8 KiB. See `docs/KD_TRACE_PROTOCOL.md`.
- **Advanced MCP profiles** -- `--profile=analysis` exposes 41 common process-analysis tools, including state changes, watchpoints, value scans, traces and targeted capture. `--profile=vmguest` inherits that set and adds guest process discovery and explicit whole-VM control (43 tools). CLI help, toolbox discovery/manifests and schema measurements support both profiles; existing profiles and backend capability checks remain in place.

### Fixed
- Native Continue receipts preserve a confirmed resume when the same thread immediately hits its next breakpoint, preventing intermittent DAP step-over refusals while keeping the new stop visible.
- KD streaming refuses automatic continuation when an explicit peer-CPU stop conflicts with a buffer-full header, retaining the validated raw prefix instead of resuming through the debug stop.
- Moved whole-VM attachment and control instructions out of the license section into dedicated usage sections in the Korean, English and extension READMEs.

## 1.2.3 - 2026-10-30

### Added
- **Analysis notes in navigation results (MCP)** -- confirmed continue/step stop replies include bounded comments/labels only when the stopped thread's current IP matches the returned address. Stack traces and active breakpoint lists show exact-address labels only, with no comment/evidence/history repetition or function-start guessing. Pending breakpoints and unverifiable notes remain unannotated; `include_annotations=false` disables enrichment. Existing build/epoch checks and a shared software/hardware preview budget apply through direct calls, batches and breakpoint actions.
- **Persistent analysis notes (MCP)** -- existing `veh_symbolize(analysis=...)` opens a user-selected JSON analysis directory and saves instruction comments, labels, context and evidence references without a database dependency. The selected directory is remembered for restart. Disassembly and symbol results include bounded previews; full notes/history are explicit. Build identities and RVAs preserve notes across ASLR while different builds stay isolated; changed instruction bytes are marked stale. Revision-checked atomic saves prevent cooperating writers from overwriting newer edits. Backends without stable image identity can save unbound notes for explicit ID lookup, never automatic address application. Project open/close are direct-only; record operations share direct/batch/action behavior. See `docs/ANALYSIS_NOTES.md`.

## 1.2.2 - 2026-10-30

### Added
- **Explicit module identity (MCP)** -- module lists and symbol candidates include loaded-image address width (or unknown), paths and bases. Ambiguous names return at most ten candidates without choosing an image. Select symbols with `veh_symbolize(name="Function", module_base="0x...")` or use `0xBASE!Function` in address expressions. The additive capability-gated GetModulesEx/FindSymbolsInModule commands preserve legacy wire formats; external backends need adoption for image width and scoped lookup. Address-width checks still apply to the selected session; module selection does not switch execution mode.
- **Bounded symbol-name lookup (MCP)** -- `veh_symbolize(name=..., max_results=10)` lists up to ten named code candidates, including duplicate functions in different modules. Name-based address expressions auto-resolve only one complete, non-forwarded candidate; ambiguous, truncated or incomplete results require an explicit module/address. Existing address-to-symbol lookup remains available. The VEH DLL implements the additive `FindSymbols` IPC; external backends must advertise it before name lookup is used. Module/symbol offsets accept hexadecimal without `0x` (including digits-only offsets); standalone numeric literals retain their existing interpretation. Direct, batch and breakpoint actions share the behavior.
- **Large value scans (MCP)** -- the existing `veh_value_scan` supports capability-gated v2 asynchronous first/next, pushed progress/completion without polling, exact job IDs and explicit status/cancel. Automatic output lists at most 32 candidates; explicit results pages remain bounded to 1000. RAM/file generations share current/history/staging budgets, next retains baseline-aware undo, and owned delete-on-close temporary files are released on reset/detach/disconnect/exit. Legacy backends retain their old interface and limits. See `docs/VALUE_SCAN.md` for client event support and backend qualification.
- **Lower-cost basic-block paths (MCP)** -- `veh_trace_basic_blocks` accepts `collect_snapshots=false` to skip first block/edge and exception register/stack capture, and `compress_paths=true` for bounded, lossless consecutive path repeats in inline or file events. Repeats preserve branch choices, exact sequence stride and counts and never span collection gaps, exceptions or observed code-version changes. Compression requires runtime code capture and excludes ordered memory/register events and target windows. New options require explicit backend support and refuse active hardware breakpoints before resuming. TF exception counts are unchanged.
- **Explicit instrumentation interface (MCP)** -- existing lazy tools accept `veh_trace_callers(mode="detour")` and `veh_branch_trace(kind="ptwrite")` with capability-gated status/start/stop/read. Defaults return summaries; stopped captures page up to 256 records, preserving exact payloads/IDs and reporting unknown addresses, loss, incompleteness, overflow and transaction policy. Original target data reads are the default; optional patched reads warn that E9/detour bytes can change integrity/self-read results. Existing TraceCallers and full PT branch tracing keep their defaults. Backend adoption is required; the built-in VEH DLL does not advertise these commands.
- **Owned execution operations (MCP)** -- lazy-discovered `veh_execution` reports confirmed stopped/running/unknown state, runs one selected thread to an address, cancels temporary ownership, and optionally emits bounded structured stop notifications. CALL step-over shares that owner, borrows simple user breakpoints without removing them, and retains uncertain cleanup while preserving detach/reconnect recovery. Notifications default off.
- **Leased value freezing (MCP)** -- lazy-discovered `veh_value_freeze` owns up to 16 periodic writes of up to 64 bytes each, with an explicit 1-300 second lease and a 250-60,000 ms interval. Both read and write capabilities are required. Monotonic scheduling permits one in-flight write, verifies readback, avoids catch-up bursts and fences jobs after uncertain effects or scope/control loss. Direct, batch and breakpoint-action calls share the same job contract.
- **External guest debugging (DAP)** -- `attach` accepts `targetScope="guest"`, an absolute `agent` path and optional `agentArgs`, validates the pipe peer and guest PID/address width, and routes operations through backend IPC. Advertised commands enable continue/pause, instruction steps and step out, execution/data breakpoints, memory access, registers, modules, evaluation and termination. Source/function breakpoints use backend symbol resolution. Unsupported requests fail explicitly; guest launch and `stopOnModuleLoad` remain unsupported. Guest stop events identify the selected thread without claiming every thread stopped.
- **Guest process discovery (MCP)** -- `veh_processes` asks a capable guest or VM backend for one complete OS process snapshot, returning PIDs, address widths and escaped short image names. It can be called through `veh_toolbox` or `veh_batch`; unsupported backends and malformed responses fail explicitly. Use a returned PID with `veh_attach(target_scope="guest")`; guest launch/stopOnEntry is still pending.

### Changed
- **Trace discovery and backend guidance** -- README, tool description and CLI help explain optional snapshot collection and repeated paths; backend adoption requirements document wire11, capability gating and validation. No new eager MCP tools are added.
- **Step-out completion (MCP)** -- `veh_step_out` waits for the matching thread to stop and returns its instruction pointer. `timeout` accepts 1-300 seconds (default 30); timing out does not cancel execution.
- **Guest checkpoint and capture routing** -- checkpoint regions use the backend memory map instead of host process APIs. Guest targeted captures omit TEB capture by default; explicit unsupported TEB requests still fail. Local guest/VM backend exchanges have a 30-second timeout floor.

### Fixed
- **Symbol address admission and partial writes** -- all address-expression paths reject values outside a known 32-bit target, including bare hexadecimal and subtraction. Duplicate module basenames require an explicit base. Qualified symbol searches filter eligible modules before applying candidate limits, and multi-patch writes retain per-item failures and successful-write counts after ambiguous address errors.
- **Loader-safe symbol cache updates** -- loader notifications defer symbol invalidation to the serialized lookup path instead of calling DbgHelp under the loader lock. Unload/reload invalidates cached module symbols before refresh; namespace changes during a search produce an incomplete result. Native loader-stop and unload/reload regressions cover the behavior.
- **Strict state and mutation receipts** -- MCP breakpoint removals, debugger-stop queries, system-event lists and event/hook registration reject backend errors and malformed response sizes. Unknown stopped state stays unknown. Guest pointer chains use the reported target address width. Hook registration no longer implies confirmed arming, EPT identity or per-hit edit records.
- **Session-operation lifecycle** -- cached local agents that exit during reconnection are replaced only after their exact process handle confirms death. Explicit detach/reconnect remains available after uncertain execution. Output failure stops the MCP owner; tool workers and old process monitors finish before transport teardown. Waiting for stops yields command admission so queued actions can execute, and rechecks generation after reacquisition.
- **Instruction-aware assembly patches** -- `veh_assemble(write=true)` now automatically covers enough whole original instructions for the assembled code and NOP-fills the unused bytes by default, including longer JMP encodings. Explicit `overwrite_size` selects a complete original-instruction span up to 4096 bytes; `nop_fill=false` preserves the original tail bytes. Backend `PatchCode` support is required and software-breakpoint overlaps are refused. `raw_write=true` explicitly selects the previous unchecked byte-write behavior. Results include original/patched bytes, covered instruction count and padding size. Direct, batch and breakpoint actions share the behavior; guest assembly uses reported target bitness. Instruction relocation, automatic thread suspension and atomic live patching are not provided.
- **Memory-write completion** -- the VEH backend reports failed page-protection restoration or instruction-cache flushing as a write failure, including after a partial memory change.
- **Local backend recovery (MCP)** -- a dead agent or disconnected local pipe no longer makes reattachment wait forever for a Detach acknowledgement. The stale session/cache is cleared without terminating a live agent; explicit cleanup reports `backendCleanupConfirmed: false` when backend cleanup was not acknowledged. A connected live backend's refusal still retains the session. TCP detach keeps its resident-work closure wait and also marks the unavailable backend acknowledgement explicitly.
- **Shellcode refusal diagnostics (MCP)** -- backend and transport failures replace guessed allocation/thread-creation errors. The common `InvalidState` status (`6`) identifies a supported operation refused before starting in the current target state; `veh_execute_shellcode` returns `code: "invalid_state"` and `backendStatus: 6`. Status-only failures work through direct calls, batches and breakpoint actions; backends must explicitly return the new status.
- **Loader-stop guidance** -- documented the loader-lock restriction on target code/thread creation while a module-load stop is held, and clarified that loader patterns match module base names rather than paths.
- **Deferred guest function breakpoints** -- module-qualified function breakpoints use advertised loader-stop and stop-query support to bind while a newly loaded DLL is held. The worker rechecks the current thread state, drops already-resumed notices, preserves known exception/breakpoint reasons and exposes a confirmed stop for explicit user continuation. Automatic continuation is intentionally excluded because the IPC has no conditional hold identity. Failed installations stay pending, reloads rebind, removing functions preserves shared breakpoint IDs, and exited/terminated threads lose stale stop records. Unsupported backends retain best-effort module notifications; the explicit guest `stopOnModuleLoad` option remains unsupported.
- **DAP backend acknowledgements** -- pause, step, continue, memory writes and thread termination propagate backend rejection, malformed replies and transport failure. Continue requests detailed resumed/still-stopped lists instead of assuming every thread resumed. Guest pause stops use the backend Paused event and actual thread identity; local VEH pause is reported only after its successful acknowledgement.
- **Stack-trace failure reporting** -- MCP/DAP preserve backend and transport errors, reject malformed frame lists/names, and distinguish successful empty stacks from failures. DAP no longer substitutes a register-derived frame for failed or empty stack queries; direct and batch MCP calls share error semantics.
- **Honest DAP exception filters** -- the adapter advertises and accepts only `all`, matching its supported behavior. Empty, uncaught-only and advanced filter configurations fail explicitly because the current IPC event has no exception-chance metadata.
- **Address-space operation deadline** -- root resolution uses a 180-second exchange budget covering a backend scan of up to 60 seconds plus page fault-ins, validation and root application. A timed-out wait does not cancel backend effects; confirm the active root after reconnect before retrying a state-changing request.
- **Ambiguous pipe write failures** -- failed/canceled writes invalidate subsequent ordinary requests, including fire-and-forget commands, so a late same-command reply cannot answer the next request. Both synchronous receive paths retain detach/shutdown cleanup.
- **Backend error-event contract** -- documented `IpcEvent::Error` as a non-terminal diagnostic. MCP/DAP currently log receipt only; it neither closes a session nor substitutes for a stop event or structured stop-loss notification.
- **Acknowledged backend detach (MCP/DAP)** -- connected local MCP backends and guest DAP sessions must return `Ok` before cleanup is confirmed. Failed replies retain a live, connected MCP session and prevent attach/launch replacement; confirmed local agent death or pipe disconnection permits MCP recovery with cleanup explicitly unconfirmed. TCP detach retains the resident-work closure confirmation. Complete replies survive an immediate peer disconnect.
- **Module-list backend errors** -- MCP `veh_modules` distinguishes a valid empty module list from an unsupported, failed, truncated, or unterminated IPC response. Direct and batch calls return the same error semantics, including for WoW64 guest backends that do not advertise module enumeration.
- **DAP shutdown and memory bounds** -- shutdown wakes and joins the transport reader without polling or missed wakeups. Memory/disassembly requests reject address overflow and ranges outside a 32-bit guest address space; thread termination failures report failure.
- **Thread-list backend errors** -- DAP `threads` now rejects unavailable, failed, truncated, or unterminated IPC results instead of inventing a Main Thread. MCP `veh_threads` also reports incomplete or malformed backend replies as errors rather than publishing a partial list.
- **Pipe request lifetime and stale replies** -- canceled overlapped I/O completes before its buffers are released. A timed-out connection rejects further ordinary requests so late replies cannot satisfy another request; detach/shutdown remain available for cleanup. Unreadable conditional-breakpoint memory stops safely instead of being compared as zero, and legacy basic-block trace replies no longer read beyond their versioned header.
- **Guest stop reporting** -- pause events retain the stopped thread ID. A cached breakpoint stop is reused only while the thread remains at that address.
- **VirtualBox kernel-stub compatibility** -- GDB RSP handles unsolicited stops, trailing NULs, shorter register packets and DBGC console output. Register writes use the console when required; interrupt and lost-stop recovery handle delayed stub responses. Reply waits remain bounded, and ordinary acknowledgements cannot be mistaken for stops. Detach removes owned execution/data breakpoints using their original kind and size, retaining the session if cleanup fails.
- **Host launch metadata** -- MCP `veh_launch` includes the target address width and the initial main-thread ID when available, for both local and TCP launches. The remote runner forwards the ID it received at process creation; older runners remain compatible and omit unavailable thread metadata.
- **Backend-independent breakpoint kinds** -- MCP stop results use the registered breakpoint kind instead of guessing from numeric ID ranges. External hardware/data breakpoints with low IDs report `hardware`, software breakpoints with high IDs report `software`, and unknown IDs omit the kind.

## 1.2.1 - 2026-10-26

### Added
- **Bounded MCP analysis transport** -- `veh_batch` can start an unattached session with one first-step launch/attach, then run analysis in the same request. Steps can return selected dotted result fields while retaining full values for later references. A total response-byte budget spills oversized reports to generated non-overwriting MCP-host JSON artifacts with path, SHA-256, size, count and explicit partial metadata. `veh_toolbox manifest` fetches and revalidates up to 64 workflow schemas in one call, reducing repeated discovery round trips.
- **Structured backend startup diagnostics** -- an optional inherited pipe carries one fixed common error/detail record before IPC is ready. Remote startup failures show validated reasons alongside actual agent exit and OS codes, without mapping backend-specific exit numbers or forwarding logs. Existing agents retain numeric diagnostics.
- **Authenticated remote backend connections (MCP)** -- registered TCP profiles use pinned TLS and one authentication per connection. A resident runner owns backend startup, host process launch and bounded reconnect leases; remote PIDs are never treated as local PIDs. Driver analysis VMs and VirtualBox/WHPX analysis host VMs share the transport. Guest process launch, frontend conditional breakpoints and target-side trace file pipes remain explicitly unsupported; backend capabilities stay authoritative.
- **External host-process backends** -- attach and launch can select a registered backend or explicit agent through the shared IPC protocol without DLL injection. Host launches start suspended; command capability reporting identifies unsupported operations.
- **System inspection through external backends** -- tools expose physical/kernel memory access, address translation, MSR/CPUID, I/O ports, IDT/APIC, PCI and kernel-module inspection. Each operation requires a supporting backend; the VEH DLL does not implement these machine-level commands.
- **Kernel debugging over GDB RSP** -- independent machine-wide debugging supports pipe/COM/TCP/UDP transports, CPU registers, memory, stepping, breakpoints and watchpoints. Requires a compatible remote stub and can halt the whole target machine.
- **System events, hidden hooks and branch tracing** -- supporting hypervisor backends can expose filtered machine events, event records, hidden execution hooks, LBR snapshots and Intel PT branch records. Hardware/backend availability determines support.
- **Address-space selection and timing transparency** -- supporting backends can resolve and select a validated target page-table root and configure debugger-time compensation; these interfaces do not add those capabilities to the VEH DLL.
- **Timed memory-access collection** -- `veh_trace_memory.duration_ms` collects write or combined read/write hits by instruction location, with hit counts, first-thread registers and explicit `dropped_hits`. Omitting `duration_ms` preserves the original first-write mode. On the VEH backend, locations are marked `addressIs="next_instruction"` and registers describe the state after the first access; read-only collection and per-hit read/write classification are not supported.
- **VM attachment without a process (MCP)** -- `veh_attach` accepts `target_scope="vm"` with an external backend and no PID. The frontend validates explicit VM metadata, opens no host target handle, starts no target process monitor, and omits `--pid` for VM agents. Invalid VM arguments preserve the current session; guest-process PID/width validation remains separate.
- **Explicit VM control and vCPU instruction trace (MCP)** -- `veh_virtual_machine` uses versioned backend IPC for whole-VM status/pause/resume and one bounded paused-vCPU interpreter batch. CR3/CPL/RIP boundaries stop before execution; returned records retain exact timestamps and completion/loss counts, including partial failures. It is independent of the guest PID and does not imply selective thread stops. Manual/toolbox calls are supported; process-scoped batch/capture/actions intentionally exclude VM-wide execution.
- **External guest attachment (MCP)** -- `veh_attach` accepts `target_scope="guest"` directly or through a registered backend. The backend validates PID and 32/64-bit metadata, without opening or monitoring the same numeric host PID. Agent reuse checks executable, arguments and scope. Guest process discovery and guest launch/stopOnEntry remain unsupported.

### Changed
- **Remote runner distribution** -- binary ZIP and VSIX preparation now include `veh-remote-runner.exe` alongside the adapter, MCP server and both payload DLLs. Archive validation rejects a missing runner.
- **Event-driven MCP waits** -- the main loop, heartbeat and kernel-debug pipe wait for input or events instead of periodic timer polling.

### Fixed
- **Accurate backend failure results** -- thread/module queries and dynamic traces distinguish backend rejection, malformed replies and transport failures from valid empty results. Disconnected remote agents no longer imply a target crash, and trace errors preserve backend status instead of guessing a missing stop or hook.
- **Remote startup diagnostics** -- failed work opens now report a fixed startup stage, the agent's real exit code (decimal and hex) when it exited, and Windows API error codes when available. Values are captured before cleanup; backend logs, arguments and private paths are not forwarded.
- **Remote reconnect admission** -- successful authentications no longer consume a per-address connection quota. Failed authentication remains limited, pending proofs reserve failure slots, and successful sessions do not erase prior failures.
- **Repeated remote attachment** -- reattaching the same backend/scope/PID completes the old remote detach and waits for resident connection closure before opening the replacement. Missing closure is reported instead of returning a premature detach success.
- **Remote backend lifetime recovery** -- detach ends a work even without an acknowledgement; closing/dead agents are excluded from reattachment and exact process-handle notifications cancel dead connections. Host targets survive backend death, while retired launch identities still prevent duplicate creation. Rapid detach/attach no longer selects jobs waiting for cleanup.
- **VEH lifecycle acknowledgements** -- Detach and Shutdown keep their final reply available until the client closes, with a bounded drain wait instead of immediately discarding buffered data or flushing forever.
- **Remote long-running commands** -- a pending command now keeps its TCP connection through idle input intervals, using the bounded backend command deadline; response delivery remains in flight until complete.
- **Remote launch failure recovery** -- failures before OpenWork delivery and explicit resident rejections clear launch retry state. Lost or ambiguous replies retain the same request identity, preventing duplicate process creation on retry.
- **In-flight breakpoint removal** -- a debugger INT3 dispatched after its breakpoint was removed now replays the restored instruction instead of skipping its first byte as a program-owned DebugBreak. This prevents instruction corruption and target crashes during repeated caller traces; original program INT3 instructions retain their normal handling.
- **Pipe connection diagnostics** -- connection timeouts retain the last pipe error instead of reporting an uninformative timeout alone.
- **Caller trace leaving a hypervisor target suspended** -- `veh_trace_callers` no longer sends its automatic continue and pause to the hypervisor backend, whose hidden hook needs no resume. The pause after collection suspended every thread of a running target until the debugger detached. The VEH DLL backend keeps its resume and pause around the INT3 trace.
- **Step refusals reported at once** -- `veh_step_in`, `veh_step_over` and `veh_step_out` treat every non-Ok backend status as a refusal with its reason, instead of only "not found". A backend that cannot step a thread suspended by pause/freeze (no stop to step from) now answers immediately rather than after the five-second step timeout.
- **Caller trace with no calls** -- a window in which the function was not called returns `totalHits: 0` instead of a stale transport error ("IPC communication failed"); a backend refusal is reported as such.
- **Explicit breakpoint capacity failures** -- backends can return `IpcStatus::LimitReached` when breakpoint slots are exhausted. MCP software/source/function/data breakpoint calls report capacity exhaustion instead of a generic failure; the VEH DLL reports it when its four hardware slots are occupied. Existing profiles, tool schemas and gateway routing are unchanged; numeric capacities are still not negotiated.
- **Stale continue stop events** -- `veh_continue` discards earlier stop events for threads it has resumed and, when the backend supports stopped-state queries, verifies that a thread is still stopped before reporting it. This avoids reporting an already-resumed thread as stopped before a trace request.
- **Backend-neutral breakpoint errors** -- a failed data-breakpoint request no longer assumes every backend has four hardware slots; numeric backend capacities are not negotiated by the current capability protocol.
- **Caller trace duration compatibility** -- `veh_trace_callers` returns both `durationMs` and the legacy `durationSec` field. Whole seconds retain integer values; subsecond windows use fractional seconds without rounding. Both `duration_sec` and `duration_ms` inputs remain supported, with milliseconds taking precedence when both are provided.
- **Guest launch routing** -- unsupported guest launch rejects before host process creation or replacement of the current session.
- **Unsupported backend results** -- pause and terminate no longer report success when unsupported; rejected termination preserves the session.
- **Backend help and setup** -- attach/launch descriptions, argument help, CLI help, Korean/English READMEs and extension MCP documentation now distinguish native host debugging from external guest attachment and its limits.
- **Shellcode IPC wait budget** -- execution waits use the requested timeout plus backend setup and cleanup time, so valid runs longer than three seconds do not fail at the transport's default deadline.
- **Missing compare-exchange trace writes** -- `veh_trace_basic_blocks` now records memory writes for `cmpxchg`, `cmpxchg8b`, and `cmpxchg16b`, with or without `LOCK`, in inline events, `.vte` streams, and aggregate write tables. Both successful exchanges and failed comparisons carry actual before/after bytes; failed comparisons and successful same-value stores remain write events even when the bytes are unchanged.
- **Conditional operand dependency gaps** -- register dependency tracking includes conditional reads and writes and conservatively retains a conditional destination's previous origins. Memory-source `cmov` reads are collected on either outcome. Other conditional or masked memory accesses whose executed bytes cannot be determined are reported as unsupported instead of silently omitted or fabricated as full-operand accesses; dependency results are marked incomplete when an unsupported memory access is encountered.

## 1.2.0 - 2026-09-26

### Added
- **`veh_protect_memory`**: changes target page protection through `VirtualProtect`, `NtProtectVirtualMemory`, or the existing copied direct-syscall stub, reports the previous protection and actual method, and falls back from unavailable syscall resolution to ntdll. Direct, batch, and breakpoint-action calls share the same target-side IPC implementation.
- **File-backed ordered trace event streams** -- `veh_trace_basic_blocks` can write interleaved block/edge, memory, and register events to a versioned `.vte` artifact without the inline per-kind caps or the 16 MiB control-pipe limit. Four preallocated target buffers apply lossless backpressure, a configurable total file limit defaults to 4 GiB and truncates only between complete records, compact results report hashes/counts/reason/wait time, and `tools/read_trace_event_stream.py` converts the portable format to JSON Lines. Direct, batch, and breakpoint-action calls share the same arguments and semantics; legacy inline capture is unchanged.
- **`veh_value_scan`** -- adds a target-side Cheat Engine style value scan session with exact/range/unknown first scans, change-aware next scans, bounded result paging, writable/executable/type filters, and explicit reset. Candidate lists and unknown-value snapshots remain inside the target DLL.
- **`veh_search_memory`** -- scans readable committed memory inside the target for an AOB pattern (`??` byte and `4?` nibble wildcards), a string (ascii/utf8/utf16), or a numeric value (i8-u64, f32/f64, ptr). Filters: address range or module, writable, executable, region type, alignment. Breakpoint bytes compare as the original code, and the search request's own pattern is never reported. Results are capped by `max_results`; `next_start` resumes a truncated search.
- **`veh_symbolize`** -- resolves up to 256 addresses to `module!function+offset` (PDB symbol, else nearest export, else `module+RVA`) with source file and line when available, using the same resolution as stack frames. Works while the target runs; accepts `module+RVA` input.
- **`veh_assemble`** -- assembles Intel-syntax x86/x64 text (AsmJit + AsmTK) at an address, so relative `jmp`/`call`/`jcc` and rip-relative operands are computed for that location; `;` or newlines separate instructions and labels work. Returns the bytes plus a decoded listing, reports the failing line, and `write=true` patches the target. Works without a target. Verified by reassembling thousands of disassembled x86/x64 instructions (identical bytes or an equivalent encoding). Not supported: far pointers and a few legacy forms (`salc`, string I/O, `xlat`, `fcmovu`).
- **`veh_display_type`** -- shows a PDB struct/class/union layout like WinDbg `dt`: member offsets, types, sizes, bitfields (`position:length`), base classes, and nested members up to `depth`. With `address` it also reads scalar, pointer, enum and bitfield values (signed, float and bool decoded). `module!Type` selects the defining module.
- **`veh_freeze_thread`** -- freezes or thaws one thread. A frozen thread holds its own suspend count, separate from `veh_pause`, so it stays suspended across `veh_continue` until thawed; detach and cleanup thaw every frozen thread. `veh_threads` marks frozen threads.
- **`veh_memory_map`** -- lists virtual memory regions with state, protection, type, and owning module, limited to a range or module; `next_start` pages through large maps.

### Changed
- **Disassembly always prints memory operand sizes** -- Zydis omitted them for forms like `dec [rax+0x30]` or `jmp [addr]`, which are ambiguous to a reader and cannot be reassembled; `veh_disassemble`, trace listings and the DAP disassembly view now show `dword ptr`/`qword ptr` on every memory operand.

### Fixed
- **Trace reported unexecuted instructions after an indirect jump or return** -- when a `jmp reg`/`ret` landed inside a block of the range's linear decode, `veh_trace_basic_blocks` recorded the edge target and the entered block as that decoded block's start instead of the executed address, so tools replaying the trace treated the instructions in between as executed (register models drifted from the first such jump on). Edge targets and blocks now always use the executed address. Check: the step after an edge happens at the edge target.
- **Long IPC commands could trip the DLL's idle heartbeat timeout** -- the idle timer was measured from when a command arrived, so a command running longer than the timeout was followed by an emergency cleanup. The timer now restarts when the command finishes.

## 1.1.18 - 2026-09-25

### Changed
- **`lite` MCP profile adds `veh_attach` and `veh_registers`** -- attach-first sessions and the most common stopped-state inspection no longer need a `veh_toolbox` describe/call round-trip. Server instructions now note that `veh_batch` steps call most tools by name. The tool catalog is built once per server instead of on every `tools/list`/`veh_toolbox` request.
- **`veh_batch`, targeted-capture setup, and breakpoint actions run the direct tool implementations** -- the separate batch copies of 33 tools were removed, so every nested step now has direct-call arguments, validation, and result fields. Newly callable in batch/actions: `veh_exception_info`, `veh_read_pointer_chain`, `veh_resolve_imports`, `veh_trace_calls`. Visible differences: thread-scoped tools require `threadId`, size/range checks and error messages match direct calls, `veh_step_*` results include `instructionPointer`, `veh_enum_locals` returns `variables` with typed values (was `locals` with raw hex), and `veh_stack_trace` frames omit `source`/`line` when no symbol source exists. `veh_attach`/`launch`/`detach`/`terminate`, `veh_batch`, `veh_targeted_capture`, and `veh_toolbox` are rejected inside nested steps.
- **`veh_registers` accepts `fields`** in direct calls too (previously batch-only); `veh_stack_trace` adds `count` alongside `totalFrames`.
- Each MCP tool's handler, category, eager profiles, nested-call permission, and schema now live in one server table.

### Fixed
- **Basic-block traces lost instructions executed off the linear decode** -- `veh_trace_basic_blocks` decoded its range once from the start, so in overlapping or obfuscated code (e.g. VMProtect handlers) executed instructions that fell inside a differently decoded instruction had no metadata: their blocks reported `hits: 0` and `end == start`, their bytes were missing from code capture (`complete: false`), and their memory events and ret/call classification were lost. Such addresses are now decoded on first execution into a table sized from `max_steps` (up to 512K instructions, allocated at trace start); exhausting it marks code capture incomplete.
- **Trace reported CALL return-address writes one slot too high** -- the write was attributed to the pre-call stack pointer, so its before/after bytes were identical. CALL now uses the decremented stack pointer like PUSH (verified on every call write of x86/x64 VMProtect captures).
- **32-bit targets: evaluate read 8 bytes for pointers** -- `[addr]`, `*addr`, `0x...` previews, and `fs:[off]` in MCP `veh_evaluate` and DAP evaluate (watch/hover) now read pointer-sized values, so `*esp` and `fs:[0x18]` no longer merge the following dword.
- **Step over (F10) could kill the debuggee** -- IPC request structs were sent without zero-initialization, so the `passException` byte added to `ContinueRequest` carried stack garbage in the step-over temp-breakpoint path. When it was nonzero the DLL forwarded the breakpoint to SEH and the target terminated with `STATUS_BREAKPOINT`. Reproduced on x86 (timing-dependent; debug logging hid it). All adapter and MCP IPC requests are now value-initialized.
- **Step over stopped twice on a function's last line** -- when the next source line had no code (e.g. a closing brace), the step range was empty and the first single-step inside the same line counted as a line change, so x86 needed two F10 presses to leave `}`. Step over now compares the actual source line of each step with the starting line (address range only as a fallback), and skips compiler-generated hidden lines.
- **DAP `continue` resumed only the selected thread** -- since the continue-state change, `continue` with a `threadId` resumed just that thread, leaving others frozen after an all-threads stop (and stranding stop-on-entry launches continued with a different thread id). `continue` now resumes all threads unless the client sends `singleThread: true`, as the DAP specification requires.
- **Batch steps did not wait for completion** -- `veh_step_in/over/out` inside `veh_batch` returned as soon as the step command was sent, so a following `veh_registers` could observe the pre-step state. Steps now wait for completion exactly like direct calls.
- **Batch address arguments used an outdated parser** -- literal arithmetic (`0x1000+0x34`), full-consumption checks, and overflow rejection from v1.1.13 now apply to batch and breakpoint-action steps.
- **MCP tool failures set `isError`** -- results with a top-level `error` (including failures returned through `veh_toolbox` `call`, which now hoists the inner `error`) are flagged `isError: true` instead of appearing successful to MCP clients.
- **Marketplace publication verification tolerates propagation delay** -- the guarded release script now polls the Marketplace's public extension metadata for up to fifteen minutes after a successful publish instead of treating the first stale response as a failed publication. The v1.1.17 release took roughly eight minutes to become visible after `vsce publish` returned success.

## 1.1.17 - 2026-09-16

### Added
- **Token-bounded MCP exposure profiles and lazy gateway** -- `veh-mcp-server` now defaults to a five-tool `lite` inventory with `veh_toolbox` discovery/describe/call access to the complete surface. `interactive` and `capture` keep workflow-specific eager sets at ten tools, while `--profile=full` preserves the complete legacy inventory. Hidden tools remain directly callable for existing automation, schema handles avoid repeated descriptions, and `tools/measure_mcp_schema.py` reports bounded catalog costs.
- **Targeted input-matrix capture** -- `veh_targeted_capture` applies bounded batch setup steps for up to 256 inputs in one attached session, retains an occurrence-triggered pre/post ring of ordered block/code/register/memory events, embeds a pre-trace x86/WOW64/x64 TEB/FS/GS and selected-memory snapshot, and writes one no-overwrite JSON artifact per input. Compact results include path, SHA-256, byte size, event counts, exact ordered-event drops, truncation, matched occurrence, and first failure.
- **Occurrence-triggered pre/post trace rings** -- `veh_trace_basic_blocks.target_window` selects a one-based instruction-address occurrence, retains bounded events from before the trigger, stops after the requested post window, compacts unused inline code versions, and scopes aggregate tables to the trigger/post-trigger portion. Ordered basic-block events now report exact dropped counts alongside memory/register streams.
- **Function-scoped basic-block traces** -- `veh_trace_basic_blocks.stop_on_return` records the entry stack pointer and return address, keeps tracing across calls outside the decoded range while excluding those external instructions from memory/register/code collection, and stops only when the original frame returns. Results include `stop_reason="function_return"`, the concrete return edge, external-step count, and a full destination register/stack snapshot, with direct, `veh_batch`, and breakpoint-action parity on x86 and x64.

### Changed
- **MCP documentation uses a live inventory** -- README and architecture summaries no longer hard-code tool or implementation-list counts that drift as features evolve. MCP `tools/list` is documented as the authoritative inventory for a running server.

### Fixed
- **Checkpoint-restored traces no longer alternate with zero-step entry exceptions** -- when a restored instruction pointer lands on a software breakpoint that a previous trace has already rearmed, basic-block tracing now temporarily restores the original entry byte and rearms the breakpoint after the first completed instruction (or on an early trace stop). Repeated scalar and matrix captures from the same function-entry checkpoint therefore execute the real entry instruction on every ordinal.
- **Targeted matrices reject exception and zero-step captures** -- an initial-IP occurrence match is no longer sufficient for success. Each input must execute at least one instruction and finish through `stop_reason="target_window"`; exception, zero-step, and otherwise incomplete windows are marked failed, reflected in top-level failure counts, and expose `capture_complete=false` plus an incomplete artifact status.
- **Repeated targeted capture no longer corrupts the stopped thread when restoring a committed stack region** -- checkpoint creation now recognizes the stopped thread's stack allocation, and restore copies only the logical application stack from the saved SP upward. The live VEH exception/wait frames below SP remain intact, with the skipped prefix reported explicitly, so checkpoint-isolated input matrices can run two or more traces in one attached session without aborting the control reader.
- **Memory-form NOPs no longer report false unsupported reads** -- multi-byte `NOP [reg]` encodings are recognized as non-accessing padding instead of attempting to read the decorative effective address. Protected RMW traces therefore retain their real memory events without an unrelated unsupported-read count.
- **Trace startup tolerates inaccessible image gaps without deadlocking the control pipe** -- runtime range decoding now skips reserved, `PAGE_NOACCESS`, and guard regions and limits reads to the current readable region. Recoverable SEH probes on the internal IPC thread are passed back to their local handlers instead of being surfaced as debugger stops that the blocked IPC thread could never resume.
- **Long-running trace requests no longer self-cancel at the heartbeat boundary** -- heartbeat liveness checks are deferred while a bounded synchronous control request owns the response channel, leaving the request-specific collector and client timeouts authoritative instead of aborting the pending read after 30 seconds.
- **Large ordered trace control responses no longer fail opaquely** -- multi-megabyte trace payloads now receive a 15-second read/write transfer allowance instead of the generic 3-second control-message limit. Trace failures preserve transport stage, advertised/received/expected byte counts, system error, response header size, collector stop reason, elapsed time, completed steps, and final address; forced collector timeouts are reported as `collector_timeout` instead of `legacy_or_invalid_response`.
- **Runtime-code completeness ignores unexecuted synthetic prefixes** -- ordered edge code versions are now captured from the concrete executed destination instead of a CFG-normalized aggregate block start. Self-modifying branches that enter the middle of a statically decoded block retain their zero-hit placeholder for CFG reporting without spending code budget on its unexecuted prefix or falsely marking otherwise complete inline/file captures as truncated.

## 1.1.16 - 2026-09-14

### Added
- **File-backed full trace export and reusable validation tools** -- `veh_trace_basic_blocks` can write complete JSON or streaming-friendly JSONL results to a new MCP-host file and return compact path/SHA-256/size/count/truncation metadata with direct, `veh_batch`, and breakpoint-action parity. Reusable bounded MCP scenario, trace validator, parity, and mixed-IPC runners are cataloged in `docs/DEVELOPMENT_TOOLS.md`.
- **Occurrence-scoped trace collection** -- an optional one-based dispatcher/instruction visit window collects entry-to-entry cycles in the shared ordered event space, composes explicitly with trace conditions, and reports observed visits plus started/completed state.
- **Checkpoint thread-environment capture** -- checkpoints report x86/WOW64/x64 TEB and FS/GS selector/effective-base metadata and can include a bounded TEB byte region for comparison without attempting to restore OS-managed TEB state.
- **Chunked file-backed runtime-code artifacts** -- `veh_trace_basic_blocks` can select `code_output="file"` to stream runtime block-version records through a preallocated VEH-safe ring and private one-shot data pipe into a portable `.vtc` artifact on the MCP host. Configurable 256 KiB–8 MiB chunks (4 MiB default), a bounded 400 MiB code budget, 64-bit artifact offsets, SHA-256 verification, no-overwrite paths, crash-safe partial files, and explicit byte/version/chunk/completeness metadata are supported with direct, `veh_batch`, and breakpoint-action parity; existing inline results remain unchanged.
- **Bounded ordered instruction register deltas** -- `veh_trace_basic_blocks` can opt into `collect_register_events` to retain every normally completed instruction occurrence in the shared trace-step sequence space, including OS thread ID, instruction address, and before/after values for changed GPRs, stack pointer, and flags. Empty deltas preserve unchanged occurrences; an independent budget reports exact dropped counts and explicit completeness across direct, `veh_batch`, and breakpoint-action use.
- **Bounded ordered memory-access events** -- `veh_trace_basic_blocks` can opt into `collect_memory_events` to retain per-occurrence reads and writes in the same trace-step sequence space as block/code events. Records include OS thread ID, instruction and effective address, logical access index, size, read value or write before/after values, and dependency origins; an independent event budget reports exact dropped counts and explicit completeness across direct, `veh_batch`, and breakpoint-action use.
- **Bounded runtime code versions** -- `veh_trace_basic_blocks` can opt into `collect_code`, which snapshots and deduplicates executed block bytes under independent total byte/version budgets and maps each retained version to ordered event sequences. Self-modifying code retains distinct runtime evidence; explicit code/event schema metadata and truncation flags distinguish complete from partial capture across direct, `veh_batch`, and breakpoint-action use.
- **Versioned ordered basic-block events** -- `veh_trace_basic_blocks` now identifies its aggregate response with `schema_version`, `mode`, and `thread_id`. Optional `collect_events` records a bounded event-schema-v1 stream containing the initial block entry and every observed block transition in execution order, each with its trace-step `sequence` and OS `thread_id`; `max_events`, `events_truncated`, and ordering completeness metadata make partial streams explicit. Direct calls, `veh_batch`, and breakpoint actions use the same implementation and result semantics.

### Changed
- **Richer repeatable `veh_batch` reports** -- batches can run one step program sequentially over up to 256 inputs in the same session, optionally stop at the first error, and return per-input status/step counts, first failures, occurrence-aware trace summaries, and artifact paths while preserving existing result arrays.
- **Larger bounded runtime-code capture** -- `veh_trace_basic_blocks.max_code_bytes` now accepts an explicit budget up to 16 MiB (default unchanged at 256 KiB), allowing sub-10k-instruction x86 self-modifying VM traces to retain substantially more block versions before reporting truncation. The DLL sizes its temporary single-block scratch buffer to the bounded trace range instead of duplicating the full cumulative version budget.
- **Tracked and repeatable release procedure** -- release policy now lives in `RELEASING.md`, with a validation/packaging helper that synchronizes x64/x86 artifacts without committing or publishing. Stale v1.0.4 test guidance, the packaged README's outdated MCP count and duplicate trace entry, obsolete DLL logging/test-count documentation, and generated-artifact ignore rules were refreshed; the completed dated trace proposal was reduced to its durable debugger/analyzer design boundary in `OVERVIEW.md`.

### Fixed
- **Release packages exclude local logs** -- VSIX packaging now ignores `*.log`, preventing local Marketplace/build diagnostics from being included in published extension archives.
- **Immediate recovery after a broken control pipe** -- the injected server now distinguishes real pipe disconnection from an idle read timeout, allowing a new MCP process to reconnect immediately after the previous MCP exits during a trace instead of waiting for the 30-second heartbeat cleanup.
- **Mixed-version trace IPC startup and opaque rejection errors** -- `veh_trace_basic_blocks` now negotiates request/header sizes, accepts schema-v3/v4 wire layouts, and emits the response header layout expected by the caller, so a running older MCP server can trace a target injected with the newer DLL and vice versa. Current startup failures include a structured status and reason plus the stopped-state decision, normalized IP/range, decode success, and decoded-instruction count instead of collapsing every rejection into a RIP message.
- **Pre-decrement stack writes in memory traces** -- x86/x64 `push`-family instructions now capture the actual post-decrement stack destination and its before/after values instead of reading the unchanged old-SP address. Ordered push writes and the matching pop reads therefore agree on address and value.
- **LEA dependency propagation** -- `veh_trace_basic_blocks` now carries a LEA address expression's base/index register origins into the largest enclosing destination register (including x64 EAX-to-RAX zero-extension) without reporting the address expression as a memory read.
- **Injected DLL no longer leaves runtime logs in the target directory** -- DLL logging is disabled by default instead of unconditionally creating `veh_dll_<pid>.log` in the process working directory. Adapter and MCP logging remain available through their explicit log-file options.

## 1.1.15 - 2026-09-11

### Changed
- **Release documentation synchronization** -- corrected the packaged extension's MCP tool count to 44 and updated the IPC overview through `TraceBasicBlocks` (`0x0074`) and atomic stopped-context restore (`0x0026`).

### Added
- **Experimental memory-read and dependency trace** -- `veh_trace_basic_blocks` can opt into bounded, deduplicated memory-read values and track up to 32 explicit register or memory origins through GPRs, flags, exact-address memory writes, and control-flow edges. Unsupported operands, truncation, and filtered-window incompleteness are reported explicitly; this is conservative taint-lite rather than symbolic execution.
- **Semantic summaries for `veh_trace_basic_blocks`** -- trace results now include block-level register deltas on first-observed edges, ranked hot blocks/edges, source instruction addresses, and profiles of runtime targets reached by indirect calls/jumps. Collection remains bounded inside the existing DLL trace and has direct-call/`veh_batch` parity.
- **Bounded memory-write tracing** -- `collect_memory_writes` captures effective address, size, and before/after bytes without allocating in the VEH path, deduplicates identical transitions up to `max_memory_writes`, and explicitly reports truncation and unsupported operands. Writes to executable pages are linked to a later observed execution of the changed range using trace step order.
- **Conditional trace windows and richer analysis** -- `start_condition`, `stop_condition`, and `collect_condition` compile up to four register or register-relative-memory comparisons into fixed trace bytecode. Results classify address regions, summarize repeated re-entry blocks in `loop_folds`, and expose exception code, fault RIP/address, continuation, hit count, and both context snapshots without guessing an unobserved SEH handler address.
- **Session-local checkpoints** -- four new tools create, restore, diff, and delete a bounded checkpoint containing one VEH-stopped thread context and selected memory. Restore validates mapping fingerprints and rolls back memory on failure; lifecycle changes clear checkpoints. Direct calls, `veh_batch`, and breakpoint actions share the same store.

## 1.1.14

### Added
- **`veh_trace_basic_blocks`** -- discover unknown execution paths without a per-instruction MCP loop. Starting from a VEH-stopped thread inside a bounded address range, the injected DLL single-steps and aggregates unique basic blocks and edges with execution counts. Register/stack snapshots are captured only on initial entry and the first observation of each edge; handled exception control flow is recorded as an edge using the post-handler continuation context. `max_blocks`, `max_edges`, `max_steps`, and `timeout_ms` provide independent safety limits. Supported on x86 and x64. The tool is also available in `veh_batch` and breakpoint `action` arrays with direct-call result parity and batch references such as `$N.threadId`.

### Fixed
- **RIP redirection to an unowned `INT3` terminated the target** -- an `0x80000003` reached after editing RIP/EIP at a software or hardware execute breakpoint was previously passed straight to the process, so an unhandled breakpoint disconnected the pipe and killed the target. Foreign INT3 instructions now surface as debugger exception stops; normal continue consumes the one-byte INT3 (while preserving an explicitly edited instruction pointer), and `pass_exception` still forwards it to the target's SEH chain.
- **`veh_step_in` did not stop after a hardware breakpoint** -- the hardware-breakpoint resume path now consumes step requests and arms Trap Flag, and the MCP command waits for a matching `StepCompleted` event before returning. Successful step responses include `instructionPointer`, and register inspection is immediately available when the call completes.
- **`veh_batch` silently discarded breakpoint `action` and BP metadata** -- batch-created software breakpoints now retain `condition`, `hitCondition`, `logMessage`, and `action` exactly like direct calls and report `hasAction`. Breakpoint actions run outside the pipe reader thread, so their nested commands can receive IPC responses and install additional breakpoints instead of timing out. Batch/action arrays accept canonical object steps and JSON-encoded object strings in both inline and file modes, with explicit validation errors for malformed strings; the MCP schemas now describe both representations.
- **Remote `LoadLibrary` exceptions reported as successful injection** -- `CreateRemoteThread` and `NtCreateThreadEx` previously accepted every non-zero thread exit code as an `HMODULE`, including crash statuses such as `0xC0000005`, and then wasted 3.5 seconds waiting for a pipe that could never appear. Injection now checks the wait/result APIs, recognizes NTSTATUS/exception-shaped failures, and verifies that the requested DLL exists in the target module list at the returned base. Auto mode immediately falls through to the next method; thread-hijack and APC attempts likewise require a verified module load, and launch/attach errors include per-method diagnostics.
- **`veh_continue` returned a previous process's stop after relaunch** -- a successful attach/launch now atomically resets cached stops, last-exception data, pending notifications/auto-continues, step state, filters, and breakpoint actions. Stop events carry a session generation, outstanding waits are cancelled when the session changes, and nonzero event thread IDs are checked against the current PID before a response is returned.
- **`WriteFile` function breakpoint could terminate the target during setup** -- after patching `WriteFile`, patch diagnostics and the SetBreakpoint pipe response could call that same API before breakpoint metadata was published or recursively while VEH handled the internal hit. The resulting unrecognized/reentrant INT3 escaped to the target and terminated it. Memory-patch critical sections and VEH callbacks now suppress logging on the current thread without taking locks or calling APIs, also preventing recursion through other logging dependencies.

### Changed
- **`veh_continue(threadId=X)` resume visibility** -- responses now report the thread IDs actually resumed and those still stopped by the debugger, making the existing single-thread resume behavior observable. `threadId=0` continues all debugger-stopped threads; a nonzero ID continues only that thread. The DAP `allThreadsContinued` flag now reflects the same scope.

## 1.1.13

### Added
- **`veh_terminate`** (new tool) -- kill the target from inside: the injected DLL calls `TerminateProcess` on its own process (`GetCurrentProcess()`), which always holds terminate rights regardless of any DACL the target set to block *external* `OpenProcess`. This reliably kills self-protecting targets (deny-DACL or higher integrity) that refuse external `taskkill`, replacing the fragile `WM_CLOSE -> detach -> taskkill` sequence. Auto-detaches afterward. Optional `exitCode` (default 0).

### Fixed
- **Conditional breakpoint silent free-run (critical)** -- a `condition` whose operand could not be resolved (e.g. a register-relative memory deref like `[ESI+0x34]==1000`, or any malformed expression) silently resolved to `0`, so the comparison quietly failed and the breakpoint auto-continued -- the target ran to exit with no error surfaced. The MCP condition evaluator now (a) resolves register-relative memory operands (`[reg+off]`, `[reg-off]`, `[reg+reg]`) instead of only literal addresses, and (b) **fail-safes to STOP** when any operand is unresolvable, matching the DAP path -- so a bad condition halts visibly instead of vanishing the process.
- **`veh_read_memory` / address parsing now supports literal arithmetic** -- `ParseAddress` accepts `<addr>+<off>` and `<addr>-<off>` (e.g. `0x7FF6000012C0+0x34`), which is what a batch reference like `$last.registers.esi+0x34` expands to after substitution. Previously such an address was misparsed as a module name (the leading `0x` made it "look like" a module) and rejected with `invalid address format`, forcing manual offset math. Module+RVA (`crackme.exe+0x1000`) is unchanged; module names containing `-`/`.` are not mistaken for subtraction. Arithmetic that would overflow/underflow the 64-bit address space is rejected rather than silently wrapping to a bogus address, and non-fully-consumed numeric condition operands (e.g. `0x12+0x1` inside a `condition`) are treated as unresolvable so they fail-safe to a stop.

- **`veh_launch` `stopOnEntry:false` resume race** -- the main thread was resumed inside `Launch()` *before* the VEH handler finished installing (the `WaitForReady` gate ran later in the caller), leaving a window where the target could execute without exception coverage. Resume is now deferred until after `WaitForReady`, closing the race.

### Changed
- **Unified address-expression resolver** -- extracted `DebugSession::ResolveAddrExpr`, a pure (no-IPC, no-memory-read) resolver for `literal`, `reg`, `reg+/-off`, and `reg+reg` forms, now shared by `veh_evaluate` and the conditional-breakpoint evaluator. This is why register-relative conditions became possible: the condition path runs on the IPC event-callback thread where reentrant IPC would deadlock, so it needed a resolver that touches only cached registers + `ReadProcessMemory`. Also fixes a latent `[0x10+0x20]` case in `veh_evaluate` that previously parsed only the first literal.
- **Categorized `veh_attach` failure messages** -- attach errors now distinguish the actual cause instead of a generic "check logs": CREATE_SUSPENDED / uninitialized (with a hint to use `veh_launch`), access-denied for injection (target self-protects its process object or runs at higher integrity), DLL-not-found, injection-failed, and pipe-timeout. Helps diagnose attach failures against hardened or hidden-desktop targets.
- **Docs**: clarified that memory-oriented tools (`veh_read_memory`, `veh_read_pointer_chain`, `veh_write_memory`, `veh_dump_memory`, `veh_disassemble`, `veh_modules`) are **non-stop** -- they work while the target runs, so live GUI values can be read without a breakpoint or detach/attach round-trip. Only context-dependent tools (`veh_registers`, `veh_stack_trace`, `veh_enum_locals`, `veh_step_*`) require a stopped thread.

## 1.1.12

### Added
- **`veh_set_module_breakpoint`** (new tool) -- stop when a module (DLL) whose name matches is loaded into the target. Case-insensitive substring match on the base name (e.g. `"D2Common"` matches `D2Common.dll`). The loading thread is frozen right after the module is mapped (via `LdrRegisterDllNotification`, no INT3/patching -- the target's SEH is never involved), so you can then set breakpoints inside it, resolve its exports, or dump it -- ideal for headless capture. Surfaces via `veh_continue(wait=true)` with `reason:"module-load"`. NOTE: on modern Windows the notification fires after the module's own DllMain has run, so use it to catch a module becoming present/initialized, not to freeze before its init code executes. Pass `enabled:false` to remove a pattern, or `clear:true` to remove all.
- **VS Code `stopOnModuleLoad` launch config** -- list module-name substrings in `launch.json` (works in both `launch` and `attach`) to stop when a matching DLL loads; the debugger raises a `stopped` event with reason `module load`. The MCP equivalent is `veh_set_module_breakpoint`.
- **`veh_launch` `cwd` parameter** -- set the target process's working directory (maps to `CreateProcess` `lpCurrentDirectory`). Omit to inherit the debugger's cwd (previous behavior). Fixes programs that load config/resources/DLLs by relative path from their own folder, and brings the MCP launch path to parity with the DAP path, which already supported `cwd`.
- **`veh_batch` `$last` / `$prev` references** -- resolve to the most recent step result and the one before it. `loop` `until` conditions can now reference the latest iteration's output (e.g. `until: "$last.registers.rax != 0"`); previously only fixed absolute indices (`$N`) or named `as` vars worked, so the latest step (whose index changes each iteration) was unaddressable.
- **`veh_batch` `veh_registers` field selection** -- pass `args.fields` (e.g. `["esp","eip"]`) to return only the listed registers, shrinking large per-iteration dumps inside loops.

### Fixed
- **`veh_batch` returned 64-bit register names on 32-bit targets** -- the batch `veh_registers` always emitted `rax`/`rsp`/`rip`, so a 32-bit reference like `$N.registers.esp` silently failed to resolve (surfacing later as `invalid stoull`). It now mirrors the direct tool: 32-bit targets get `eax`/`esp`/`eip`, and the flags key is `eflags` for both paths.
- **`veh_batch` "Not attached" no longer hides process exit** -- batch tool calls after the target exits now report `Not attached - target process exited (code N)` (matching the direct MCP path) instead of a bare `Not attached to any process`, distinguishing an exit from a detach.
- **Reliable process-exit detection** -- exit-vs-detach messages now use `WaitForSingleObject` instead of comparing the exit code to `STILL_ACTIVE`, so a target that genuinely exits with code 259 is no longer misreported as still-attached (both the direct and batch paths).
- **Hardened module-load IPC** -- the `SetModuleLoadStop` handler force-terminates the fixed 256-byte module-name field before use (guards against a non-NUL-terminated payload), and the module-load stop clears any stale step/pass-exception flags so they cannot leak into the next breakpoint.

## 1.1.11

### Added
- **`veh_read_pointer_chain`** (new tool) -- follow a multi-level pointer chain in a single call instead of N round-trips. Give a `base` and `offsets[]`; it dereferences `*(cur+offset)` at each hop (auto-detects 4/8-byte pointers for x86/x64), returns every hop and the final resolved address. `derefFinal:false` yields the final address itself (no last deref); `size>0` also reads bytes at the resolved address.
- **`veh_launch` `env` parameter** -- pass environment variables to the target (object `{"KEY":"VAL"}` or array `["KEY=VALUE"]`), applied on top of the inherited parent environment. Enables debugging headless processes that are configured via env vars.
- **`veh_set_data_breakpoint` `condition` / `hitCondition`** -- filter noisy hardware watchpoints. The `value` token resolves to the current value at the watched address (size-aware), e.g. `value != 0` skips zero-writes from a clear-helper; `hitCondition:"5"` stops only on the 5th write.

### Changed
- Stack traces now fall back to parsing the module's PE export table when DbgHelp yields no name / an `OrdinalNNNNN` placeholder / a far-off symbol (PDB-less modules), producing accurate function labels instead of misleading nearest-export guesses.
- `veh_set_source_breakpoint` / `veh_set_function_breakpoint` tool descriptions now explain deferred (pending) behavior, so agents recognize a `pending:true` response as normal (not an error) and know to poll `veh_list_breakpoints`.

### Fixed
- Conditional breakpoints using memory dereference (`[addr]`) or the data-breakpoint `value` token now read target memory correctly for launched processes -- the target handle was missing `PROCESS_VM_READ`, so such conditions silently evaluated against 0.

## 1.1.1 (2026-07-01)

### Added
- **Deferred (pending) breakpoints** -- Source/function breakpoints on symbols whose module is not loaded yet are no longer dropped. They are kept as `pending` and automatically bound when the module loads (via `LdrRegisterDllNotification` -> re-resolve through the PDB).
  - DAP: a pending BP is reported with `verified: false`, then a `breakpoint` event (reason `changed`, `verified: true`) is sent once it binds -- VS Code fills in the breakpoint automatically.
  - MCP: `veh_set_source_breakpoint` / `veh_set_function_breakpoint` return `{"pending": true}`; `veh_list_breakpoints` shows `status: "pending" | "active"`. Re-resolution runs on a dedicated worker thread (the module-load event arrives on the reader thread, where synchronous IPC would deadlock).

### Fixed
- **Attach/launch race: breakpoints set before the VEH handler finished installing** -- `Connect` returned as soon as the named pipe accepted, but the DLL's `veh.Install()` could still be in progress. Added `PipeClient::WaitForReady()`: after connect (and before the reader thread starts) the client synchronously waits for the DLL's `Ready` event, which the DLL sends only after VEH installation is guaranteed. Applied to all DAP/MCP attach/launch/reconnect paths. If `Ready` times out the client proceeds with a warning -- no regression vs. previous behavior.
- **VEH handler double-install race** -- `VehHandler::Install()` had no lock, so `InitThread` and the pipe server thread could both call `AddVectoredExceptionHandler`. Serialized with a mutex and a re-check of `installed_` inside the lock.
- **x86 build was broken** -- `pipe_server.cpp` referenced `ctx.Rip` (x64-only; x86 uses `Eip`) and shifted a 32-bit `size_t` left by 32 (undefined behavior on x86). Both fixed; the x86 DLL (`vcruntime_net32.dll`) now builds cleanly and deferred/attach features are verified on an x86 (WoW64) target.

### Changed
- **MCP server instructions block compressed** -- Removed redundant descriptions from Typical workflow steps; merged two `veh_continue` key-point lines into one. Added `veh_batch` flow-control hint (`$N` references, `if`/`loop`/`for_each`). Reduces per-turn token overhead with no behavior change.

## 1.1.0 (2026-04-16)

### Fixed
- **MCP server zombie process**: `veh-mcp-server.exe` lingered after Claude Code session ended.
  - Root cause: `PeekNamedPipe` returns `TRUE + avail=0` even after the write end closes, causing infinite `Sleep(10)` loop.
  - Fix 1 (transport layer): replaced `PeekNamedPipe` polling with blocking `ReadFile`; pipe close triggers `ERROR_BROKEN_PIPE` immediately. `Stop()` uses `CancelSynchronousIo` to unblock the read thread.
  - Fix 2 (server layer): `Run()` loop opens parent process handle on startup and polls `WaitForSingleObject(hParent, 0)` every 100ms as a second-layer guard -- catches cases where stdin is NUL/console instead of a real pipe.

### Added
- **`veh_launch` / `veh_attach`: optional `logFile` parameter** -- pass a file path to enable server-side logging at runtime (e.g. `"logFile": "veh-mcp.log"`). Omitting the parameter disables logging (default).

### Changed
- **Installer no longer sets `--log=veh-mcp.log` by default** -- eliminates stray `.log` files created on every MCP tool invocation. Use the new `logFile` parameter in `veh_launch`/`veh_attach` when logging is needed.

## 1.0.99 (2026-03-30)

### Added
- **veh_trace_calls**: Runtime call/jmp target monitoring (35th tool). Sets breakpoints on call sites, runs the program naturally, and collects actual target addresses with API names in a lock-free ring buffer. Enables 100% accurate IAT reconstruction

### Improved
- **veh_resolve_imports** major rewrite:
  - `follow_exceptions`: passes non-SINGLE_STEP exceptions to SEH for exception-based obfuscated thunks (Themida/VMProtect style)
  - UEF safety net: prevents process crash when SEH does not handle the exception
  - Call stub: proper x64 calling convention (16-byte alignment + 32-byte shadow space)
  - Diagnostic trace log: returns last 16 RIP addresses + exception codes on failure
  - `target_modules` / `system_only`: module filtering to eliminate false positives from packer DLLs
  - Static analysis engine: follows direct jmp/call/ret/indirect[mem] without CPU execution
  - DR register cleanup: zeros DR0-DR7 before trace to prevent anti-debug detection
  - SymFromAddr validation: verifies function entry point (displacement <= 0x100)
  - IsExecutableAddr check: validates static follow targets are in executable memory

### Fixed
- `traceCalls` active flag load: `memory_order_relaxed` -> `acquire` (data race)
- `AnalyzeFlow` prefix loop buffer overread (missing bounds check)
- `AnalyzeFlow` REX/legacy prefix parse order (Intel SDM compliance)
- `pendingInt3Addr`/`pendingInt3Byte` changed to `std::atomic` (data race)
- UEF only installed when `parkStub` allocation succeeds

## 1.0.98 (2026-03-30)

### New Features (MCP: 33 -> 34 tools)
- **veh_resolve_imports**: Batch-resolve obfuscated/packed imports by single-stepping from thunk addresses until RIP enters a loaded DLL. Returns `module!function` for each thunk. Processes up to 2000 imports in a single call. Uses SymFromAddr for function name resolution

### Bug Fixes
- **resolve_import timeout**: VEH thread now properly waits for stopped state before context restore (prevents hang)

## 1.0.97 (2026-03-30)

### New Features
- **veh_batch file mode**: Load batch steps from a JSON/JSONC file. `veh_batch({file: "patch_sequence.json"})`. Supports `//` comments (JSONC). Zero-token reuse of debug scripts

### Bug Fixes
- **batch patches module+RVA**: `write_memory` patches in batch now correctly resolve `module.exe+0x1000` addresses
- **batch ResolveAddress**: Extracted shared module+RVA helper, eliminated duplicate code
- **batch file audit**: Path traversal mitigation (`..` blocked), fread/ftell error checks

## 1.0.96 (2026-03-30)

### New Features (MCP: 31 -> 33 tools)
- **veh_trace_register**: Trace register changes by single-stepping inside the DLL (zero IPC overhead per step). Returns the instruction that caused the change, old/new values. Modes: `changed`, `equals`, `not_equals`. Thread must be stopped at a breakpoint
- **veh_trace_memory**: Trace memory writes using a temporary hardware data breakpoint and VEH event callback. Returns the writing instruction, thread ID, old/new values. Auto-resumes process, returns on first write detected

## 1.0.95 (2026-03-30)

### New Features
- **Module+RVA address syntax**: All address parameters now accept `module.exe+0x1000` format (e.g. `crackme.exe+0x40900`). Eliminates manual ASLR base calculation. Works in all tools and veh_batch
- **mainModule in launch/attach**: Response now includes main module name, base address, and size. Saves a veh_modules round-trip
- **ignore_exceptions filter**: `veh_continue(ignore_exceptions=[0x80000003])` auto-passes listed exception codes to SEH while catching real crashes. Persistent until changed. Enables CFF/obfuscated binary debugging
- **BP action**: `veh_set_breakpoint(action=[...])` auto-executes batch steps on hit, then auto-continues. Eliminates per-hit agent round-trips. Same format as veh_batch steps

## 1.0.94 (2026-03-29)

### New Features
- **veh_batch**: Execute multiple debugger commands in a single MCP call. Supports `$N` variable references (e.g. `$0.registers.rsp`), and control flow: `if`/`else`, `loop`/`until`/`max`, `for_each`/`as`/`do`. Reduces agent round-trips from N turns to 1

### Architecture
- **DebugSession class**: Extracted pure C++ API from McpServer (no JSON dependency). MCP tools and veh_batch both delegate to DebugSession

## 1.0.93 (2026-03-29)

### Bug Fixes
- **trace_callers stale event drain**: After auto-resume/pause, cached stop events from the tracing period are now cleared. Prevents false stop on next `veh_continue(wait=true)`
- **Shellcode fire-and-forget self-cleanup**: Shellcode thread now unregisters from VEH on exit (prevents tid reuse causing BP skip)
- **ContinueRequest zero-init**: Fixed uninitialized `passException` field that could randomly forward exceptions to SEH
- **ResumeAllStoppedThreads**: Now clears `passExceptionFlags` to prevent stale flags from previous sessions
- **Batch write size limit**: Added 1000-patch cap to prevent long IPC blocking

## 1.0.92 (2026-03-29)

### New Features
- **pass_exception (veh_continue)**: Forward exceptions to process's own SEH handler instead of swallowing them. Enables debugging CFF/obfuscated binaries that use INT3 or structured exceptions for control flow. `veh_continue(pass_exception=true)`
- **Batch write (veh_write_memory)**: Patch multiple addresses in a single call with `patches` array. `veh_write_memory({patches: [{address, data}, ...]})`
- **Shellcode crash reporting**: veh_execute_shellcode now returns crash details (exceptionCode, exceptionAddress) when shellcode crashes, instead of polluting the next veh_continue with stale exceptions
- **trace_callers auto-resume**: Automatically resumes stopped process before tracing, pauses after collection

### Enhancements
- **veh_dump_memory**: Response now includes `sha256` checksum, `fileSize`, and `verified` fields for file integrity confirmation
- **Shellcode SEH wrapper**: Shellcode threads are wrapped in __try/__except and registered with VEH handler to prevent exception leakage to the debugger event queue

## 1.0.91 (2026-03-29)

### New Features (MCP: 26 -> 30 tools)
- **veh_dump_memory**: Dump memory to binary file (up to 64MB, chunked 1MB reads). Avoids hex string token overhead that made large reads impractical
- **veh_allocate_memory**: Allocate memory pages in target process with selectable protection (rwx/rw/rx/r)
- **veh_free_memory**: Free previously allocated memory pages
- **veh_execute_shellcode**: All-in-one shellcode execution -- allocates RWX page, copies code, creates thread, waits for completion, frees page. Supports fire-and-forget mode (timeout_ms=0) for persistent patches

### Enhancements
- **Evaluate expressions (MCP + DAP)**: Both `veh_evaluate` and VSCode Debug Console now support complex expressions:
  - `[reg+offset]` / `[reg-offset]` -- e.g. `[RSP+0x8]`, `[RBP-0x20]`
  - `[reg+reg]` -- e.g. `[RAX+RBX]`
  - `[reg]` -- e.g. `[RSP]` (single register dereference)
  - `gs:[offset]` -- TEB-relative access on x64, e.g. `gs:[0x60]` for PEB pointer
  - `fs:[offset]` -- TEB-relative access on x86 (WoW64)
  - Architecture validation: `fs:[]` rejected on x64, `gs:[]` rejected on x86
- **BP ID separation**: HW breakpoint IDs now start at 10001 (SW BPs start at 1), eliminating ID collision between software and hardware breakpoints
- **breakpointType in veh_continue**: Response now includes `"breakpointType": "software"|"hardware"` when stopped at a breakpoint, removing ambiguity

### Bug Fixes
- **ExecuteShellcode crash on timeout**: TerminateThread followed by immediate VirtualFree could crash if thread hadn't fully terminated. Added WaitForSingleObject after TerminateThread to guarantee thread death before freeing code page
- **DumpMemory unsigned underflow guard**: Prevented potential infinite loop when DLL returns more data than requested

## 1.0.90 (2026-03-22)

### Bug Fixes
- **HW breakpoint DR registers not applied**: Data breakpoints (`veh_set_data_breakpoint`) returned success and appeared in list, but DR0-DR7 were not actually set when target was stopped. VEH handler now applies current HW BPs to context before returning, and `ApplyHwBreakpointsToAllThreads` updates `stoppedContexts` directly for VEH-stopped threads
- **Pause + Continue resume missing**: `pause` used OS `SuspendThread` but `continue` only signaled VEH events, leaving threads frozen. Continue now also calls `ResumeAll()` for OS-suspended threads
- **Disassembler wrong mode for x86**: Disassembler always defaulted to x64 mode, showing `push rbp` instead of `push ebp` for x86 targets. Now auto-detects bitness on launch/attach (both MCP and DAP)
- **dbghelp.dll conflict in target directories**: DLL injection failed when target folder contained old/incompatible `dbghelp.dll`. VEH DLL now uses `/DELAYLOAD:dbghelp.dll` and pre-loads from system directory
- **x86 (WoW64) injection failure**: DLL bitness detection in DAP used process-based check before process creation (always returned x64). Added PE file-based detection (`IsExe32Bit`). Also fixed WoW64 `LoadLibraryA` resolve from existing x86 processes with cmd.exe fallback
- **MCP injection method hardcoded**: MCP `veh_launch` always used `CreateRemoteThread`. Changed default to `Auto` and added `injectionMethod` parameter
- **Re-attach crash after detach**: Threads stopped in VEH handler retained TF (Trap Flag) after forced resume during detach. After VEH uninstall, the pending SINGLE_STEP exception had no handler, crashing the target. VEH handler now clears TF and pendingRearm on forced resume (3 paths: BP hit, HW BP, StepComplete)
- **Duplicate breakpoint at same address**: Setting a BP at an already-breakpointed address created a duplicate entry. Now returns existing BP id (re-enables if disabled). MCP `swBreakpoints_` list also deduplicates by id
- **trace_callers wrong caller address (x64)**: `ReadCallerFromStack` read `[RSP]` which is only correct at function entry. Replaced with `RtlVirtualUnwind` for accurate caller resolution regardless of BP position within the function. x86 retains `[ESP]` (no PE unwind tables available)
- **Nonexistent BP removal returns success**: `RemoveBreakpoint`/`RemoveHwBreakpoint` used fire-and-forget `SendCommand`, always reporting success even for invalid IDs. Changed to `SendAndReceive` with `NotFound` status check
- **Wrong threadId step returns timeout instead of error**: Step commands on non-stopped threads blocked until timeout with no useful message. DLL now validates thread is stopped (`IsThreadStopped`) before stepping, returns `NotFound`. MCP reports descriptive error with threadId
- **trace_callers on DLL internal thread**: Pipe server thread hitting trace BP caused IPC processing delays. VEH handler now skips caller collection for the internal IPC thread (`internalTid_` atomic check)
- **Breakpoint rearm failure (single-hit only)**: `ResumeStoppedThread`/`ResumeAllStoppedThreads` erased `stoppedContexts_` before `SetEvent`, causing VEH handler to mistake normal continue for detach -- clearing TF and canceling rearm. INT3 was never reinstalled after first hit. Fixed by deferring context cleanup to VEH handler (after restore) and adding `forDetach` flag to `ResumeAllStoppedThreads`
- **Exception not captured (ACCESS_VIOLATION etc.)**: VEH handler only handled INT3 and SINGLE_STEP, silently passing all other exceptions. Now catches crash-like exceptions (ACCESS_VIOLATION, INT_DIVIDE_BY_ZERO, ILLEGAL_INSTRUCTION, etc.), pauses the thread, and reports via IPC. DAP sends `stopped(reason=exception)`, MCP returns `reason: "exception"` from `veh_continue(wait=true)`. Exception details available via `exceptionInfo` / `veh_exception_info`
- **MCP `veh_continue(wait=true)` race with running process**: When target was already running (e.g. `stopOnEntry=false`), events occurring before `veh_continue` call were lost -- `bpHitOccurred_` was reset to false, IPC Continue resumed the stopped thread prematurely. Now checks for cached events before resetting, returns immediately if an event already occurred
- **Rapid consecutive step race condition**: VEH handler called `callback_` (sending IPC event) before creating the wait event handle (`GetOrCreateThreadEvent`). If the adapter responded fast enough with the next step command, `IsThreadStopped` returned false ("Thread not stopped"). Fixed by creating the wait event before firing the callback. Also fixed handle lifecycle: VEH handler now owns handle closure (was previously closed by `ResumeStoppedThread`, risking use-after-close)
- **Internal thread BP deadlock**: Setting a breakpoint on functions used by the DLL pipe server thread (e.g. `Sleep`, `GetCurrentProcessId`) caused deadlock -- the pipe server thread stopped in VEH handler, blocking all IPC. VEH handler now detects internal thread BP hits and transparently skips them (restore original byte + TF + rearm, no callback/wait)
- **Internal thread visible in threads list**: `RegisterInternalThread` was called inside the server thread (race with adapter's first `EnumerateThreads`). Pipe server thread appeared in thread list until a system function BP was set. Fixed by signaling thread ID back to `Start()` via condvar and registering before `Start()` returns

### Improvements
- **VEH handler `NotifyAndWait` refactor**: Extracted repeated stop/wait/resume pattern (context save, event create, callback, wait, context restore) from 4 exception paths into a single `NotifyAndWait` method with `WaitResult` enum
- **`thread_local` replaced with `TlsAlloc`**: `PendingRearm` per-thread state changed from `thread_local` to `TlsAlloc`/`HeapAlloc` for ManualMap DLL injection compatibility
- **SyscallResolver -- VEH handler WinAPI BP immunity**: VEH handler path no longer calls any WinAPI that could have user breakpoints set on it. All critical syscalls (`NtProtectVirtualMemory`, `NtFlushInstructionCache`, `NtWaitForSingleObject`, `NtCreateEvent`, `NtClose`, `NtSetEvent`) are copied from ntdll stubs to an RWX page at init time. Stub parsing uses a built-in x86/x64 instruction length decoder (no Zydis dependency in DLL). `GetCurrentThreadId`, `TlsGetValue`, `TlsSetValue`, `GetLastError` replaced with TEB direct reads (`__readgsqword`/`__readfsdword`). TLS expansion slots (index 64-1088) also handled via TEB pointer
- **Shutdown leak-safe**: `SyscallResolver::Shutdown()` intentionally does not `VirtualFree` the exec page -- threads woken during `Uninstall` may still be executing copied stubs. OS reclaims on process exit

## 1.0.83 (2026-03-21)

### Features
- **runAsInvoker option**: Bypass UAC elevation prompt by running target with current privileges (`__COMPAT_LAYER=RunAsInvoker`). Available in DAP (`launch.json`), MCP (`veh_launch`), and VSCode UI. Default: `false`

## 1.0.82 (2026-03-21)

### Bug Fixes
- **Auto+APC double-free**: When `Auto` injection fell back to `QueueUserAPC`, `remoteStr` was freed twice (once internally by APC, once by cleanup). Added `apcUsed` flag to track APC-internal memory ownership
- **ThreadHijack shellcode free timing**: Freeing shellcode memory before confirming DLL load could crash the target (shellcode still executing). Now only freed after module load is confirmed
- **OnRestart orphan process**: If pipe connection failed after successful relaunch, the new process was left alive with no way to terminate. Now calls `TerminateProcess` on pipe connect failure
- **OnRestart targetPid_ stale**: `targetPid_` was assigned before checking relaunch success, leaving stale state on failure. Now assigned only after success
- **CreateProcessA mutable buffer**: `lpCommandLine` must point to a writable buffer per MSDN contract. Changed from `string::data()` to `vector<char>`

### Improvements
- **Launch error diagnostics**: Added `LaunchResult.error` field with detailed `GetLastError` info (file not found, access denied, bad PE format, etc.). Propagated to both MCP and DAP error responses
- **DLL not found messages**: Now specify exact DLL name per architecture (`vcruntime_net.dll` for x64, `vcruntime_net32.dll` for x86)
- **veh_evaluate description**: Added guidance for indirect call tracing (vtable dispatch via register dereference)

### Tests
- Converted 5 test files from hardcoded absolute paths to relative paths
- Added `test_launch_errors.py` (10 tests for error diagnostics)
- Added `test_crackme_debug.py` (12 tests for real-world debugging scenarios)
- Removed deprecated `test_register_syntax.py` v1

## 1.0.81 (2026-03-19)

### Bug Fixes
- **Pipe server self-suspend deadlock**: DLL pipe server thread appeared in `EnumerateThreads()` result, causing `GetContext()`/`SuspendThread()` to deadlock when called on it (internal thread registry + filtering)
- **Stale response pipe contamination**: Fire-and-forget commands (Pause, Continue, Step) left unconsumed responses on the pipe, causing subsequent `SendAndReceive` queries to receive wrong data ("truncated data" error). Fixed by adding `expectedCommand_` check in ReaderThread to drop stale responses
- **Pause response consumed**: Changed `ToolPause` from `SendCommand` (fire-and-forget) to `SendAndReceive` to properly consume the DLL response
- **ReaderThread exit false-positive**: When reader thread exited (pipe disconnect), `SendAndReceive` returned `true` with empty data instead of `false`. Added `responseAborted_` flag for proper failure propagation
- **GetOverlappedResult unchecked**: `AsyncReadExact`/`AsyncWriteExact` ignored `GetOverlappedResult` return value, potentially masking I/O errors
- **Connect timeout handle leak**: `stopEvent_` handle leaked when `Connect()` timed out
- **SetContext deadlock prevention**: Added `IsInternalThread()` guard to `SetContext()` and `SuspendThread()` (same as `GetContext()`)

## 1.0.80 (2026-03-19)

### Bug Fixes
- **Transport closed root cause**: Child process stdout (printf/cout) leaked into MCP server's JSON-RPC pipe, corrupting transport. Fixed by adding `DETACHED_PROCESS` flag to CreateProcess (affects both MCP and DAP)
- **continue(wait) hang on process exit**: condvar predicate now checks `!attached_` in addition to `bpHitOccurred_`, so process exit immediately wakes the wait instead of blocking until timeout
- **stepOver hang on process exit**: Same condvar fix applied to `stepCv_` wait; ProcessMonitor and ProcessExited handler now also notify `stepCv_`
- **ProcessMonitor always notifies**: Removed `attached_` guard from ProcessMonitor cleanup block -- even if another code path already set `attached_=false`, condvar notification is always sent to prevent deadlocks
- **installer.cpp stdout leak**: Changed 7 `printf()` calls to `fprintf(stderr)` to prevent potential stdout pipe contamination in `--install` mode

## 1.0.79 (2026-03-19)

### Bug Fixes
- **MCP Transport closed on target crash**: ProcessMonitor used detach() allowing pipe cleanup to race with concurrent tool calls, crashing the MCP server. Now uses SetEvent + join for safe cancellation
- **MCP race condition**: Set attached_=false before pipe cleanup to block new tool calls immediately; signal bpHitCv_ before Disconnect so veh_continue(wait) exits cleanly

## 1.0.78 (2026-03-19)

### Bug Fixes
- **MCP Connection closed on target crash**: ProcessMonitor now fully cleans up pipe state when target process exits, preventing stale pipe from breaking subsequent launch/attach
- **MCP re-attach support**: `veh_attach` detects existing DLL pipe (WaitNamedPipeW) and skips injection, enabling detach -> re-attach to same PID
- **MCP race conditions**: Fixed bpMutex_ missing on breakpoint clear, targetProcess_ double-close race between ProcessMonitor and ToolDetach
- **DAP ProcessMonitor**: Added automatic crash detection for DAP adapter (sends terminated event on process exit)
- **DAP ProcessMonitor thread safety**: StopProcessMonitor uses SetEvent + join instead of detach, preventing use-after-free on restart/cleanup
- **DAP duplicate terminated event**: atomic flag prevents OnTerminate and ProcessMonitor from both sending terminated event

## 1.0.77 (2026-03-19)

### Bug Fixes
- **MCP reader thread blocked by long-running tools**: Tool calls now run in a detached thread, so blocking tools (veh_continue wait=true, veh_launch, veh_attach) no longer freeze the entire MCP server (-32000 Connection closed)
- **veh_launch/veh_attach pipe connect timeout**: Reduced from 7000ms to 3500ms

## 1.0.76 (2026-03-19)

### New Features
- **veh_continue wait mode**: `veh_continue(wait=true, timeout=N)` blocks until breakpoint hit, exception, pause, or process exit. Default timeout 10s, max 300s. Eliminates need for polling or notification handling
- **MCP instructions field**: Initialize response includes workflow guide for AI agents (launch -> set BP -> continue(wait=true) -> inspect -> step -> repeat)

### Improvements
- **MCP standard notifications**: Changed `notifications/message` to `notifications/logging` (MCP spec compliance, 7 sites)
- **Improved tool descriptions**: `veh_continue` documents wait/timeout params; `veh_step_in`/`veh_step_over` clarify synchronous behavior

## 1.0.75 (2026-03-19)

### Bug Fixes
- **MCP stderr pipe buffer block**: Redirect stderr fd to NUL in MCP mode. Some clients (e.g. Codex) have no stderr reader timeout, causing pipe buffer (~4KB) to fill, blocking server writes and stalling stdout responses ("Transport closed")
- **veh_attach hangs on CREATE_SUSPENDED process**: Detect uninitialized suspended processes (thread suspend count + low module count) and return immediate error instead of blocking 12+ seconds on injection timeout

### Improvements
- **Auto-detach on re-attach/re-launch**: `veh_attach` and `veh_launch` now auto-detach from previous session instead of returning "Already attached" error
- **Updated tool descriptions**: `veh_attach` description warns about CREATE_SUSPENDED processes; `veh_launch` clarifies it handles process creation internally

## 1.0.74 (2026-03-19)

### Bug Fixes
- **MCP server stdin EOF zombie**: Server process did not exit when stdin was closed by the MCP client (e.g. Codex CLI "Transport closed"). Root cause: CRT `_read()` failed to detect broken pipe on Windows. Replaced with Win32 `PeekNamedPipe` + `ReadFile` and added `CloseCallback` to propagate transport shutdown to the server loop
- **MCP stdout unbuffered**: Added `setvbuf(stdout, NULL, _IONBF, 0)` to ensure JSON-RPC responses are flushed immediately

## 1.0.73 (2026-03-19)

### New MCP Tool (25 -> 26)
- **veh_trace_callers** -- Trace all callers of a function for N seconds (like Cheat Engine's "Find out what accesses this address"). Returns unique caller addresses with hit counts

### Bug Fixes
- **StartEventListener race condition**: Reader thread might not have entered its loop before SendAndReceive was called, causing condvar timeout. Now waits for reader thread ready signal before returning
- **VEH trace lock-free**: Replaced mutex + unordered_map in VEH handler with lock-free ring buffer to prevent malloc deadlock when breakpoint hits inside heap allocator
- **Trace BP race condition**: StopTrace before Remove to prevent threads from entering normal BP wait path during teardown
- **RSP dereference protection**: Added SEH __try/__except around stack pointer read in trace mode to handle invalid RSP gracefully
- **TraceCallers IPC pack alignment**: Moved TraceCallerEntry/TraceCallersResponse inside #pragma pack(1) scope to prevent array indexing mismatch

### Improvements
- **snake_case instructionReference fallback**: Accept both `instructionReference` (DAP spec) and `instruction_reference` (snake_case) in setInstructionBreakpoints and setBreakpoints for non-standard DAP client compatibility
- **Trace BP conflict protection**: Skip removing trace breakpoint if a user-set breakpoint already existed at the same address

## 1.0.72 (2026-03-18)

### Bug Fixes
- **DAP StepOver BP rearm + CALL**: Same fix as MCP 1.0.71 applied to DAP adapter fallback path. When PDB path falls back to legacy stepping, BP rearm could enter CALL functions instead of skipping

## 1.0.71 (2026-03-18)

### Bug Fixes
- **StepOver on BP with next CALL**: When stepping over a non-CALL instruction sitting on a breakpoint, the BP rearm mechanism caused 2 instructions to execute. If the second was a CALL, step-over entered the function instead of skipping it. Now pre-checks if the next instruction is CALL via `IsNextInstructionCall()` and uses temp BP to skip
- **StepOver synchronous wait**: ToolStepOver now waits for StepCompleted event before returning, preventing race conditions with subsequent register reads

### Improvements
- **"Not attached" detailed messages**: All 23 "Not attached" error sites now check if the target process has exited and include the exit code (e.g. "Not attached - target process exited (code 0)")
- **Launch file validation**: `veh_launch` checks if the program file exists before attempting launch. Returns "File not found: <path>" instead of generic "Launch failed"
- **Launch error includes path**: "Launch failed" now includes the program path for easier debugging
- **OpenProcess permission fix**: Added `PROCESS_QUERY_LIMITED_INFORMATION` to OpenProcess flags so `GetExitCodeProcess` can retrieve the exit code
- **Unicode-safe file check**: Replaced `GetFileAttributesA` with `std::filesystem::exists()` for path validation

## 1.0.70 (2026-03-18)

### New MCP Tools (19 -> 25)
- **veh_set_source_breakpoint** -- Set breakpoint by source file and line number (resolves via PDB symbols)
- **veh_set_function_breakpoint** -- Set breakpoint by function name (resolves via PDB symbols)
- **veh_evaluate** -- Evaluate register names, memory addresses, and pointer dereferences
- **veh_set_register** -- Modify CPU register values on stopped threads
- **veh_exception_info** -- Get last exception details (code, address, description)
- **veh_list_breakpoints** -- List all active software and hardware breakpoints

### Enhanced Existing Tools
- **veh_set_breakpoint** -- Added `condition`, `hitCondition`, `logMessage` parameters for conditional breakpoints and logpoints

### Conditional Breakpoint Infrastructure
- Condition evaluation using register comparisons and memory reads (e.g. `RAX==0x1000`, `[0x7FF600001000]==42`)
- Hit condition support (break after N-th hit)
- Logpoint support with register interpolation (e.g. `"RSP={RSP}, value={RAX}"`)
- Auto-continue when condition not met or logpoint fires (deadlock-safe via pending queue)

### DLL Improvements
- **SetRegister IPC handler** -- DLL now handles SetRegister commands with VEH-aware context modification
- **VEH context restore on resume** -- Modified registers are correctly applied when VEH-stopped threads resume (3 handler paths: BP hit, HW BP, step complete)

### Bug Fixes
- **hwBreakpoints_ accessed without mutex** -- Added bpMutex_ protection in set/remove/list data breakpoint operations
- **veh_evaluate with threadId=0** -- Now returns error instead of sending invalid IPC request

## 1.0.66 (2026-03-18)

### Bug Fixes
- **Codex CLI: Transport closed on MCP tool calls** -- Codex sends `resources/list`, `resources/templates/list`, and `prompts/list` during MCP initialization. Server returned `-32601 Method not found`, which Codex treated as fatal. Now returns empty lists per MCP spec

## 1.0.65 (2026-03-18)

### Bug Fixes
- **MCP server not updated after extension upgrade** -- The `--install` command updated `settings.json` and per-project entries in `.claude.json`, but missed the root-level `mcpServers` in `.claude.json`. After upgrading (e.g. 1.0.5 to 1.0.64), the old version's binary kept running. Now updates all MCP path entries (global + per-project) in `.claude.json`
- **Uninstall left stale entries in .claude.json** -- `--uninstall` only removed from `settings.json` and `claude mcp remove`. Now also cleans up `.claude.json` (global + per-project mcpServers)

## 1.0.64 (2026-03-18)

### Bug Fixes
- **Hardcoded threadId=1 in DAP adapter** -- 5 places assumed DAP thread ID 1 (stopOnEntry event, OnStackTrace, OnVariables, OnEvaluate, OnSetExpression). Our debugger uses OS thread IDs, so hardcoding 1 caused wrong thread context in multi-threaded targets. Now uses `launchedMainThreadId_` or `lastStoppedThreadId_` as appropriate fallbacks

### Improvements
- **Process exit auto-detection (MCP)** -- Background monitor thread watches target process handle; sends `process_exited` notification with exit code when process terminates
- **IPC error messages include exit code and pipe state** -- `IpcErrorMessage()` now distinguishes: process exited (with code), pipe disconnected (crash), or IPC timeout
- **Specific DLL failure responses** -- Memory read/write errors mention "address may be invalid or inaccessible"; register/thread/locals errors hint at likely cause (thread state, PDB symbols); "Invalid response" now says "truncated data"

## 1.0.63 (2026-03-18)

### Bug Fixes
- **Hardware data breakpoints not applied to running threads** -- `SetHwBreakpoint` only stored BP in internal data structure but never wrote DR0-DR3 registers to thread contexts. Now immediately applies DR registers to all threads via `GetThreadContext`/`SetThreadContext` after set/remove
- **Unhelpful "IPC failed" error messages** -- All 17 IPC error sites now check if the target process has exited and return specific messages: "Target process has exited" or "IPC communication failed (pipe broken or timeout)" instead of generic "IPC failed"

### Improvements
- **MCP tool descriptions clarify OS thread ID** -- `threadId` parameter descriptions now say "OS thread ID (from veh_threads)" to prevent confusion with DAP's 1-based thread IDs

## 1.0.62 (2026-03-18)

### Bug Fixes
- **MCP launch: process frozen after veh_launch** -- `ToolLaunch` never called `ResumeThread` on the main thread after `CREATE_SUSPENDED` injection. The process stayed OS-suspended forever, and `veh_continue` only does VEH-level resume. Added `ResumeMainThread()` to MCP server, called from `ToolLaunch` (when `stopOnEntry=false`), `ToolContinue`, `ToolStepIn/Over/Out`, and `ToolDetach`

## 1.0.61 (2026-03-18)

### Improvements
- **GDB/LLDB register syntax** -- `evaluate` now accepts `$rax`, `$rip` etc. in addition to `RAX`, `rip`. The `$` prefix is stripped before matching

## 1.0.6 (2026-03-18)

### Bug Fixes
- **MCP server not connecting to Claude Code** -- MCP stdio transport used DAP-style `Content-Length` framing instead of MCP-standard newline-delimited JSON. Claude Code could never parse the server's responses, showing "Failed to connect". Added `McpStdioTransport` class with correct framing
- Fix `ResumeAllStoppedThreads` not closing event handles / clearing stepFlags (resource cleanup consistency with `ResumeStoppedThread`)

## 1.0.5 (2026-03-18)

### New Features
- **veh_enum_locals**: Enumerate local variables and parameters for a stopped thread's stack frame. Returns variable names, types, addresses, and values. *(present since this version but undocumented)*
- **PDB inline frame-based StepOver (O(1))** -- `SymbolEngine` uses `SymGetLineFromAddrW64` to calculate next source line address, sets a single temp BP + Continue instead of O(n) single-steps. Falls back to legacy step when Jcc detected in range or PDB unavailable
- **Register modification** -- Double-click register values in Variables panel to edit them
- **Conditional breakpoints** -- Break only when condition is met (e.g. `RAX==0x1234`, `*0x7FF600!=0`)
- **Hit count breakpoints** -- Break on Nth hit (e.g. hit count = 5, break on 5th hit)
- **Log points** -- Log messages to Debug Console without stopping (e.g. `RAX={RAX}, ptr={*0x7FF600}`)
- **Debug registers (DR0~DR7) in Variables panel** -- Hardware breakpoint addresses (DR0~DR3), status (DR6), and control (DR7) now visible in VSCode Registers scope and MCP `veh_registers` tool
- **Detach/re-attach support** -- DLL pipe server stays alive after detach, allowing re-attach without process restart
- **F9 breakpoint toggle in disassembly** -- Added `disassemblyViewFocus` keybinding and `contributes.breakpoints` for proper F9 support in disassembly view

### Bug Fixes

#### Critical
- **Reader thread deadlock on conditional breakpoints** -- `EvaluateCondition`/`ExpandLogMessage` called `SendAndReceive` from the IPC reader thread callback, blocking the only thread that could read the response. Fixed by embedding `RegisterSet` in `BreakpointHitEvent` payload and using `ReadProcessMemory` (direct Win32) for memory reads
- **Memory read values corrupted** -- All `ReadMemory` IPC responses include a 4-byte `IpcStatus` header that was not skipped. Conditional breakpoints, log points, and `readMemory` DAP request all returned data offset by 4 bytes
- **DAP `exceptionBreakpointFilters` key typo** -- JSON key was `"default_"` instead of `"default"`, causing VSCode to ignore the default-enabled state of exception filters

#### High
- **Temp breakpoint deleting user breakpoint at same address** -- StepOver temp BP removal now checks whether the BP ID belongs to a user-set breakpoint before issuing `RemoveBreakpoint`
- **`setFunctionBreakpoints` not replacing existing function BPs** -- DAP spec requires full-replace semantics; now removes all existing `BpType::Function` breakpoints before setting new ones
- **`setInstructionBreakpoints` removing function BPs** -- Added `BpType` enum (`Source`/`Function`/`Instruction`) to `BreakpointMapping`; each `set*Breakpoints` handler now only removes its own type
- **Restart losing args and cwd** -- `launchArgStr_` and `launchCwd_` now saved in `OnLaunch` and reused in `OnRestart`
- **Restart sending duplicate `initialized` event** -- Removed spurious `SendEvent("initialized")` from `OnRestart`
- **Stepping state race condition** -- All stepping variables now protected by `steppingMutex_` with copy-under-lock pattern on the reader thread
- **Pipe reader thread dying (error 997)** -- `ERROR_IO_PENDING` after `CancelIoEx` was misinterpreted as fatal pipe error
- **Reader thread use-after-free** -- Replaced `std::thread::detach()` with `TerminateThread` + `join()`

#### Medium
- **HW data breakpoint type mismatch** -- `readWrite` access type sent DR7 R/W value `2` instead of correct `3`
- **OnLaunch args injection** -- Command-line arguments with spaces/quotes were not escaped per Windows `CommandLineToArgvW` rules
- **OnSetDataBreakpoints race condition** -- Missing `breakpointMutex_` lock on data breakpoint operations
- **GetDllPath ANSI path** -- Replaced `GetModuleFileNameA` with `GetModuleFileNameW` in DAP adapter
- **ExceptionEvent.description buffer overread** -- Null-termination now enforced before `std::string` construction
- **SetVariable EFLAGS truncation** -- `EFLAGS` was incorrectly treated as 32-bit register due to `E` prefix check
- **ParseAddress 0 ambiguity** -- Added 2-arg `ParseAddress(str, &addr)` overload; reject invalid memoryReference with error
- **Stack trace not showing after Pause** -- `stopped` event was missing after `OnPause`
- **Instruction breakpoint offset ignored** -- VSCode sends `instructionReference + offset`; offset was not applied
- **HeartbeatAck flooding logs** -- `IpcEvent::HeartbeatAck` logged as "Unknown IPC event" on every cycle
- **MCP ProcessExited not handled** -- `attached_` flag stayed true after target exit
- **MCP GetModuleFileNameA** -- Replaced with `GetModuleFileNameW` for non-ASCII path support
- **MCP JSON parse error silently dropped** -- Invalid JSON now returns `-32700 Parse error` JSON-RPC response
- **OnCompletions column off-by-one** -- DAP `column` is 1-based; now correctly converted to 0-based

#### Low
- **Thread safety** -- Added `frameMutex_`, `sendMutex_`, `exceptionMutex_`; dataBreakpointMappings_ now under breakpointMutex_
- **memoryReference validation** -- ReadMemory/WriteMemory now reject empty memoryReference
- **IpcEvent::Paused not handled** -- Both DAP and MCP now handle DLL's Paused event
- **Log points ignoring condition** -- Log message now only emitted when condition passes
- **Stop button requires two clicks** -- VSCode sends terminate then disconnect; now both handled immediately
- **Stack frames not appearing** -- GetStackTrace fallback via GetRegisters when DLL stack walking fails
- **Registers panel empty** -- Frame ID encoding overflow with large Windows thread IDs; replaced bit-packing with sequential ID map
- **Registers scope not expandable** -- Added namedVariables hint so VSCode shows expand arrow
- **Disconnect hang** -- Response sent before Cleanup; reader thread join with 2s timeout

### Improvements
- **Disassembly/memory view shows original bytes at breakpoint addresses** -- `ReadMemory` IPC handler masks active INT3 (`0xCC`) bytes with the saved `originalByte`, so disassembly always displays original instructions regardless of breakpoint state
- **Removed hardcoded debug logging** -- `D:/veh-adapter.log` fallback removed; use `--log=FILE` or launch.json `logFile` option
- **Fixed EasyAntiCheat false claim in README** -- VEH does not bypass kernel anti-cheats
- **Added OVERVIEW.md** -- Architecture and IPC protocol reference for AI agent onboarding

## 1.0.4 (2026-03-17)

- Unreleased on Marketplace (VSIX packaged with stale binaries). All changes included in 1.0.5.

## 1.0.3 (2026-03-17)

- Add extension icon

## 1.0.2 (2026-03-16)

- Security: Replace all ANSI Win32 APIs with Unicode (W) versions for proper path handling
- Security: Fix command injection in installer (CreateProcessW with lpApplicationName)
- Security: Add toml++ library for proper TOML parsing (Codex CLI support)
- Security: Atomic file writes with temp+rename pattern for config files
- Fix: MCP server bitness detection — PE header-based for launch, pid-based for attach
- Fix: Disassembler null safety check
- Fix: ToolDetach SendCommand exception handling
- Fix: WaitForSingleObject zombie process prevention
- Auto-register MCP server on extension activation

## 1.0.1 (2026-03-16)

- Fix MCP installer: Claude CLI support (`claude mcp add --scope user`)
- Auto-register permissions (`mcp__veh-debugger__*`)
- Updated binaries

## 1.0.0 (2026-03-16)

- Initial release
- VEH-based debugging (no Windows Debug API)
- Software breakpoints (INT3)
- Hardware breakpoints (DR0-DR3) — memory read/write watch
- 4 DLL injection methods (CreateRemoteThread, NtCreateThreadEx, Thread Hijack, QueueUserAPC)
- PDB symbol support (source-level debugging)
- x86 and x64 process debugging
- Zydis disassembler with full operand display
- Memory read/write
- TCP remote debugging mode
- MCP tool server for AI agent integration (19 tools)
