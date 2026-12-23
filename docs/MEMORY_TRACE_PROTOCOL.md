# Memory trace, version 1

Which instructions read or write some memory, for seconds or hours, without
stopping anything. The packed little-endian layouts, limits and field meanings
are in `src/common/memory_trace_protocol.h`; this file states what the layouts
do not. The clock, stop reasons and register order are those of
[caller capture](CALLER_CAPTURE_PROTOCOL.md).

| Command | ID | Request | Successful response |
|---|---|---:|---|
| QueryMemoryTrace | 0x0078 | 4 | QueryResponse: 248 |
| StartMemoryTrace | 0x0079 | 280 | Response: 904 |
| StopMemoryTrace | 0x007A | 16 | Response: 904 |
| ReadMemoryTrace | 0x007B | 32 | 904 + 296 per instruction, at most maxBytes |

A backend advertises all four or none, in `GetCapabilities.commands`. Such a
backend also takes any bytes of one page and `kTraceAccessRead` alone in
`TraceMemoryCollect`, which is the same trace of one range, waited for.

## Rules for a backend

- **Start** watches every range from one instant or none. It never resumes or
  pauses the target. A refusal carries its reason (`FailureReasonV1`), for
  example an address without memory in the address space it needs.
- **Traces**: when `maxTraces` are kept, a stopped one gives way to a new one, a
  running one never (`LimitReached`). IDs are nonzero and not reused within a
  connection. The end of the connection ends its traces.
- **Ranges**: one lies within one 4 KB page; several may share a page. A user
  address is watched in the attached process only, a kernel address in every
  process and system thread. The range follows its page to other physical
  memory; while there is none, `NoPage` is set.
- **An instruction** keeps its index, so a cursor stays valid while the trace
  runs. Everything but `hits`, `access` and `lastTimestamp` is the first
  access's, with registers and stack from before the instruction. The same code
  address in two ranges, or through another mapping, is a separate entry.
  The order of entries says nothing about time; `firstTimestamp` does. While the
  trace runs, an earlier access on another CPU may still replace the first one.
- **Counting**: `hits` counts every access. `lostHits` and `unlistedHits` say how
  many have no record and no entry; `Incomplete` is set for a lost one, and when
  a range ended before the trace did.
- **Cost**: every instruction that uses the page of a range runs under the
  monitor. `pagePasses` counts them, and `maxPagePasses` ends that range alone.

## In MCP

`veh_trace_memory` with `operation=status|start|read|stop`. The reply keeps the
names of the collection mode: `total_hits`, `lost_hits`, `dropped_hits`.
`test/test_memory_trace.py` checks the tool against a synthetic backend in
`test_target/memory_trace_fixture.h`; it does not qualify a real one.
