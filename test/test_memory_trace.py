"""veh_trace_memory operations through the real MCP server, against a host-only synthetic backend."""
from pathlib import Path

from build_paths import RELEASE
from owned_mcp_client import OwnedMcpClient

AGENT = str(Path(RELEASE) / "guest_backend_fixture.exe")
KERNEL = "0xFFFFF80012348020"


def attach(client, mode):
    result = client.tool("veh_attach", {"pid": 424242, "agent": AGENT,
        "target_scope": "guest", "agent_args": ["--metadata", mode]})
    assert result.get("success"), result


def call(client, operation, **args):
    return client.tool("veh_trace_memory", dict(operation=operation, **args))


def good(value):
    assert "error" not in value, value
    return value


def run(client):
    attach(client, "mt-ok")
    status = good(call(client, "status"))
    assert status["available"] and status["kernelRanges"] and status["trace_ids"] == [] and status["maxRanges"] == 3, status
    ranges = [{"address": KERNEL, "size": 16}, {"address": "0xFFFFF80012348100", "access": "readwrite"},
              {"address": "0x7FF600001000", "size": 4096, "access": "write"}]
    started = good(call(client, "start", ranges=ranges, duration_ms=0, max_entries=100, max_page_passes=7))
    trace = started["trace_id"]
    assert started["active"] and started["duration_ms"] == 0 and started["max_page_passes"] == 7, started
    assert [(r["size"], r["access"]) for r in started["ranges"]] == [(16, "read"), (8, "readwrite"), (4096, "write")]
    assert "note" in started["ranges"][2] and "note" not in started["ranges"][0]

    page = good(call(client, "read", trace_id=trace, max=2))
    assert page["active"] and page["nextCursor"] == "2" and page["hasMore"] and page["ranges"][0]["pagePasses"] == 500
    assert (page["total_hits"], page["lost_hits"], page["dropped_hits"], page["incomplete"]) == (14, 1, 1, True)
    known, unknown = page["instructions"]
    first = known["first"]
    assert (first["pid"], first["tid"], known["mode"], known["access"], known["hits"]) == (4, 8, "kernel", "read", 5)
    assert [int(v, 16) for v in first["stack"]] == list(range(1, 9)) and int(first["registers"]["rcx"], 16) == 0x1234
    assert first["dataAddress"].lower() == KERNEL.lower() and "otherMapping" not in known and known["instruction"]
    assert first["utc"] == "2026-09-21T14:13:20.000000Z" and known["last"]["utc"] == "2026-09-21T14:14:20.000000Z", known
    assert (unknown["first"]["pid"], unknown["first"]["tid"], unknown["range"]) == (None, None, 1)
    assert unknown["otherMapping"] and unknown["access"] == "readwrite" and len(unknown["first"]["stack"]) == 2
    last = good(call(client, "read", trace_id=trace, cursor=page["nextCursor"]))
    code32, = last["instructions"]
    assert not last["hasMore"] and code32["mode"] == "user" and len(code32["first"]["stack"]) == 8
    assert "r8" not in code32["first"]["registers"]
    summary = good(call(client, "read", trace_id=trace, max=0))
    assert summary["instructions"] == [] and summary["totalInstructions"] == 3

    stopped = good(call(client, "stop", trace_id=trace))
    assert not stopped["active"] and stopped["stop_reason"] == "user" and "instructions" not in stopped
    assert len(good(call(client, "read", trace_id=trace))["instructions"]) == 3
    good(call(client, "start", ranges=ranges[:1]))
    assert len(good(call(client, "status"))["trace_ids"]) == 2
    assert "limit" in call(client, "start", ranges=ranges[:1])["error"]

    one = ranges[0]
    for args, text in (({}, "ranges"), ({"ranges": []}, "ranges"), ({"ranges": ranges + [one]}, "ranges"),
                       ({"ranges": [dict(one, size=0xFE1)]}, "4 KB page"), ({"ranges": [dict(one, size=0)]}, "size"),
                       ({"ranges": [one, dict(one, access="execute")]}, "ranges[1].access"),
                       ({"ranges": [dict(one, length=4)]}, "length"), ({"ranges": [one], "duration_ms": 86400001}, "duration_ms"),
                       ({"ranges": [one], "max_entries": 0}, "max_entries"), ({"ranges": [one], "address": KERNEL}, "address")):
        assert text in call(client, "start", **args)["error"], (args, text)
    for args in ({}, {"trace_id": "0"}, {"trace_id": "1x"}, {"trace_id": trace, "max": 65},
                 {"trace_id": trace, "cursor": 1}, {"trace_id": trace, "cursor": "4"}, {"trace_id": "5"}):
        assert "error" in call(client, "read", **args), args
    assert "operation" in client.tool("veh_trace_memory", {"address": KERNEL, "ranges": [one]})["error"]

    # Collecting for a fixed time takes the same ranges on such a backend.
    collected = good(client.tool("veh_trace_memory", {"address": KERNEL, "size": 16, "access": "read", "duration_ms": 10}))
    assert collected["total_hits"] == 16 and collected["instructions"][0]["access"] == "read", collected

    attach(client, "mt-refuse")
    reason = "not mapped in the kernel now"
    assert reason in call(client, "start", ranges=[one])["error"]
    assert reason in client.tool("veh_trace_memory", {"address": KERNEL, "duration_ms": 10})["error"]
    for mode in ("mt-bad-count", "mt-bad-range"):
        attach(client, mode)
        trace = call(client, "start", ranges=[one]).get("trace_id")
        assert not trace or "Malformed" in call(client, "read", trace_id=trace)["error"], mode

    attach(client, "cc-ok")  # a backend without memory traces
    assert not good(call(client, "status"))["available"]
    assert "error" in call(client, "start", ranges=[one])
    assert "size" in client.tool("veh_trace_memory", {"address": "0x1000", "size": 16, "duration_ms": 10})["error"]
    assert "access" in client.tool("veh_trace_memory", {"address": "0x1000", "access": "read", "duration_ms": 10})["error"]


if __name__ == "__main__":
    with OwnedMcpClient() as mcp:
        mcp.initialize()
        run(mcp)
    print("PASS memory trace: ranges, pages while it runs, first access, times, limits, reasons and malformed replies")
