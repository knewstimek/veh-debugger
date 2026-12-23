"""Detailed hit-time caller capture contract through real MCP, without a VM."""
import hashlib
import json
from pathlib import Path
import tempfile

from build_paths import RELEASE
from owned_mcp_client import OwnedMcpClient

AGENT = str(Path(RELEASE) / "guest_backend_fixture.exe")


def attach(client, mode="cc-ok"):
    result = client.tool("veh_attach", {"pid": 424242, "agent": AGENT,
        "target_scope": "guest", "agent_args": ["--metadata", mode]})
    assert result.get("success"), result


def call(client, operation="status", batch=False, **args):
    args = dict(mode="detailed", operation=operation, **args)
    if batch:
        value = client.tool("veh_batch", {"steps": [{"tool": "veh_trace_callers", "args": args}]})
        return value["results"][0]["result"]
    return client.tool("veh_trace_callers", args)


def good(value):
    assert "error" not in value, value
    return value


def artifact(value, owned):
    receipt = value["output_file"]
    path = Path(receipt["path"])
    owned.append(path)
    data = path.read_bytes()
    assert str(len(data)) == receipt["size"]
    assert hashlib.sha256(data).hexdigest() == receipt["sha256"]
    assert value["storage_completed"] and "records" not in value and "output_file" in value["note"]
    return data


KERNEL = "0xFFFFF80012345678"


def run_version2(client, directory, owned):
    """Several captures, kernel scope, unknown threads and reads while active."""
    attach(client, "cc2-ok")
    status = good(call(client))
    assert status["protocol_version"] == 2 and status["available"] and status["maxCaptures"] == 3, status
    assert status["kernelScope"] and status["trace_ids"] == [] and status["trace_id"] is None
    assert status["maxDurationMs"] == 86400000
    kernel = good(call(client, "start", address=KERNEL, scope="kernel", max_page_passes=100000,
                       duration_ms=2400000, max_hits="0", stack_bytes=4096))
    assert kernel["config"]["scope"] == "kernel" and kernel["config"]["max_page_passes"] == 100000
    assert kernel["config"]["duration_ms"] == 2400000 and kernel["pagePasses"] == "5000"
    user = good(call(client, "start", batch=True, address="0x1000", stack_bytes=0))
    assert user["config"]["scope"] == "process" and user["trace_id"] != kernel["trace_id"]
    assert good(call(client))["trace_ids"] == [kernel["trace_id"], user["trace_id"]]
    # Records of an active capture, each with its thread or null for an unknown one.
    page = good(call(client, "read", trace_id=kernel["trace_id"], max=2))
    assert page["active"] and page["nextCursor"] == "2" and page["hasMore"]
    known, unknown = page["records"]
    assert known["execution_mode"] == "kernel" and (known["pid"], known["tid"]) == (4, 8)
    assert known["threadObject"].lower() == "0xffffa00000001080" and int(known["cr3"], 16) == 0x1AD000
    assert known["stack"]["capturedBytes"] == 4096
    assert (unknown["pid"], unknown["tid"], unknown["threadObject"]) == (None, None, None)
    assert page["start"] == {"timestamp": "9007199254741000", "utc_ns": "1790000000000000001"}
    idle = good(call(client, "read", trace_id=kernel["trace_id"], cursor="2", max=2))["records"][0]
    assert (idle["pid"], idle["tid"]) == (0, 0)
    records = good(call(client, "read", trace_id=user["trace_id"], max=3))["records"]
    assert [(r["pid"], r["tid"]) for r in records] == [(424242, 77), (424242, None), (424242, 77)]
    assert "error" in call(client, "export", trace_id=kernel["trace_id"])  # active
    # Stopping one leaves the other; a full set gives up its stopped one only.
    good(call(client, "stop", trace_id=user["trace_id"]))
    assert good(call(client, "read", trace_id=kernel["trace_id"]))["active"]
    third = good(call(client, "start", address="0x1000"))["trace_id"]
    fourth = good(call(client, "start", address="0x1000"))["trace_id"]
    assert good(call(client))["trace_ids"] == [kernel["trace_id"], third, fourth]
    assert "error" in call(client, "start", address="0x1000")
    assert "error" in call(client, "read", trace_id=user["trace_id"])
    good(call(client, "stop", trace_id=kernel["trace_id"]))
    exported = good(call(client, "export", trace_id=kernel["trace_id"],
                         output_file={"path": str(directory / "kernel.jsonl"), "format": "jsonl"}))
    lines = [json.loads(line) for line in artifact(exported, owned).splitlines()]
    assert len(lines) == 4 and lines[2]["value"]["tid"] is None

    attach(client, "cc2-ok")
    for invalid in ({"address": KERNEL}, {"address": "0x1000", "scope": "kernel"},
                    {"address": KERNEL, "scope": "system"}, {"address": KERNEL, "scope": 1},
                    {"address": "0x1000", "max_page_passes": -1}, {"address": "0x1000", "max_page_passes": 2**32},
                    {"address": "0x1000", "duration_ms": 86400001}):
        assert "error" in call(client, "start", **invalid), invalid
    assert good(call(client))["trace_ids"] == []
    attach(client, "cc2-no-kernel")
    assert not good(call(client))["kernelScope"]
    assert "error" in call(client, "start", address=KERNEL, scope="kernel")
    assert "error" in call(client, "start", address="0x1000", max_page_passes=5)
    attach(client, "cc2-bad-ids")
    assert "error" in call(client)
    for mode, reason in (("cc2-page-passes", "page_passes"), ("cc2-page-lost", "page_lost"),
                         ("cc2-exited", "target_exited"), ("cc2-bad-reason", None)):
        attach(client, mode)
        limit = 0 if reason is None else 7
        trace = good(call(client, "start", address=KERNEL, scope="kernel", max_page_passes=limit))["trace_id"]
        stopped = call(client, "stop", trace_id=trace)
        if reason is None:
            assert "error" in stopped, stopped
            continue
        assert good(stopped)["stop_reason"] == reason, stopped
        assert stopped["incomplete"] == (reason == "page_lost")
    for mode, start in (("cc2-bad-mode", {"address": KERNEL, "scope": "kernel"}), ("cc2-bad-pid", {"address": "0x1000"})):
        attach(client, mode)
        trace = good(call(client, "start", **start))["trace_id"]
        assert "error" in call(client, "read", trace_id=trace, max=1), mode


def run(directory, owned):
    with OwnedMcpClient() as client:
        client.initialize()
        run_version2(client, directory, owned)
        # A version 1 backend: its limits stay, and what it cannot do is refused.
        attach(client)
        assert good(call(client))["protocol_version"] == 1
        for unsupported in ({"address": KERNEL, "scope": "kernel"}, {"address": "0x1000", "max_page_passes": 1},
                            {"address": "0x1000", "duration_ms": 60001}):
            assert "error" in call(client, "start", **unsupported), unsupported
        attach(client, "cc-exited-thread")
        trace = good(call(client, "start", address="0x1000"))["trace_id"]
        good(call(client, "stop", trace_id=trace))
        records = good(call(client, "read", trace_id=trace, max=3))["records"]
        assert [(r["pid"], r["tid"]) for r in records] == [(424242, 77), (424242, None), (424242, 77)]
        for mode in ("cc-ok", "cc-x86"):
            for batch in (False, True):
                attach(client, mode)
                status = good(call(client, batch=batch))
                assert status["available"] and status["trace_id"] is None, status
                start = good(call(client, "start", batch=batch, address="0x1000",
                    filters=[{"register": "rcx", "mask": "0xffff", "equals": "0x1234"}]))
                trace = start["trace_id"]
                assert int(trace) > 2**53 and start["active"], start
                assert good(call(client))["trace_id"] == trace
                assert "error" in call(client, "start", address="0x1000")
                assert "error" in call(client, "read", trace_id=trace, max=1)
                summary = good(call(client, "read", trace_id=trace))
                assert summary["active"] and "records" not in summary
                stopped = good(call(client, "stop", batch=batch, trace_id=trace))
                assert not stopped["active"] and stopped["stop_reason"] == "user"
                assert good(call(client, "stop", trace_id=trace)) == stopped
                page = good(call(client, "read", batch=batch, trace_id=trace, max=2))
                assert page["nextCursor"] == "2" and page["hasMore"]
                record = page["records"][0]
                assert record["sequence"] == "1" and record["tid"] == 77
                assert record["addressBits"] == (32 if mode == "cc-x86" else 64)
                assert record["timestamp"] == "9007199254741001"
                assert record["registers"]["rcx"] == "0x1234"
                assert record["stack"]["hex"].startswith("0001020304050607")
                assert record["stack"]["status"] == "complete"
                assert page["filteredHits"] == "7"
                assert page["config"]["filters"][0]["equals"] == "0x1234"
                if mode == "cc-ok" and not batch:
                    output = good(call(client, "read", trace_id=trace, max=1,
                        output_file={"path": str(directory / "one-page.jsonl"), "format": "jsonl"}))
                    lines = [json.loads(line) for line in artifact(output, owned).splitlines()]
                    assert lines[0]["record"] == "manifest" and len(lines) == 2
                    assert lines[1]["section"] == "records" and lines[1]["value"]["sequence"] == "1"
                last = good(call(client, "read", trace_id=trace, cursor="2", max=2))
                assert last["records"][0]["sequence"] == "3" and not last["hasMore"]
                assert good(call(client, "read", trace_id=trace, cursor="3", max=2))["records"] == []
                out = directory / f"{mode}-{batch}.json"
                exported = good(call(client, "export", batch=batch, trace_id=trace,
                    output_file={"path": str(out), "format": "json"}))
                saved = json.loads(artifact(exported, owned))
                assert len(saved["records"]) == 3 and saved["cursor"] == "0"
                assert "error" in call(client, "export", trace_id=trace,
                    output_file={"path": str(out)})  # never overwrite
                newer = good(call(client, "start", address="0x1000", stack_bytes=0))
                assert newer["trace_id"] != trace
                assert "error" in call(client, "read", trace_id=trace)
                good(call(client, "stop", trace_id=newer["trace_id"]))
                empty_stack = good(call(client, "read", trace_id=newer["trace_id"], max=1))["records"][0]["stack"]
                assert empty_stack["status"] == "not_requested" and empty_stack["hex"] == ""

        for mode in ("cc-no-caps", "cc-partial-caps", "trace"):
            attach(client, mode)
            assert not good(call(client))["available"]
            assert "error" in call(client, "start", address="0x1000")
            if mode == "trace":
                assert good(client.tool("veh_trace_callers", {"address": "0x1000", "duration_ms": 50}))["totalHits"] == 0

        attach(client)
        for invalid in (
            {"max_hits": 10}, {"max_hits": "01"}, {"max_hits": "18446744073709551616"},
            {"max_hits": "0", "duration_ms": 0}, {"duration_ms": -1}, {"duration_ms": True},
            {"stack_bytes": 4097}, {"buffer_bytes": 215}, {"buffer_records": 0},
            {"filters": [{"register": "rcx", "mask": "0xf", "equals": "0x10"}]},
            {"filters": [{"register": "rcx", "mask": "0xff", "equals": "0x1", "extra": 1}]},
            {"filters": [{}] * 9}, {"duration_sec": 1}, {"include_ip": False},
        ):
            assert "error" in call(client, "start", address="0x1000", **invalid), invalid
            assert good(call(client))["trace_id"] is None  # admission never submitted
        valid = {"register": "rcx", "mask": "0xff", "equals": "0x1"}
        for field, value in (("register", "xmm0"), ("mask", "255"), ("equals", "1")):
            error = call(client, "start", address="0x1000", filters=[valid, {**valid, field: value}])["error"]
            assert error.startswith(f"filters[1].{field} must be "), error
        assert good(call(client))["trace_id"] is None
        for invalid in ({"trace_id": 9007199254740994}, {"trace_id": "09007199254740994"},
                        {"trace_id": "1", "cursor": 0}, {"trace_id": "1", "max": 257},
                        {"trace_id": "1", "output_file": {"path": "bad\0path"}}):
            assert "error" in call(client, "read", **invalid), invalid
        for mode in ("cc-no-filters", "cc-no-x64"):
            attach(client, mode)
            if mode == "cc-no-x64":
                status = good(call(client))
                assert not status["available"] and status["x86"] and not status["x64"], status
                assert "address width" in status["reason"], status
            assert "error" in call(client, "start", address="0x1000",
                filters=[{"register": "rcx", "mask": "0xff", "equals": "0x1"}])
            assert good(call(client))["trace_id"] is None
        for mode in ("cc-query-short", "cc-query-version", "cc-query-limits", "cc-query-clock"):
            attach(client, mode)
            assert "error" in call(client), mode
        for mode in ("cc-reply-short", "cc-bad-config", "cc-bad-cursor", "cc-bad-count"):
            attach(client, mode)
            assert "error" in call(client, "start", address="0x1000"), mode

        for mode in ("cc-partial", "cc-unreadable", "cc-loss", "cc-unknown-loss", "cc-no-timestamp",
                     "cc-unknown-filtered", "cc-low-limit", "cc-large", "cc-auto-stop",
                     "cc-bad-sequence", "cc-bad-registers", "cc-bad-width", "cc-bad-stack", "cc-stack-wrap", "cc-change-export"):
            attach(client, mode)
            options = {"stack_bytes": 4096} if mode == "cc-large" else {"max_hits": "3"} if mode == "cc-auto-stop" else {}
            start = good(call(client, "start", address="0x1000", **options))
            trace = start["trace_id"]
            stopped = good(call(client, "stop", trace_id=trace))
            if mode == "cc-auto-stop":
                assert stopped["stop_reason"] == "max_hits" and stopped["matchedHits"] == "3"
            if mode == "cc-low-limit":
                assert start["stackBytes"] == 16 and start["bufferRecords"] == 2 and start["bufferBytes"] == 1024
            if mode == "cc-change-export":
                assert "error" in call(client, "export", trace_id=trace)
                continue
            page = call(client, "read", trace_id=trace, max=256)
            if mode.startswith("cc-bad-") or mode == "cc-stack-wrap":
                assert "error" in page, (mode, page)
                continue
            good(page)
            if mode == "cc-large":
                saved = json.loads(artifact(page, owned))
                assert len(saved["records"]) < 32 and page["hasMore"]
                exported = good(call(client, "export", trace_id=trace))
                whole = json.loads(artifact(exported, owned))
                assert len(whole["records"]) == 32 and whole["nextCursor"] == "32"
            elif mode in ("cc-partial", "cc-unreadable", "cc-loss", "cc-unknown-loss"):
                assert page["incomplete"], page
                if mode == "cc-unknown-loss":
                    assert page["lostRecords"] is None
                exported = good(call(client, "export", trace_id=trace))
                whole = json.loads(artifact(exported, owned))
                assert whole["incomplete"]
            elif mode == "cc-no-timestamp":
                assert page["records"][0]["timestamp"] is None
            elif mode == "cc-unknown-filtered":
                assert page["filteredHits"] is None

        attach(client, "cc-filter-mismatch")
        trace = good(call(client, "start", address="0x1000",
            filters=[{"register": "rcx", "mask": "0xffff", "equals": "0x1234"}]))["trace_id"]
        good(call(client, "stop", trace_id=trace))
        assert "error" in call(client, "read", trace_id=trace, max=1)

        attach(client, "cc-reused-id")
        trace = good(call(client, "start", address="0x1000"))["trace_id"]
        good(call(client, "stop", trace_id=trace))
        assert "error" in call(client, "start", address="0x1000")

        # Detail-only options must not silently disappear in older modes.
        assert "error" in client.tool("veh_trace_callers", {"address": "0x1000", "scope": "kernel"})
        assert "error" in client.tool("veh_trace_callers", {"mode": "detour", "operation": "start",
            "address": "0x1000", "max_page_passes": 1})
        assert "error" in client.tool("veh_trace_callers", {"address": "0x1000", "stack_bytes": 32})
        assert "error" in client.tool("veh_trace_callers", {"mode": "detour", "operation": "start",
            "address": "0x1000", "stack_bytes": 32})

    # Actions run the same dispatcher and string references as direct/batch.
    log = directory / "actions.log"
    with OwnedMcpClient(args=["--log=" + str(log)]) as client:
        client.initialize()
        attach(client, "ops-action-callers")
        steps = [
            {"tool": "veh_trace_callers", "args": {"mode": "detailed", "operation": "start", "address": "0x1000"}, "as": "$capture"},
            {"tool": "veh_trace_callers", "args": {"mode": "detailed", "operation": "stop", "trace_id": "$capture.trace_id"}},
            {"tool": "veh_trace_callers", "args": {"mode": "detailed", "operation": "read", "trace_id": "$capture.trace_id", "max": 2}},
        ]
        assert client.tool("veh_set_breakpoint", {"address": "0x1800", "action": steps}).get("success")
        stop = client.tool("veh_continue", {"threadId": 77, "wait": True, "timeout": 3}, timeout=5)
        assert stop.get("breakpointId") == 7, stop
        lines = log.read_text(encoding="utf-8")
        assert "Breakpoint action completed with an error:" not in lines, lines[-2000:]
        page = good(call(client, "read", trace_id="9007199254740994", max=2))
        assert len(page["records"]) == 2

    print("PASS detailed caller versions 1 and 2, raw snapshots, exact IDs/clocks, bounds and malformed peers, immutable export, legacy compatibility and direct/batch/action parity")


if __name__ == "__main__":
    owned = []
    try:
        with tempfile.TemporaryDirectory(prefix="veh-callers-") as directory:
            run(Path(directory), owned)
    finally:
        for path in owned:
            path.unlink(missing_ok=True)
