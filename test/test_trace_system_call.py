"""A function-scoped trace follows an API down to its system call and back.

test_target's TraceSystemCallTarget calls Sleep(0), which enters the kernel. On WoW64 a
single step into ntdll's transition to 64-bit code ended the process; the trace now runs
the system call untraced and steps on where it returns.
"""
import os

import pytest

from build_paths import RELEASE
from mcp_test_client import McpClient, inline_trace_args

TARGET = os.path.join(RELEASE, "test_target.exe")


@pytest.fixture(scope="module")
def session():
    with McpClient() as client:
        client.initialize("trace-system-call-test")
        assert client.tool("veh_launch", {"program": TARGET, "args": ["--interval", "10"], "stopOnEntry": True}).get("success")
        module = next(m for m in client.tool("veh_modules")["modules"] if "test_target" in m["name"].lower())
        yield client, int(module["baseAddress"], 16), int(module["size"], 16)


def test_a_system_call_inside_the_function_is_run_and_the_trace_returns(session):
    client, base, size = session
    bp = client.tool("veh_set_function_breakpoint", {"name": "TraceSystemCallTarget"})
    assert bp.get("success"), bp
    stop = client.tool("veh_continue", {"threadId": 0, "wait": True, "timeout": 30}, timeout=40)
    assert stop.get("stopped"), stop
    client.tool("veh_remove_breakpoint", {"id": bp["id"]})
    tid = stop["threadId"]

    trace = client.tool("veh_trace_basic_blocks", inline_trace_args({
        "threadId": tid, "start": hex(base), "end": hex(base + size),
        "stop_on_return": True, "max_steps": 2000000, "timeout_ms": 30000,
    }), timeout=60)
    assert trace.get("stop_reason") == "function_return", trace
    scope = trace["function_scope"]
    assert scope["returned"] is True and scope["external_steps"] > 0, trace

    # The target is alive: it runs on to the next stop.
    bp = client.tool("veh_set_function_breakpoint", {"name": "TraceSystemCallTarget"})
    assert bp.get("success"), bp
    stop = client.tool("veh_continue", {"threadId": 0, "wait": True, "timeout": 30}, timeout=40)
    assert stop.get("stopped") and stop["threadId"] == tid, stop
    client.tool("veh_remove_breakpoint", {"id": bp["id"]})
