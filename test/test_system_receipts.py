"""System-event and hidden-hook receipts must not imply absent or installed state on failure."""
from pathlib import Path

from build_paths import RELEASE
from owned_mcp_client import OwnedMcpClient


AGENT = str(Path(RELEASE) / "guest_backend_fixture.exe")
TARGET = str(Path(RELEASE) / "test_target.exe")
SYSTEM_TOOLS = {
    "processes", "kernel_modules", "system_memory", "translate", "address_space", "hidden_hook", "events",
    "transparency", "msr", "cpuid", "port_io", "idt", "apic", "pci",
}


def check_unavailable(client, expected, absent):
    """A command the session does not advertise names the session, direct and in a batch."""
    for tool, args in (
        ("veh_transparency", {}),
        ("veh_address_space", {}),
        ("veh_msr", {"index": "0x10"}),
    ):
        result = client.tool(tool, args)
        text = result.get("error", "")
        assert all(part in text for part in expected), (tool, result)
        assert not any(part in text for part in absent), (tool, result)
        batch = client.tool("veh_batch", {"steps": [{"tool": tool, "args": args}]})
        assert batch["results"][0]["result"] == result, (tool, result, batch)


def check_support_reports(client):
    """backend.unsupported, unavailable commands and refused rules point at the actual cause."""
    guest = {"pid": 424242, "target_scope": "guest", "agent": AGENT,
             "agent_args": ["--metadata", "system-receipts-refused"]}
    attached = client.tool("veh_attach", guest)
    assert attached.get("success"), attached
    unsupported = set(attached["backend"]["unsupported"])
    assert SYSTEM_TOOLS & unsupported == SYSTEM_TOOLS - {"hidden_hook", "events"}, attached
    check_unavailable(client, ("does not advertise", "guest-scope"), ("attach with a", "veh_processes"))
    hook = {"operation": "add", "address": "0x1000", "set": {"rax": "0x10"}}
    event = {"operation": "add", "type": "cpuid"}
    for tool, args, fields in (("veh_hidden_hook", hook, "address and pid"),
                               ("veh_event", event, "type, pid, tid, cpu, mode and action")):
        omitted = client.tool(tool, args).get("error", "")
        assert "unsupported by this backend" in omitted and fields in omitted, omitted
        assert "pass pid=424242" in omitted, omitted
        chosen = client.tool(tool, dict(args, pid=424242)).get("error", "")
        assert fields in chosen and "pass pid=" not in chosen, chosen
    assert client.tool("veh_detach").get("success")

    attached = client.tool("veh_attach", {"target_scope": "vm", "agent": AGENT,
                                          "agent_args": ["--metadata", "machine"]})
    assert attached.get("success"), attached
    unsupported = set(attached["backend"]["unsupported"])
    assert SYSTEM_TOOLS & unsupported == SYSTEM_TOOLS - {"processes"}, attached
    check_unavailable(client, ("vm-scope", "veh_processes", "veh_detach", "target_scope=guest"), ("attach with a",))
    assert "vm-scope" in client.tool("veh_hidden_hook", dict(hook, pid=4242)).get("error", "")
    assert client.tool("veh_detach").get("success")

    # The injected DLL serves none of them: one family name, and a backend is what is missing.
    launched = client.tool("veh_launch", {"program": TARGET, "stopOnEntry": True})
    assert launched.get("success"), launched
    unsupported = set(launched["backend"]["unsupported"])
    assert "system_inspection" in unsupported and not SYSTEM_TOOLS & unsupported, launched
    check_unavailable(client, ("veh-dll", "attach with a backend running below the OS"), ("-scope",))
    assert client.tool("veh_terminate").get("success")


def run():
    with OwnedMcpClient() as client:
        client.initialize("system-receipts")
        for mode in ("error", "short", "long", "ok", "empty", "count"):
            attached = client.tool("veh_attach", {
                "pid": 424242, "target_scope": "guest", "agent": AGENT,
                "agent_args": ["--metadata", "system-receipts-" + mode],
            })
            assert attached.get("success"), attached

            cases = (
                ("veh_event", {"operation": "list"}),
                ("veh_hidden_hook", {"operation": "list"}),
                ("veh_event", {"operation": "remove", "id": 7}),
                ("veh_hidden_hook", {"operation": "remove", "id": 7}),
                ("veh_event", {"operation": "add", "type": "cpuid", "value": "0x1"}),
                ("veh_hidden_hook", {
                    "operation": "add", "pid": 424242, "address": "0x1000", "set": {"rax": "0x10"},
                }),
            )
            for tool, args in cases:
                result = client.tool(tool, args)
                listing = args["operation"] == "list"
                rejected = mode in ("error", "short", "long") or (listing and mode == "count")
                if rejected:
                    assert "error" in result, (mode, tool, args, result)
                    assert not any(key in result for key in ("events", "hooks", "removed", "id")), result
                elif listing:
                    key = "events" if tool == "veh_event" else "hooks"
                    expected = 0 if mode == "empty" else 1
                    assert len(result[key]) == expected and "error" not in result, (mode, tool, result)
                    if expected:
                        assert result[key][0]["id"] == 7, result
                elif args["operation"] == "remove":
                    assert result.get("removed") == 7 and "error" not in result, result
                else:
                    assert result.get("id") == 7 and "error" not in result, result
                    if tool == "veh_hidden_hook":
                        note = result.get("note", "")
                        assert "Registration confirmed" in note and "does not report" in note, result
                        assert "every hit" not in note, result

                batch = client.tool("veh_batch", {"steps": [{"tool": tool, "args": args}]})
                assert batch["results"][0]["result"] == result, (mode, tool, result, batch)
                assert batch["failed"] == (1 if rejected else 0), batch

            assert client.tool("veh_detach").get("success")
        check_support_reports(client)
    print("PASS system event/hook exact receipts, valid empty lists, bounded counts, support reports and direct/batch parity")


if __name__ == "__main__":
    run()
