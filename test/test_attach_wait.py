"""Local attach by executable name through DAP, MCP, and first-step batch."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

from build_paths import RELEASE
from dap_test_client import DapClient
from mcp_test_client import McpClient


@contextmanager
def running_target(target):
    child = subprocess.Popen([str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)


def start_after_wait_begins(target, log, attach, verify):
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(attach)
        deadline = time.monotonic() + 8
        while not log.exists() or b"Waiting for a process by executable name" not in log.read_bytes():
            if pending.done():
                raise AssertionError(pending.result())
            assert time.monotonic() < deadline, "Attach did not enter process wait"
            time.sleep(0.01)
        with running_target(target) as child:
            verify(pending.result(timeout=20), child.pid)


def verify_mcp(result, pid):
    assert result.get("pid") == pid and "error" not in result, result


def main():
    with tempfile.TemporaryDirectory(prefix="veh-attach-wait-") as workdir, ExitStack() as stack:
        root = Path(workdir)
        target = root / (root.name + ".exe")
        shutil.copyfile(Path(RELEASE) / "test_target.exe", target)
        existing = [stack.enter_context(running_target(target)) for _ in range(2)]
        options = {"processName": target.name.upper(), "attachTimeoutMs": 10000, "attachPollIntervalMs": 20}
        for batch in (False, True):
            with McpClient() as client:
                client.initialize()
                if not batch:
                    invalid = client.tool("veh_attach", {**options, "attachPollIntervalMs": 0})
                    assert "positive integer" in invalid.get("error", ""), invalid
                    external = client.tool("veh_attach", {"pid": 4, "agent": str(target), "attachTimeoutMs": 100})
                    assert external.get("error", "").startswith("attachTimeoutMs"), external
                    start = time.monotonic()
                    expired = client.tool("veh_attach", {
                        **options, "attachTimeoutMs": 100, "attachPollIntervalMs": 5000
                    }, timeout=3)
                    assert "Timed out" in expired.get("error", ""), expired
                    assert time.monotonic() - start < 3
                log = root / f"mcp-{batch}.log"
                args = {**options, "logFile": str(log)}

                def attach_mcp():
                    if batch:
                        result = client.tool("veh_batch", {"steps": [{"tool": "veh_attach", "args": args}]})
                        return result["results"][0]["result"]
                    return client.tool("veh_attach", args)

                start_after_wait_begins(target, log, attach_mcp, verify_mcp)

        log = root / "dap.log"
        client = DapClient(str(Path(RELEASE) / "veh-debug-adapter.exe"), f"--log={log}")
        try:
            client.initialize()
            conflict = client.request("attach", {**options, "processId": 123})
            assert not conflict["success"] and "omits processId" in conflict["message"], conflict

            def verify_dap(result, pid):
                assert result["success"], result
                threads = client.request("threads")
                assert threads["success"] and threads["body"]["threads"], (pid, threads)
                assert f"Attached to PID={pid}".encode() in log.read_bytes(), pid

            start_after_wait_begins(target, log, lambda: client.request("attach", options), verify_dap)
        finally:
            client.close(terminate_debuggee=False)
        assert all(child.poll() is None for child in existing), "A pre-existing instance was affected"
    print("PASS: process-name attach through DAP, MCP, and batch")


if __name__ == "__main__":
    main()
