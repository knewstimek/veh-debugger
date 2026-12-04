"""Exercise consecutive and queued DAP instruction steps with bounded I/O."""
import os

from build_paths import RELEASE
from dap_test_client import DapClient

ADAPTER = os.path.join(RELEASE, "veh-debug-adapter.exe")
TARGET = os.path.join(RELEASE, "test_target.exe")


def main():
    client = DapClient(ADAPTER)
    try:
        client.initialize()
        launch = client.request("launch", {"program": TARGET, "stopOnEntry": True})
        assert launch.get("success"), launch
        client.event("initialized")
        configured = client.request("configurationDone")
        assert configured.get("success"), configured
        entry = client.event("stopped")
        breakpoint = client.request("setFunctionBreakpoints", {
            "breakpoints": [{"name": "WorkFunction"}],
        })
        assert breakpoint.get("success") and breakpoint["body"]["breakpoints"][0]["verified"], breakpoint
        continued = client.request("continue", {"threadId": entry["body"]["threadId"]})
        assert continued.get("success"), continued
        hit = client.event("stopped", predicate=lambda message: message["body"]["reason"] == "breakpoint")
        thread_id = hit["body"]["threadId"]
        arguments = {"threadId": thread_id, "granularity": "instruction"}

        def same_thread(message):
            return message["body"].get("threadId") == thread_id

        for index in range(50):
            response = client.request("stepIn", arguments)
            assert response.get("success"), (index + 1, response)
            client.event("stopped", predicate=same_thread)
        print("PASS: all 50 consecutive instruction steps stopped")

        pending = {client.send("stepIn", arguments) for _ in range(20)}
        accepted = 0
        while pending:
            response = client.wait_for(lambda message: message.get("type") == "response" and
                                       message.get("request_seq") in pending)
            pending.remove(response["request_seq"])
            accepted += bool(response.get("success"))

        assert accepted, "all queued instruction steps were refused"
        for _ in range(accepted):
            client.event("stopped", predicate=same_thread)
        print(f"PASS: queued instruction steps completed: {accepted} accepted, {20 - accepted} refused")
    finally:
        client.close()


if __name__ == "__main__":
    main()
