#pragma once
#include <windows.h>
#include <cstdint>

namespace veh {

// Transfers exactly size bytes on an overlapped byte pipe. timeoutMs bounds the
// wait for each piece. On failure the last error is
//   WAIT_TIMEOUT             a read during which nothing arrived (safe to repeat), or a write
//   ERROR_INVALID_DATA       a read that ended inside the requested bytes
//   ERROR_OPERATION_ABORTED  stop was signalled
//   anything else            the pipe failed; ERROR_BROKEN_PIPE when it ended
inline bool TransferExact(HANDLE pipe, bool write, void* data, DWORD size, DWORD timeoutMs, HANDLE stop) {
	const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (!event) return false;
	auto* bytes = static_cast<uint8_t*>(data);
	DWORD total = 0, error = ERROR_SUCCESS;
	while (total < size && !error) {
		OVERLAPPED operation{};
		operation.hEvent = event;
		DWORD done = 0, wait = WAIT_OBJECT_0;
		const BOOL started = write ? WriteFile(pipe, bytes + total, size - total, nullptr, &operation)
			: ReadFile(pipe, bytes + total, size - total, nullptr, &operation);
		if (!started && GetLastError() != ERROR_IO_PENDING) { error = GetLastError(); break; }
		if (!started) {
			const HANDLE events[] = {event, stop};
			wait = WaitForMultipleObjects(stop ? 2 : 1, events, FALSE, timeoutMs);
			if (wait != WAIT_OBJECT_0) CancelIoEx(pipe, &operation);
		}
		// The operation owns this stack until it completes, and it can still have
		// completed before the cancellation: what it transferred then counts.
		if (GetOverlappedResult(pipe, &operation, &done, TRUE)) {
			total += done;
			if (!done) error = ERROR_BROKEN_PIPE;
		} else if (wait == WAIT_OBJECT_0) error = GetLastError();
		else if (wait != WAIT_TIMEOUT) error = ERROR_OPERATION_ABORTED;
		else error = total && !write ? ERROR_INVALID_DATA : WAIT_TIMEOUT;
	}
	CloseHandle(event);
	SetLastError(error);
	return !error;
}

} // namespace veh
