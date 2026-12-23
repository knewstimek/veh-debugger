#pragma once
#include <windows.h>
#include <cstdint>
#include <vector>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <map>
#include <memory>
#include <set>
#include "ipc_transport.h"

namespace veh {

class PipeClient : public IIpcTransport {
public:
	// The least time any exchange with a guest backend, or with a backend on
	// another machine, waits. A guest backend pauses the VM and runs guest-owned
	// calls; a network link can lose a few seconds (seen on a wireless one).
	static constexpr int kAgentMinimumTimeoutMs = 30000;
	// Empty = the VEH DLL pipe of the target; otherwise the exact pipe name an
	// out-of-process backend was told to serve.
	// minimumTimeoutMs: a floor for every exchange.
	explicit PipeClient(std::wstring pipeName = {}, int minimumTimeoutMs = 0)
		: pipeName_(std::move(pipeName)), minimumTimeoutMs_(minimumTimeoutMs) {}
	uint32_t PeerProcessId() const override;
	~PipeClient() override { Disconnect(); }

	// Connect to VEH DLL's named pipe (overlapped)
	bool Connect(uint32_t targetPid, int timeoutMs = 7000) override;
    bool ConnectToPeer(uint32_t targetPid, int timeoutMs, HANDLE peerProcess); // borrowed exact startup handle
	void Disconnect() override;
	bool IsConnected() const override { return connected_; }
	std::string CloseReason() const override;

	// Send command (fire-and-forget)
	bool SendCommand(IpcCommand cmd, const void* payload = nullptr, uint32_t payloadSize = 0) override;

	// Send command and receive response (blocks until response or timeout)
	bool SendAndReceive(IpcCommand cmd,
		const void* payload, uint32_t payloadSize,
		std::vector<uint8_t>& response, int timeoutMs = 3000,
		PipeExchangeDiagnostics* diagnostics = nullptr) override;

	// Connect 직후, StartEventListener 전에 호출. DLL이 클라 연결 후 보내는 Ready
	// 이벤트를 동기로 수신해 VEH 핸들러 설치 완료를 보장한다(attach race 방지).
	// 성공 시 true, 타임아웃/오류 시 false (호출 측은 false여도 진행 가능 - 보수적).
	bool WaitForReady(int timeoutMs = 3000) override;

	// Start event listener thread (single reader thread)
	void StartEventListener(EventCallback cb) override;
	void StopEventListener() override;

	// Heartbeat: interval(기본 10초)마다 ping, 3 interval 무응답 시 연결 끊김 판정
	void StartHeartbeat() override;
	void StopHeartbeat() override;
	void SetHeartbeatInterval(uint32_t ms) { heartbeatIntervalMs_ = ms; }

protected:
	void ReaderThread();
	void HeartbeatThread();
	bool AwaitingReply();

	// Overlapped I/O helpers
	virtual bool AsyncReadExact(void* buf, DWORD size, DWORD timeoutMs = 3000);
	virtual bool AsyncWriteExact(const void* buf, DWORD size, DWORD timeoutMs = 3000);
	virtual void CancelPendingIo();

	std::wstring pipeName_;
	int minimumTimeoutMs_ = 0;
	HANDLE pipe_ = INVALID_HANDLE_VALUE;
	HANDLE stopEvent_ = nullptr;
	std::atomic<bool> connected_{false};
	std::mutex sendMutex_;       // write 직렬화
	std::mutex sendReceiveMutex_; // Ordinary request lane (wire has no request IDs).
	std::mutex traceMutex_;       // Standard trace replies may overlap ordinary requests.
	std::mutex requestStateMutex_; // heartbeat timeout과 동기 요청 상태 직렬화
	size_t requestsInFlight_ = 0;

	// 단일 리더 스레드
	std::thread readerThread_;
	std::atomic<bool> running_{false};
	EventCallback eventCallback_;

	// 하트비트
	std::thread heartbeatThread_;
	std::atomic<bool> heartbeatRunning_{false};
	uint32_t heartbeatIntervalMs_ = 10000;
	std::atomic<uint64_t> lastRecvTime_{0};  // GetTickCount64
	std::atomic<uint32_t> closeError_{0};    // what closed it: WAIT_TIMEOUT = heartbeat silence

	// 리더 스레드 시작 대기용
	std::mutex readerReadyMutex_;
	std::condition_variable readerReadyCv_;
	bool readerReady_ = false;

	// Ready 핸드셰이크용. reader thread가 Ready(0x1000) 이벤트를 수신하면 signal.
	// WaitForReady는 이 condvar만 대기 -> 동기 부분 읽기로 인한 프레이밍 desync 없음.
	// (WaitForReady는 StartEventListener로 reader가 시작된 후 호출해야 한다.)
	std::mutex readyMutex_;
	std::condition_variable readyCv_;
	bool readyReceived_ = false;

	// 응답 대기용
	std::mutex responseMutex_;
	struct PendingReply {
		std::condition_variable ready;
		bool completed = false;
		bool aborted = false;
		PipeExchangeFailure failure = PipeExchangeFailure::None;
		DWORD systemError = ERROR_SUCCESS;
		uint32_t advertisedPayloadSize = 0;
		std::vector<uint8_t> data;
	};
	// At most one waiter for each command; separate lanes have disjoint command IDs.
	std::map<uint32_t, std::shared_ptr<PendingReply>> pendingReplies_;
	void AbortPendingRepliesLocked(PipeExchangeFailure failure, DWORD systemError, uint32_t advertisedPayloadSize = 0);
	// A failed write or partial direct read leaves the stream position unknown, so the
	// connection refuses requests until reconnect.
	bool desynced_ = false;
	// A timed-out request still owes exactly one reply. Replies are matched by command,
	// so that reply is discarded and the same command is refused until it arrives;
	// other commands keep working.
	std::set<uint32_t> orphanedReplies_;
	PipeExchangeFailure responseFailure_ = PipeExchangeFailure::None;
	DWORD responseSystemError_ = ERROR_SUCCESS;
	uint32_t responseAdvertisedPayloadSize_ = 0;
};

} // namespace veh
