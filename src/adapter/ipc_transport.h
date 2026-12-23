#pragma once
#include <windows.h>
#include <cstdint>
#include <functional>
#include <vector>
#include "ipc_protocol.h"

namespace veh {

constexpr uint32_t IPC_EVENT_THRESHOLD = 0x1000;

enum class PipeExchangeFailure : uint8_t {
	None = 0,
	NotRunning,
	SendFailed,
	HeaderReadFailed,
	PayloadTooLarge,
	PayloadReadFailed,
	WaitTimeout,
	ReaderAborted,
	EarlierReplyPending, // the same command timed out earlier and its reply has not arrived
};

struct PipeExchangeDiagnostics {
	PipeExchangeFailure failure = PipeExchangeFailure::None;
	uint32_t advertisedPayloadSize = 0;
	DWORD systemError = ERROR_SUCCESS;
};

// Backend-agnostic IPC to the target. DAP and MCP talk to the target only
// through this interface, so a new backend (e.g. a driver over DeviceIoControl,
// or a hypervisor) is one new implementation, not a caller-wide change.
// PipeClient is the named-pipe implementation.
class IIpcTransport {
public:
	using EventCallback = std::function<void(uint32_t eventId, const uint8_t* payload, uint32_t size)>;

	virtual ~IIpcTransport() = default;

	virtual bool Connect(uint32_t targetPid, int timeoutMs = 7000) = 0;
	virtual void Disconnect() = 0;
	virtual bool IsConnected() const = 0;
	virtual bool SendCommand(IpcCommand cmd, const void* payload = nullptr, uint32_t payloadSize = 0) = 0;
	virtual bool SendAndReceive(IpcCommand cmd,
		const void* payload, uint32_t payloadSize,
		std::vector<uint8_t>& response, int timeoutMs = 3000,
		PipeExchangeDiagnostics* diagnostics = nullptr) = 0;
	virtual bool WaitForReady(int timeoutMs = 3000) = 0;
    // wanted: opt-in flags this client implements; only advertised ones are selected.
    bool QueryContextCapabilities(std::vector<uint8_t>& response,int timeoutMs=1500,
        uint32_t wanted=kCapRegisterContextV1) {
        // Discover with the unchanged request first. Never send an extension
        // payload to a legacy peer which has not advertised support.
        if(!SendAndReceive(IpcCommand::GetCapabilities,nullptr,0,response,timeoutMs))return false;
        GetCapabilitiesResponse caps{};
        if(response.size()<sizeof(caps))return true;
        std::memcpy(&caps,response.data(),sizeof(caps));
        const uint32_t requested=caps.flags&wanted;
        if(caps.status!=IpcStatus::Ok||!requested)return true;
        const GetCapabilitiesRequestV1 request={1,requested};
        if(!SendAndReceive(IpcCommand::GetCapabilities,&request,sizeof(request),response,timeoutMs)||
           response.size()<sizeof(caps))return false;
        std::memcpy(&caps,response.data(),sizeof(caps));
        return caps.status==IpcStatus::Ok&&(caps.flags&requested)==requested;
    }
	virtual void StartEventListener(EventCallback cb) = 0;
	virtual void StopEventListener() = 0;
	virtual void StartHeartbeat() = 0;
	virtual void StopHeartbeat() = 0;
	// Process serving the connection (0 if unknown), to check it is the one we started.
	virtual uint32_t PeerProcessId() const { return 0; }
	virtual bool IsRemote() const { return false; }
	// Why a connection that worked is closed; meaningful only while !IsConnected().
	virtual std::string CloseReason() const { return "cause unknown"; }
};

} // namespace veh
