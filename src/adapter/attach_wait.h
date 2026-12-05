#pragma once

#include <memory>
#include <string>
#include <nlohmann/json.hpp>
#include <windows.h>

namespace veh {

struct AttachWait {
	std::wstring processName;
	int timeoutMs = 10000;
	int intervalMs = 50;

	// Validate before modifying an existing debug session.
	bool Parse(const nlohmann::json& args, const char* pidKey, bool local, std::string& error);
};

using AttachProcessHandle = std::unique_ptr<void, decltype(&CloseHandle)>;
AttachProcessHandle WaitForAttachProcess(const AttachWait& options, std::string& error);

} // namespace veh
