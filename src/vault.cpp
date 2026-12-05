#include "ztai/vault.hpp"
#include "ztai/taint.hpp"

namespace ztai {

OpaqueVault::OpaqueVault(CapabilityGate gate) : gate_(std::move(gate)) {}

std::string OpaqueVault::seal(
    std::string secret_value,
    std::string allowed_action,
    std::string allowed_resource
) {
    ++counter_;
    std::string handle = "{{ZTAI_HANDLE_" + std::to_string(counter_) + "}}";
    entries_[handle] = VaultEntry{
        std::move(secret_value),
        std::move(allowed_action),
        std::move(allowed_resource)
    };
    return handle;
}

std::string OpaqueVault::unseal(
    std::string_view handle,
    const CapabilityToken& token,
    std::string_view target_action,
    std::string_view target_resource,
    std::chrono::system_clock::time_point now
) const {
    auto it = entries_.find(std::string(handle));
    if (it == entries_.end()) {
        throw SecurityViolationError("ZeroTrust-AI Block: Unknown or invalid opaque handle");
    }

    const VaultEntry& entry = it->second;
    if (entry.allowed_action != target_action || entry.allowed_resource != target_resource) {
        throw SecurityViolationError("ZeroTrust-AI Block: Opaque handle exfiltration attempt");
    }

    gate_.authorize(token, target_action, target_resource, now);
    return entry.secret_value;
}

} // namespace ztai
