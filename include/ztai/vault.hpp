#pragma once

#include "ztai/capability.hpp"
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace ztai {

class OpaqueVault {
public:
    explicit OpaqueVault(CapabilityGate gate);

    [[nodiscard]] std::string seal(
        std::string secret_value,
        std::string allowed_action,
        std::string allowed_resource
    );

    [[nodiscard]] std::string unseal(
        std::string_view handle,
        const CapabilityToken& token,
        std::string_view target_action,
        std::string_view target_resource,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    ) const;

    [[nodiscard]] size_t count() const noexcept { return entries_.size(); }

private:
    struct VaultEntry {
        std::string secret_value;
        std::string allowed_action;
        std::string allowed_resource;
    };

    CapabilityGate gate_;
    uint64_t counter_ = 0;
    std::unordered_map<std::string, VaultEntry> entries_;
};

} // namespace ztai
