#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace ztai {

struct CapabilityToken {
    std::string action;
    std::string resource;
    int64_t expires_at_epoch_sec;
    std::string signature_hex;

    [[nodiscard]] std::string serialize() const;
    [[nodiscard]] static CapabilityToken deserialize(std::string_view raw_token);
};

class CapabilityGate {
public:
    explicit CapabilityGate(std::string master_secret);

    [[nodiscard]] CapabilityToken mint(
        std::string_view action,
        std::string_view resource,
        std::chrono::seconds ttl,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    ) const;

    void authorize(
        const CapabilityToken& token,
        std::string_view required_action,
        std::string_view target_resource,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    ) const;

    [[nodiscard]] std::string hmac_sha256_hex(std::string_view data) const;

private:
    std::string secret_;

    [[nodiscard]] std::string compute_signature(
        std::string_view action,
        std::string_view resource,
        int64_t expires_at
    ) const;

    [[nodiscard]] static bool constant_time_equals(std::string_view a, std::string_view b) noexcept;
};

} // namespace ztai
