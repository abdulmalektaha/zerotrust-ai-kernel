#include "ztai/capability.hpp"
#include "ztai/taint.hpp"

#include <array>
#include <charconv>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace ztai {

namespace {

constexpr std::array<uint32_t, 64> kSha256Constants = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline uint32_t rotr(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32 - n));
}

std::array<uint8_t, 32> sha256_bytes(std::string_view input) {
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> msg(input.begin(), input.end());
    uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) {
        msg.push_back(0x00);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));
    }

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[chunk + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(msg[chunk + i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + S1 + ch + kSha256Constants[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;

            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }

        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xff);
        out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xff);
        out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xff);
        out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xff);
    }
    return out;
}

} // namespace

std::string CapabilityToken::serialize() const {
    return action + "|" + resource + "|" + std::to_string(expires_at_epoch_sec) + "|" + signature_hex;
}

CapabilityToken CapabilityToken::deserialize(std::string_view raw_token) {
    size_t p1 = raw_token.find('|');
    size_t p2 = (p1 == std::string_view::npos) ? std::string_view::npos : raw_token.find('|', p1 + 1);
    size_t p3 = (p2 == std::string_view::npos) ? std::string_view::npos : raw_token.find('|', p2 + 1);

    if (p1 == std::string_view::npos || p2 == std::string_view::npos || p3 == std::string_view::npos) {
        throw SecurityViolationError("ZeroTrust-AI Block: Malformed capability token format");
    }

    std::string_view exp_sv = raw_token.substr(p2 + 1, p3 - (p2 + 1));
    int64_t exp = 0;
    auto [ptr, ec] = std::from_chars(exp_sv.data(), exp_sv.data() + exp_sv.size(), exp);
    if (ec != std::errc() || ptr != exp_sv.data() + exp_sv.size()) {
        throw SecurityViolationError("ZeroTrust-AI Block: Invalid capability expiration timestamp");
    }

    return CapabilityToken{
        std::string(raw_token.substr(0, p1)),
        std::string(raw_token.substr(p1 + 1, p2 - (p1 + 1))),
        exp,
        std::string(raw_token.substr(p3 + 1))
    };
}

CapabilityGate::CapabilityGate(std::string master_secret) : secret_(std::move(master_secret)) {
    if (secret_.size() < 16) {
        throw std::invalid_argument("Master secret must be at least 16 bytes");
    }
}

std::string CapabilityGate::hmac_sha256_hex(std::string_view data) const {
    constexpr size_t kBlockSize = 64;
    std::array<uint8_t, kBlockSize> key_block{};

    if (secret_.size() > kBlockSize) {
        auto hashed = sha256_bytes(secret_);
        std::memcpy(key_block.data(), hashed.data(), hashed.size());
    } else {
        std::memcpy(key_block.data(), secret_.data(), secret_.size());
    }

    std::string inner_payload;
    inner_payload.reserve(kBlockSize + data.size());
    for (size_t i = 0; i < kBlockSize; ++i) {
        inner_payload.push_back(static_cast<char>(key_block[i] ^ 0x36));
    }
    inner_payload.append(data);
    auto inner_hash = sha256_bytes(inner_payload);

    std::string outer_payload;
    outer_payload.reserve(kBlockSize + inner_hash.size());
    for (size_t i = 0; i < kBlockSize; ++i) {
        outer_payload.push_back(static_cast<char>(key_block[i] ^ 0x5c));
    }
    outer_payload.append(reinterpret_cast<const char*>(inner_hash.data()), inner_hash.size());
    auto final_hash = sha256_bytes(outer_payload);

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint8_t b : final_hash) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

std::string CapabilityGate::compute_signature(
    std::string_view action,
    std::string_view resource,
    int64_t expires_at
) const {
    std::string canonical = std::string(action) + "\n" + std::string(resource) + "\n" + std::to_string(expires_at);
    return hmac_sha256_hex(canonical);
}

bool CapabilityGate::constant_time_equals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

CapabilityToken CapabilityGate::mint(
    std::string_view action,
    std::string_view resource,
    std::chrono::seconds ttl,
    std::chrono::system_clock::time_point now
) const {
    auto exp = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count() + ttl.count();
    std::string sig = compute_signature(action, resource, exp);
    return CapabilityToken{std::string(action), std::string(resource), exp, std::move(sig)};
}

void CapabilityGate::authorize(
    const CapabilityToken& token,
    std::string_view required_action,
    std::string_view target_resource,
    std::chrono::system_clock::time_point now
) const {
    if (token.action != required_action || token.resource != target_resource) {
        throw SecurityViolationError("ZeroTrust-AI Block: Capability scope mismatch");
    }

    int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    if (now_sec > token.expires_at_epoch_sec) {
        throw SecurityViolationError("ZeroTrust-AI Block: Capability token expired");
    }

    std::string expected_sig = compute_signature(token.action, token.resource, token.expires_at_epoch_sec);
    if (!constant_time_equals(token.signature_hex, expected_sig)) {
        throw SecurityViolationError("ZeroTrust-AI Block: Invalid HMAC-SHA256 capability signature");
    }
}

} // namespace ztai
