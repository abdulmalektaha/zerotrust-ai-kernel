#include "ztai/audit_log.hpp"
#include "ztai/capability.hpp"

namespace ztai {

namespace {
// نستخدم نفس محرك التجزئة المشفر لتوليد بصمة سلسلة السجل الجنائي
std::string hash_record_sha256(std::string_view payload) {
    static const CapabilityGate kLogHasher("ztai-forensic-flight-recorder-chain-key");
    return kLogHasher.hmac_sha256_hex(payload);
}
} // namespace

AuditLog::AuditLog() = default;

std::string AuditLog::compute_entry_hash(
    uint64_t seq,
    int64_t ts,
    std::string_view agent_id,
    std::string_view action,
    std::string_view resource,
    bool allowed,
    std::string_view reason,
    std::string_view prev_hash
) {
    std::string canonical = std::to_string(seq) + "|" +
                            std::to_string(ts) + "|" +
                            std::string(agent_id) + "|" +
                            std::string(action) + "|" +
                            std::string(resource) + "|" +
                            (allowed ? "ALLOW" : "DENY") + "|" +
                            std::string(reason) + "|" +
                            std::string(prev_hash);
    return hash_record_sha256(canonical);
}

const AuditEntry& AuditLog::record(
    int64_t timestamp_epoch_sec,
    std::string_view agent_id,
    std::string_view action,
    std::string_view resource,
    bool allowed,
    std::string_view reason
) {
    uint64_t seq = entries_.size() + 1;
    std::string prev = entries_.empty()
        ? "0000000000000000000000000000000000000000000000000000000000000000"
        : entries_.back().entry_hash;

    std::string hash = compute_entry_hash(seq, timestamp_epoch_sec, agent_id, action, resource, allowed, reason, prev);

    entries_.push_back(AuditEntry{
        seq,
        timestamp_epoch_sec,
        std::string(agent_id),
        std::string(action),
        std::string(resource),
        allowed,
        std::string(reason),
        std::move(prev),
        std::move(hash)
    });

    return entries_.back();
}

bool AuditLog::verify_integrity() const {
    std::string expected_prev = "0000000000000000000000000000000000000000000000000000000000000000";

    for (size_t i = 0; i < entries_.size(); ++i) {
        const auto& e = entries_[i];
        if (e.sequence_id != i + 1 || e.prev_hash != expected_prev) {
            return false;
        }
        std::string recalculated = compute_entry_hash(
            e.sequence_id,
            e.timestamp_epoch_sec,
            e.agent_id,
            e.action,
            e.resource,
            e.allowed,
            e.reason,
            e.prev_hash
        );
        if (e.entry_hash != recalculated) {
            return false;
        }
        expected_prev = e.entry_hash;
    }
    return true;
}

} // namespace ztai
