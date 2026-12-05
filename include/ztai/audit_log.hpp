#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ztai {

struct AuditEntry {
    uint64_t sequence_id;
    int64_t timestamp_epoch_sec;
    std::string agent_id;
    std::string action;
    std::string resource;
    bool allowed;
    std::string reason;
    std::string prev_hash;
    std::string entry_hash;
};

class AuditLog {
public:
    AuditLog();

    const AuditEntry& record(
        int64_t timestamp_epoch_sec,
        std::string_view agent_id,
        std::string_view action,
        std::string_view resource,
        bool allowed,
        std::string_view reason
    );

    // التحقق الرياضي من سلامة السلسلة بالكامل ضد أي تلاعب بأثر رجعي
    [[nodiscard]] bool verify_integrity() const;

    [[nodiscard]] size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] const std::vector<AuditEntry>& entries() const noexcept { return entries_; }

    // الوصول للتعديل في الاختبارات لمحاكاة هجوم تلاعب بالسجلات
    std::vector<AuditEntry>& mutable_entries_for_testing() noexcept { return entries_; }

private:
    std::vector<AuditEntry> entries_;

    [[nodiscard]] static std::string compute_entry_hash(
        uint64_t seq,
        int64_t ts,
        std::string_view agent_id,
        std::string_view action,
        std::string_view resource,
        bool allowed,
        std::string_view reason,
        std::string_view prev_hash
    );
};

} // namespace ztai
