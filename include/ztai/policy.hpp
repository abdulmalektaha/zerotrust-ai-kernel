#pragma once

#include "ztai/capability.hpp"
#include "ztai/taint.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ztai {

struct ActionPolicy {
    bool allow_tainted_args = false;
    double max_numeric_amount = 0.0; // 0.0 = غير مطلوب أو غير مسموح بمبالغ
    bool require_amount_check = false;
};

struct ExecutionRequest {
    std::string agent_id;
    std::string action;
    std::string resource;
    CapabilityToken token;
    TaintedString argument;
    double numeric_amount = 0.0;
};

class PolicyEngine {
public:
    explicit PolicyEngine(CapabilityGate gate);

    void register_policy(std::string action, ActionPolicy policy);

    // التحقق الحتمي الشامل: يجمع التصريح + وسم البيانات + قواعد السياسة
    void enforce(
        const ExecutionRequest& req,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    ) const;

private:
    CapabilityGate gate_;
    std::unordered_map<std::string, ActionPolicy> policies_;
};

} // namespace ztai
