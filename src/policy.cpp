#include "ztai/policy.hpp"

namespace ztai {

PolicyEngine::PolicyEngine(CapabilityGate gate) : gate_(std::move(gate)) {}

void PolicyEngine::register_policy(std::string action, ActionPolicy policy) {
    policies_[std::move(action)] = policy;
}

void PolicyEngine::enforce(
    const ExecutionRequest& req,
    std::chrono::system_clock::time_point now
) const {
    // 1. الرفض الافتراضي (Default-Deny): أي عملية غير مسجلة في السياسة مرفوضة حتمياً
    auto it = policies_.find(req.action);
    if (it == policies_.end()) {
        throw SecurityViolationError(
            "ZeroTrust-AI Block: Action [" + req.action + "] is not registered in policy engine (Default-Deny)"
        );
    }

    const ActionPolicy& policy = it->second;

    // 2. التحقق من التصريح المشفر والمدة الزمنية والمورد
    gate_.authorize(req.token, req.action, req.resource, now);

    // 3. التحقق من وسم البيانات الملوثة
    if (!policy.allow_tainted_args && req.argument.is_tainted()) {
        throw SecurityViolationError(
            "ZeroTrust-AI Block: Untrusted argument from [" + std::string(req.argument.source()) +
            "] blocked by policy for action [" + req.action + "]"
        );
    }

    // 4. التحقق من الحدود الرقمية الصارمة (مثل سقف الفواتير أو التحويلات)
    if (policy.require_amount_check) {
        if (req.numeric_amount < 0.0 || req.numeric_amount > policy.max_numeric_amount) {
            throw SecurityViolationError(
                "ZeroTrust-AI Block: Numeric amount exceeds deterministic policy ceiling"
            );
        }
    }
}

} // namespace ztai
