#include "ztai/audit_log.hpp"
#include "ztai/capability.hpp"
#include "ztai/policy.hpp"
#include "ztai/taint.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>

using namespace ztai;
using namespace std::chrono_literals;

int main() {
    constexpr int kIterations = 100000;
    const auto base_time = std::chrono::system_clock::time_point{1700000000s};

    CapabilityGate gate("benchmark-master-secret-key-2026-ztai");
    PolicyEngine engine(gate);
    engine.register_policy("invoice:approve", ActionPolicy{false, 5000.0, true});

    auto token = gate.mint("invoice:approve", "tenant:bizflow_01", 60s, base_time);
    auto arg = TaintedString::FromTrusted("INV-2026-0091", "verified_erp_ui");

    // 1. قياس سرعة فحص وسم البيانات (Taint Check)
    auto t1 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < kIterations; ++i) {
        (void)arg.require_trusted("invoice:approve");
    }
    auto t2 = std::chrono::high_resolution_clock::now();

    // 2. قياس سرعة الفحص الشامل (HMAC-SHA256 + Policy + Taint)
    ExecutionRequest req{"agent_gemini_01", "invoice:approve", "tenant:bizflow_01", token, arg, 1250.0};
    auto t3 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < kIterations; ++i) {
        engine.enforce(req, base_time + 10s);
    }
    auto t4 = std::chrono::high_resolution_clock::now();

    // 3. قياس سرعة التسجيل في الصندوق الأسود الجنائي (Hash-Chained Audit Log)
    AuditLog log;
    auto t5 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < kIterations; ++i) {
        (void)log.record(1700000010, "agent_gemini_01", "invoice:approve", "tenant:bizflow_01", true, "OK");
    }
    auto t6 = std::chrono::high_resolution_clock::now();

    double taint_ns = std::chrono::duration<double, std::nano>(t2 - t1).count() / kIterations;
    double policy_us = std::chrono::duration<double, std::micro>(t4 - t3).count() / kIterations;
    double audit_us = std::chrono::duration<double, std::micro>(t6 - t5).count() / kIterations;

    std::cout << "=== ZeroTrust-AI Kernel (ztai) Deterministic Benchmark (" << kIterations << " ops) ===\n";
    std::cout << std::fixed << std::setprecision(2);
    std::cout << "1. Taint Sink Verification   : " << taint_ns << " ns / op\n";
    std::cout << "2. Full Policy + HMAC Gate   : " << policy_us << " us / op\n";
    std::cout << "3. Hash-Chained Audit Append : " << audit_us << " us / op\n";
    std::cout << "4. Chain Integrity Verified  : " << (log.verify_integrity() ? "PASS (100%)" : "FAIL") << "\n";

    return 0;
}
