# ZeroTrust-AI Kernel (ztai)

[![C++20 Build & Security Tests](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![C++ Standard](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://isocpp.org/)

**Deterministic C++20 execution sandbox and capability-based security kernel protecting AI agents from indirect prompt injection and privilege escalation.**

---

## Core Architecture

Unlike probabilistic guardrails (LLM-as-a-judge or regex filters) that can be bypassed via adversarial prompts, `ztai` enforces **mathematical invariants** at the systems level before any privileged tool execution occurs:

1. **Deterministic Taint Tracking (`ztai::TaintedString`)** *(Implemented)*
   - Tags every external input (`pdf_invoice_upload`, `email_body`, `web_scrape`) as `TrustLevel::UntrustedExternal`.
   - Enforces automatic taint propagation across string operations (`concat`).
   - Hard-blocks privileged actions (`require_trusted`) in sub-microsecond latency if tainted data reaches an execution sink.

2. **Cryptographic Capability Tokens (`ztai::CapabilityGate`)** *(In Progress)*
   - Short-lived, HMAC-SHA256 signed capability tokens scoped to a single action, resource, and TTL window.

3. **Formal Policy Engine (`ztai::PolicyEngine`)** *(Planned)*
   - Deterministic rule verification prior to state-mutating operations.

4. **Tamper-Proof Flight Recorder (`ztai::AuditLog`)** *(Planned)*
   - Hash-chained forensic log proving provenance and policy compliance for every agent action.

---

## Quick Start (Build & Test)

    cmake -B build -G Ninja
    cmake --build build
    ctest --test-dir build --output-on-failure

## License

Licensed under the [Apache License 2.0](LICENSE).
