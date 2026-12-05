# ZeroTrust-AI Kernel (ztai)

[![C++20 Build & Security Tests](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![C++ Standard](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://isocpp.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)]()

**Deterministic C++20 execution sandbox and capability-based security kernel protecting AI agents from indirect prompt injection, privilege escalation, and cross-tenant data leaks.**

---

## Deterministic Performance Benchmarks

Measured over **100,000 consecutive operations** (`-O3`, MinGW-W64 GCC 14.2.0, zero external cryptographic dependencies):

| Kernel Subsystem | Mean Latency | Throughput | Security Guarantee |
| :--- | :---: | :---: | :--- |
| **Taint Sink Verification** (`TaintedString`) | **1.67 ns** | ~598M ops/sec | 100% block on untrusted data propagation |
| **Policy + HMAC-SHA256 Gate** (`PolicyEngine`) | **8.43 µs** | ~118K ops/sec | Constant-time auth, TTL, scope & ceiling enforcement |
| **Forensic Flight Recorder** (`AuditLog`) | **11.84 µs** | ~84K ops/sec | Tamper-evident SHA-256 hash-chained audit trail |

---

## Architecture Overview

Unlike probabilistic guardrails (LLM-as-a-judge or regex filters) that fail against adversarial prompt engineering, `ztai` enforces **mathematical invariants** before any state-mutating tool executes:

    [Untrusted Input: PDF / Email / Web]
                   │
                   ▼
       1. Taint Tracking Engine       ──► Propagates UntrustedExternal labels; blocks sinks in 1.67 ns
                   │
                   ▼
       2. Cryptographic Capability    ──► Verifies scoped HMAC-SHA256 token, tenant ID & TTL window
                   │
                   ▼
       3. Formal Policy Engine        ──► Enforces Default-Deny rules & deterministic numeric ceilings
                   │
                   ▼
       4. Hash-Chained Audit Log      ──► Appends tamper-proof forensic record (SHA-256 chain)

### Core Modules

1. **Deterministic Taint Tracking (`include/ztai/taint.hpp`)**
   - Labels external inputs (`pdf_invoice_upload`, `email_body`) as `TrustLevel::UntrustedExternal` and propagates taint across string concatenations.
2. **Zero-Dependency Cryptographic Capability Gate (`include/ztai/capability.hpp`)**
   - Self-contained SHA-256 and HMAC-SHA256 implementation with constant-time signature verification (`constant_time_equals`) scoped to `(action, resource, TTL)`.
3. **Formal Default-Deny Policy Engine (`include/ztai/policy.hpp`)**
   - Rejects unregistered actions by default and enforces strict numeric ceilings (e.g., financial approval caps) even when a valid token is presented.
4. **Tamper-Proof Flight Recorder (`include/ztai/audit_log.hpp`)**
   - Cryptographically links every `ALLOW` and `DENY` decision via `prev_hash -> entry_hash`; `verify_integrity()` detects any single-bit retroactive log modification.

---

## Build, Test & Benchmark

    cmake -B build -G Ninja
    cmake --build build
    ctest --test-dir build --output-on-failure
    ./build/ztai_bench

## License

Licensed under the [Apache License 2.0](LICENSE).
