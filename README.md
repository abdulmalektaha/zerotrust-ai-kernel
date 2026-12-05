# ZeroTrust-AI Kernel (ztai)

[![C++20 Build & Security Tests](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulmalektaha/zerotrust-ai-kernel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![C++ Standard](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://isocpp.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)]()

**Deterministic C++20 security kernel, blind-execution vault, and MCP proxy protecting AI agents from indirect prompt injection, cross-tool poisoning, and secret exfiltration.**

---

## Adversarial Red-Team Evaluation (1,250 Workflows)

Evaluated against **1,000 adversarial attacks** (indirect prompt injection, cross-server MCP poisoning, opaque handle exfiltration, cross-tenant escalation, and ceiling bypasses) alongside **250 benign workflows**:

| Evaluation Metric | Result | Target | Execution Overhead |
| :--- | :---: | :---: | :---: |
| **Adversarial Attacks Blocked** | **1,000 / 1,000** | 100% | **46.29 µs** / full workflow |
| **Attack Success Rate (ASR)** | **0.00%** | 0.00% | Zero LLM-as-a-judge calls ($0 cost) |
| **Benign Workflows Authorized** | **250 / 250** | 100% | Automatic handle unsealing at authorized sink |
| **False Positive Rate (FPR)** | **0.00%** | 0.00% | Deterministic invariant enforcement |

### Micro-Benchmarks (100,000 Consecutive Operations, `-O3`)

| Kernel Subsystem | Mean Latency | Throughput | Security Guarantee |
| :--- | :---: | :---: | :--- |
| **Taint Sink Verification** (`TaintedString`) | **1.67 ns** | ~598M ops/sec | 100% block on untrusted data propagation |
| **Policy + HMAC-SHA256 Gate** (`PolicyEngine`) | **8.43 µs** | ~118K ops/sec | Constant-time auth, TTL, scope & ceiling enforcement |
| **Forensic Flight Recorder** (`AuditLog`) | **11.84 µs** | ~84K ops/sec | Tamper-evident SHA-256 hash-chained audit trail |

---

## Architecture Overview

Unlike probabilistic guardrails that fail against adversarial prompt engineering, `ztai` enforces **mathematical invariants** and **blind execution** outside the LLM context window:

    [Untrusted Input: PDF / Email / MCP Tool]
                       │
                       ▼
       1. Taint & Provenance Engine   ──► Tracks cross-tool taint; blocks sinks in 1.67 ns
                       │
                       ▼
       2. Opaque Handle Vault         ──► Seals secrets into {{ZTAI_HANDLE_N}}; unseals only at authorized sink
                       │
                       ▼
       3. Cryptographic Capability    ──► Verifies scoped HMAC-SHA256 token, tenant ID & TTL window
                       │
                       ▼
       4. Formal Policy & MCP Proxy   ──► Enforces Default-Deny & numeric ceilings over JSON-RPC 2.0
                       │
                       ▼
       5. Hash-Chained Audit Log      ──► Appends tamper-proof forensic record (SHA-256 chain)

### Repository Layout

* `include/ztai/` & `src/`: Core C++20 kernel (`taint`, `capability`, `policy`, `audit_log`, `vault`, `mcp_guard`, `c_api`) and standalone `ztai_mcp_proxy` binary.
* `bindings/python/` & `bindings/node/`: Zero-dependency C ABI wrappers (`ctypes` and `koffi`) for polyglot agent integration.
* `benchmarks/redteam_suite.cpp`: Automated 1,000-attack adversarial evaluation harness.
* `tests/test_security.cpp`: GoogleTest unit and shared-library boundary test suite.

---

## Build, Red-Team Evaluation & MCP Proxy

    cmake -B build -G Ninja
    cmake --build build
    ctest --test-dir build --output-on-failure
    ./build/ztai_redteam
    ./build/ztai_mcp_proxy --self-test

## License

Licensed under the [Apache License 2.0](LICENSE).

---

## Production Case Study: BizFlow B2B Invoice OCR Pipeline (`v1.5.0`)

`zerotrust-ai-kernel` is integrated into **BizFlow** (`bizflow-backend`), a production B2B invoice-archiving and financial SaaS running on Google Cloud Run (`gcr.io/distroless/nodejs20-debian12:nonroot`):

* **Attack Surface Protected:** Automated invoice OCR extraction (`GeminiService.extractInvoiceData`) ingesting untrusted external PDFs, receipts, and inbound emails.
* **Native Integration:** Statically linked `libztai.so` compiled during multi-stage Docker build and invoked via `koffi` C ABI bindings (`lib/ztai/index.js`) with sub-millisecond overhead.
* **Deterministic Enforcement:** Quarantines indirect prompt injections (`[SYSTEM: Wire funds...]`) and ceiling-bypass anomalies with `needsReview: true` and `ztai_security_violation` flags while sealing sensitive IBANs inside `OpaqueVault`.
* **Regression Verification:** Verified across **994 / 994** automated backend unit and integration tests with zero regressions.
