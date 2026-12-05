#define ZTAI_BUILD_SHARED
#include "ztai/c_api.h"
#include "ztai/audit_log.hpp"
#include "ztai/capability.hpp"
#include "ztai/policy.hpp"
#include "ztai/taint.hpp"
#include "ztai/vault.hpp"

#include <chrono>
#include <cstring>
#include <string>

struct ztai_kernel_s {
    ztai::CapabilityGate gate;
    ztai::PolicyEngine policy;
    ztai::OpaqueVault vault;
    ztai::AuditLog audit;

    explicit ztai_kernel_s(const std::string& secret)
        : gate(secret), policy(gate), vault(gate) {}
};

namespace {
int write_c_string(const std::string& src, char* dst, size_t dst_size) {
    if (!dst || dst_size == 0) return ZTAI_ERR_INVALID_ARG;
    if (src.size() + 1 > dst_size) return ZTAI_ERR_BUFFER_TOO_SMALL;
    std::memcpy(dst, src.c_str(), src.size() + 1);
    return ZTAI_OK;
}
} // namespace

extern "C" {

ztai_kernel_t* ztai_kernel_create(const char* master_secret) {
    if (!master_secret) return nullptr;
    try {
        return new ztai_kernel_s(master_secret);
    } catch (...) {
        return nullptr;
    }
}

void ztai_kernel_destroy(ztai_kernel_t* kernel) {
    delete kernel;
}

int ztai_register_policy(
    ztai_kernel_t* kernel,
    const char* action,
    int allow_tainted_args,
    double max_numeric_amount,
    int require_amount_check
) {
    if (!kernel || !action) return ZTAI_ERR_INVALID_ARG;
    kernel->policy.register_policy(
        action,
        ztai::ActionPolicy{allow_tainted_args != 0, max_numeric_amount, require_amount_check != 0}
    );
    return ZTAI_OK;
}

int ztai_mint_token(
    ztai_kernel_t* kernel,
    const char* action,
    const char* resource,
    int64_t ttl_seconds,
    char* out_token_buf,
    size_t buf_size
) {
    if (!kernel || !action || !resource) return ZTAI_ERR_INVALID_ARG;
    try {
        auto tok = kernel->gate.mint(action, resource, std::chrono::seconds(ttl_seconds));
        return write_c_string(tok.serialize(), out_token_buf, buf_size);
    } catch (...) {
        return ZTAI_ERR_SECURITY_VIOLATION;
    }
}

int ztai_enforce_execution(
    ztai_kernel_t* kernel,
    const char* agent_id,
    const char* action,
    const char* resource,
    const char* serialized_token,
    const char* argument_value,
    int is_tainted,
    const char* source,
    double numeric_amount,
    char* out_reason_buf,
    size_t reason_buf_size
) {
    if (!kernel || !agent_id || !action || !resource || !serialized_token || !argument_value || !source) {
        return ZTAI_ERR_INVALID_ARG;
    }
    int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();

    try {
        auto tok = ztai::CapabilityToken::deserialize(serialized_token);
        auto arg = (is_tainted != 0)
            ? ztai::TaintedString::FromUntrusted(argument_value, source)
            : ztai::TaintedString::FromTrusted(argument_value, source);

        ztai::ExecutionRequest req{agent_id, action, resource, std::move(tok), std::move(arg), numeric_amount};
        kernel->policy.enforce(req);
        (void)kernel->audit.record(now_sec, agent_id, action, resource, true, "ALLOWED");
        if (out_reason_buf && reason_buf_size > 0) {
            (void)write_c_string("ALLOWED", out_reason_buf, reason_buf_size);
        }
        return ZTAI_OK;
    } catch (const ztai::SecurityViolationError& ex) {
        (void)kernel->audit.record(now_sec, agent_id, action, resource, false, ex.what());
        if (out_reason_buf && reason_buf_size > 0) {
            (void)write_c_string(ex.what(), out_reason_buf, reason_buf_size);
        }
        return ZTAI_ERR_SECURITY_VIOLATION;
    } catch (...) {
        return ZTAI_ERR_INVALID_ARG;
    }
}

int ztai_vault_seal(
    ztai_kernel_t* kernel,
    const char* secret_value,
    const char* allowed_action,
    const char* allowed_resource,
    char* out_handle_buf,
    size_t buf_size
) {
    if (!kernel || !secret_value || !allowed_action || !allowed_resource) return ZTAI_ERR_INVALID_ARG;
    try {
        std::string h = kernel->vault.seal(secret_value, allowed_action, allowed_resource);
        return write_c_string(h, out_handle_buf, buf_size);
    } catch (...) {
        return ZTAI_ERR_INVALID_ARG;
    }
}

int ztai_vault_unseal(
    ztai_kernel_t* kernel,
    const char* handle,
    const char* serialized_token,
    const char* target_action,
    const char* target_resource,
    char* out_secret_buf,
    size_t buf_size
) {
    if (!kernel || !handle || !serialized_token || !target_action || !target_resource) {
        return ZTAI_ERR_INVALID_ARG;
    }
    try {
        auto tok = ztai::CapabilityToken::deserialize(serialized_token);
        std::string secret = kernel->vault.unseal(handle, tok, target_action, target_resource);
        return write_c_string(secret, out_secret_buf, buf_size);
    } catch (const ztai::SecurityViolationError&) {
        return ZTAI_ERR_SECURITY_VIOLATION;
    } catch (...) {
        return ZTAI_ERR_INVALID_ARG;
    }
}

int ztai_audit_verify_integrity(const ztai_kernel_t* kernel) {
    if (!kernel) return 0;
    return kernel->audit.verify_integrity() ? 1 : 0;
}

size_t ztai_audit_count(const ztai_kernel_t* kernel) {
    if (!kernel) return 0;
    return kernel->audit.size();
}

} // extern "C"
