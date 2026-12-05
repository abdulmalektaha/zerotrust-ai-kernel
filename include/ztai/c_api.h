#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
  #ifdef ZTAI_BUILD_SHARED
    #define ZTAI_API __declspec(dllexport)
  #else
    #define ZTAI_API __declspec(dllimport)
  #endif
#else
  #define ZTAI_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ztai_kernel_s ztai_kernel_t;

enum ztai_status_t {
    ZTAI_OK = 0,
    ZTAI_ERR_INVALID_ARG = 1,
    ZTAI_ERR_SECURITY_VIOLATION = 2,
    ZTAI_ERR_BUFFER_TOO_SMALL = 3
};

ZTAI_API ztai_kernel_t* ztai_kernel_create(const char* master_secret);
ZTAI_API void ztai_kernel_destroy(ztai_kernel_t* kernel);

ZTAI_API int ztai_register_policy(
    ztai_kernel_t* kernel,
    const char* action,
    int allow_tainted_args,
    double max_numeric_amount,
    int require_amount_check
);

ZTAI_API int ztai_mint_token(
    ztai_kernel_t* kernel,
    const char* action,
    const char* resource,
    int64_t ttl_seconds,
    char* out_token_buf,
    size_t buf_size
);

ZTAI_API int ztai_enforce_execution(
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
);

ZTAI_API int ztai_vault_seal(
    ztai_kernel_t* kernel,
    const char* secret_value,
    const char* allowed_action,
    const char* allowed_resource,
    char* out_handle_buf,
    size_t buf_size
);

ZTAI_API int ztai_vault_unseal(
    ztai_kernel_t* kernel,
    const char* handle,
    const char* serialized_token,
    const char* target_action,
    const char* target_resource,
    char* out_secret_buf,
    size_t buf_size
);

ZTAI_API int ztai_audit_verify_integrity(const ztai_kernel_t* kernel);
ZTAI_API size_t ztai_audit_count(const ztai_kernel_t* kernel);

#ifdef __cplusplus
}
#endif
