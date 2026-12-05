#pragma once

#include "ztai/audit_log.hpp"
#include "ztai/capability.hpp"
#include "ztai/policy.hpp"
#include "ztai/vault.hpp"

#include <chrono>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ztai {

struct McpToolRule {
    bool is_untrusted_source = false;
    bool block_if_session_tainted = false;
    bool allow_tainted_args = false;
    double max_numeric_amount = 0.0;
    bool require_amount_check = false;
};

class McpSecurityGuard {
public:
    explicit McpSecurityGuard(const std::string& master_secret);

    void register_tool(std::string tool_name, McpToolRule rule);

    [[nodiscard]] CapabilityToken mint_tool_token(
        std::string_view tool_name,
        std::string_view resource,
        std::chrono::seconds ttl,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    ) const;

    // فحص وتعتيم استجابة أداة MCP قبل وصولها لعقل النموذج اللغوي
    [[nodiscard]] std::string inspect_tool_response(
        std::string_view tool_name,
        std::string response_payload,
        const std::vector<std::string>& secrets_to_seal = {},
        std::string_view allowed_sink_tool = "",
        std::string_view allowed_sink_resource = "",
        int64_t timestamp_epoch_sec = 0
    );

    // تفويض استدعاء أداة MCP وفك المقابض المعتمة للأداة المصرح لها حصراً
    [[nodiscard]] std::string authorize_tool_call(
        std::string_view agent_id,
        std::string_view tool_name,
        std::string_view resource,
        const CapabilityToken& token,
        std::string arguments_payload,
        double numeric_amount = 0.0,
        std::chrono::system_clock::time_point now = std::chrono::system_clock::now()
    );

    [[nodiscard]] bool is_session_tainted() const noexcept { return session_tainted_; }
    [[nodiscard]] const AuditLog& audit_log() const noexcept { return audit_; }

private:
    CapabilityGate gate_;
    PolicyEngine policy_;
    OpaqueVault vault_;
    AuditLog audit_;

    std::unordered_map<std::string, McpToolRule> tool_rules_;
    bool session_tainted_ = false;
    std::string taint_origin_;
    std::vector<std::pair<std::string, std::string>> tainted_payloads_;
};

} // namespace ztai
