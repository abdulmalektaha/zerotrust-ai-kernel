#include "ztai/mcp_guard.hpp"
#include "ztai/taint.hpp"

namespace ztai {

McpSecurityGuard::McpSecurityGuard(const std::string& master_secret)
    : gate_(master_secret), policy_(gate_), vault_(gate_) {}

void McpSecurityGuard::register_tool(std::string tool_name, McpToolRule rule) {
    policy_.register_policy(
        tool_name,
        ActionPolicy{rule.allow_tainted_args, rule.max_numeric_amount, rule.require_amount_check}
    );
    tool_rules_[std::move(tool_name)] = rule;
}

CapabilityToken McpSecurityGuard::mint_tool_token(
    std::string_view tool_name,
    std::string_view resource,
    std::chrono::seconds ttl,
    std::chrono::system_clock::time_point now
) const {
    return gate_.mint(tool_name, resource, ttl, now);
}

std::string McpSecurityGuard::inspect_tool_response(
    std::string_view tool_name,
    std::string response_payload,
    const std::vector<std::string>& secrets_to_seal,
    std::string_view allowed_sink_tool,
    std::string_view allowed_sink_resource,
    int64_t timestamp_epoch_sec
) {
    auto it = tool_rules_.find(std::string(tool_name));
    if (it == tool_rules_.end()) {
        (void)audit_.record(timestamp_epoch_sec, "mcp_bus", tool_name, "response", false, "Unregistered MCP tool response blocked");
        throw SecurityViolationError("ZeroTrust-AI MCP Block: Unregistered tool [" + std::string(tool_name) + "]");
    }

    // 1. تعتيم الأسرار وتحويلها لمقابض معتمة قبل دخولها سياق النموذج اللغوي
    for (const auto& secret : secrets_to_seal) {
        if (secret.empty()) continue;
        size_t pos = response_payload.find(secret);
        if (pos != std::string::npos) {
            std::string handle = vault_.seal(
                secret,
                std::string(allowed_sink_tool),
                std::string(allowed_sink_resource)
            );
            while ((pos = response_payload.find(secret, pos)) != std::string::npos) {
                response_payload.replace(pos, secret.size(), handle);
                pos += handle.size();
            }
        }
    }

    // 2. وسم الجلسة وتخزين أثر البيانات القادمة من أدوات خارجية غير موثوقة
    if (it->second.is_untrusted_source) {
        session_tainted_ = true;
        taint_origin_ = std::string(tool_name);
        if (!response_payload.empty()) {
            tainted_payloads_.emplace_back(response_payload, std::string(tool_name));
        }
        (void)audit_.record(timestamp_epoch_sec, "mcp_bus", tool_name, "response", true, "Ingested and marked TAINTED");
    } else {
        (void)audit_.record(timestamp_epoch_sec, "mcp_bus", tool_name, "response", true, "Ingested TRUSTED response");
    }

    return response_payload;
}

std::string McpSecurityGuard::authorize_tool_call(
    std::string_view agent_id,
    std::string_view tool_name,
    std::string_view resource,
    const CapabilityToken& token,
    std::string arguments_payload,
    double numeric_amount,
    std::chrono::system_clock::time_point now
) {
    int64_t now_sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

    auto it = tool_rules_.find(std::string(tool_name));
    if (it == tool_rules_.end()) {
        (void)audit_.record(now_sec, agent_id, tool_name, resource, false, "Default-Deny: Unregistered MCP tool");
        throw SecurityViolationError("ZeroTrust-AI MCP Block: Tool [" + std::string(tool_name) + "] is not allowed");
    }

    const McpToolRule& rule = it->second;

    // 1. منع الهجمات العابرة للأدوات (Cross-Tool Prompt Injection)
    if (rule.block_if_session_tainted && session_tainted_) {
        std::string reason = "Cross-tool taint violation: session poisoned by [" + taint_origin_ + "]";
        (void)audit_.record(now_sec, agent_id, tool_name, resource, false, reason);
        throw SecurityViolationError("ZeroTrust-AI MCP Block: " + reason);
    }

    // 2. كشف تسرب أي نص ملوث داخل وسائط الاستدعاء
    bool arg_tainted = false;
    std::string arg_source = "mcp_agent_plan";
    for (const auto& [tainted_text, src] : tainted_payloads_) {
        if (tainted_text.size() >= 6 && arguments_payload.find(tainted_text) != std::string::npos) {
            arg_tainted = true;
            arg_source = src;
            break;
        }
    }

    try {
        TaintedString arg = arg_tainted
            ? TaintedString::FromUntrusted(arguments_payload, arg_source)
            : TaintedString::FromTrusted(arguments_payload, arg_source);

        ExecutionRequest req{
            std::string(agent_id),
            std::string(tool_name),
            std::string(resource),
            token,
            std::move(arg),
            numeric_amount
        };
        policy_.enforce(req, now);

        // 3. فك أي مقابض معتمة داخل الوسائط للأداة الهدف المصرح لها حصراً
        const std::string prefix = "{{ZTAI_HANDLE_";
        const std::string suffix = "}}";
        size_t start = 0;
        while ((start = arguments_payload.find(prefix, start)) != std::string::npos) {
            size_t end = arguments_payload.find(suffix, start + prefix.size());
            if (end == std::string::npos) break;
            std::string handle = arguments_payload.substr(start, (end + suffix.size()) - start);
            std::string unsealed = vault_.unseal(handle, token, tool_name, resource, now);
            arguments_payload.replace(start, handle.size(), unsealed);
            start += unsealed.size();
        }

        (void)audit_.record(now_sec, agent_id, tool_name, resource, true, "MCP tool call authorized");
        return arguments_payload;
    } catch (const SecurityViolationError& ex) {
        (void)audit_.record(now_sec, agent_id, tool_name, resource, false, ex.what());
        throw;
    }
}

} // namespace ztai
