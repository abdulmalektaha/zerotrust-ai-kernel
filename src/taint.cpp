#include "ztai/taint.hpp"

namespace ztai {

TaintedString TaintedString::FromTrusted(std::string value, std::string source) {
    return TaintedString(std::move(value), TrustLevel::TrustedSystem, std::move(source));
}

TaintedString TaintedString::FromUntrusted(std::string value, std::string source) {
    return TaintedString(std::move(value), TrustLevel::UntrustedExternal, std::move(source));
}

const std::string& TaintedString::require_trusted(std::string_view operation_name) const {
    if (is_tainted()) {
        throw SecurityViolationError(
            "ZeroTrust-AI Block: Tainted data from source [" + source_ +
            "] attempted privileged operation [" + std::string(operation_name) + "]"
        );
    }
    return value_;
}

TaintedString TaintedString::concat(const TaintedString& other) const {
    const TrustLevel combined_trust =
        (is_tainted() || other.is_tainted()) ? TrustLevel::UntrustedExternal : TrustLevel::TrustedSystem;

    std::string combined_source = is_tainted() ? source_ : other.source_;
    if (is_tainted() && other.is_tainted() && source_ != other.source_) {
        combined_source = source_ + "+" + other.source_;
    }

    return TaintedString(value_ + other.value_, combined_trust, std::move(combined_source));
}

} // namespace ztai
