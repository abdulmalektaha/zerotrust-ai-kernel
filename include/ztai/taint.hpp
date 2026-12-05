#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

namespace ztai {

enum class TrustLevel {
    TrustedSystem,
    UntrustedExternal
};

class SecurityViolationError : public std::runtime_error {
public:
    explicit SecurityViolationError(const std::string& message)
        : std::runtime_error(message) {}
};

class TaintedString {
public:
    static TaintedString FromTrusted(std::string value, std::string source = "system");
    static TaintedString FromUntrusted(std::string value, std::string source = "external_input");

    [[nodiscard]] TrustLevel trust() const noexcept { return trust_; }
    [[nodiscard]] bool is_tainted() const noexcept { return trust_ == TrustLevel::UntrustedExternal; }
    [[nodiscard]] std::string_view source() const noexcept { return source_; }

    // قراءة آمنة للعرض أو التلخيص فقط
    [[nodiscard]] std::string_view raw_view() const noexcept { return value_; }

    // استخراج النص لتنفيذ أمر حساس: يرفض حتمياً إذا كانت البيانات ملوثة
    [[nodiscard]] const std::string& require_trusted(std::string_view operation_name) const;

    // دمج سلسلتين: تلوث أحد الطرفين يلوث الناتج بالكامل
    [[nodiscard]] TaintedString concat(const TaintedString& other) const;

private:
    TaintedString(std::string value, TrustLevel trust, std::string source)
        : value_(std::move(value)), trust_(trust), source_(std::move(source)) {}

    std::string value_;
    TrustLevel trust_;
    std::string source_;
};

} // namespace ztai
