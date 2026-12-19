#include "evbulut/core/case_collision_resolver.hpp"

#include "evbulut/core/constants.hpp"

namespace evbulut {
namespace {

std::string appendSuffixBeforeExtension(std::string_view path, std::size_t counter) {
    const std::size_t lastSlash = path.rfind('/');
    const std::string_view dir =
        (lastSlash == std::string_view::npos) ? std::string_view{} : path.substr(0, lastSlash + 1);
    const std::string_view baseName =
        (lastSlash == std::string_view::npos) ? path : path.substr(lastSlash + 1);

    // Keep leading dot dotfiles (e.g. ".gitignore") intact as stem
    const std::size_t dotPos = baseName.rfind('.');
    std::string_view stem = baseName;
    std::string_view ext{};
    if (dotPos != std::string_view::npos && dotPos > 0U) {
        stem = baseName.substr(0, dotPos);
        ext = baseName.substr(dotPos);
    }

    std::string candidate;
    candidate.reserve(path.size() + 16U);
    candidate.append(dir);
    candidate.append(stem);
    candidate.append(" (");
    candidate.append(std::to_string(counter));
    candidate.push_back(')');
    candidate.append(ext);
    return candidate;
}

} // namespace

void CaseCollisionResolver::registerExisting(std::string_view relativePath) {
    usedKeys_.insert(caseFoldKey(relativePath));
}

Result<std::string> CaseCollisionResolver::resolve(std::string_view rawPath) {
    auto sanitized = sanitizeRelativePath(rawPath);
    if (!sanitized) {
        return sanitized.error();
    }

    std::string key = caseFoldKey(sanitized.value());
    if (usedKeys_.find(key) == usedKeys_.end()) {
        usedKeys_.insert(std::move(key));
        return sanitized.value();
    }

    if (policy_ == CaseCollisionPolicy::Reject) {
        return Error::make(ErrorCategory::Security, ErrorCode::CaseCollisionDetected,
                           "Case-insensitive path collision detected: " + sanitized.value());
    }

    for (std::size_t counter = 1; counter <= BundleConstants::kMaxCaseCollisionSuffixAttempts; ++counter) {
        const std::string candidate = appendSuffixBeforeExtension(sanitized.value(), counter);
        auto revalidated = sanitizeRelativePath(candidate);
        if (!revalidated) {
            return revalidated.error();
        }
        std::string candKey = caseFoldKey(revalidated.value());
        if (usedKeys_.find(candKey) == usedKeys_.end()) {
            usedKeys_.insert(std::move(candKey));
            return revalidated.value();
        }
    }

    return Error::make(ErrorCategory::ResourceLimit, ErrorCode::CaseCollisionDetected,
                       "Exceeded maximum case-collision suffix attempts");
}

} // namespace evbulut
