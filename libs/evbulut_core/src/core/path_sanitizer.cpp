#include "evbulut/core/path_sanitizer.hpp"

#include "evbulut/core/constants.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <vector>

namespace evbulut {
namespace {

constexpr std::uint8_t kMinPrintableAscii = 0x20U;
constexpr std::uint8_t kDeleteAscii = 0x7FU;

// Combining mark composition pairs (base, combining_mark -> precomposed NFC)
// Covers Latin-1 Supplement + Latin Extended-A (including all Turkish characters:
// ç/Ç, ğ/Ğ, ı/İ, ö/Ö, ş/Ş, ü/Ü).
struct CompositionPair {
    char32_t base;
    char32_t mark;
    char32_t composed;
};

constexpr std::array<CompositionPair, 76> kCompositionTable = {{
    // Combining Grave (U+0300)
    {U'A', 0x0300, 0x00C0}, {U'E', 0x0300, 0x00C8}, {U'I', 0x0300, 0x00CC},
    {U'O', 0x0300, 0x00D2}, {U'U', 0x0300, 0x00D9},
    {U'a', 0x0300, 0x00E0}, {U'e', 0x0300, 0x00E8}, {U'i', 0x0300, 0x00EC},
    {U'o', 0x0300, 0x00F2}, {U'u', 0x0300, 0x00F9},
    // Combining Acute (U+0301)
    {U'A', 0x0301, 0x00C1}, {U'C', 0x0301, 0x0106}, {U'E', 0x0301, 0x00C9},
    {U'I', 0x0301, 0x00CD}, {U'N', 0x0301, 0x0143}, {U'O', 0x0301, 0x00D3},
    {U'S', 0x0301, 0x015A}, {U'U', 0x0301, 0x00DA}, {U'Y', 0x0301, 0x00DD},
    {U'Z', 0x0301, 0x0179},
    {U'a', 0x0301, 0x00E1}, {U'c', 0x0301, 0x0107}, {U'e', 0x0301, 0x00E9},
    {U'i', 0x0301, 0x00ED}, {U'n', 0x0301, 0x0144}, {U'o', 0x0301, 0x00F3},
    {U's', 0x0301, 0x015B}, {U'u', 0x0301, 0x00FA}, {U'y', 0x0301, 0x00FD},
    {U'z', 0x0301, 0x017A},
    // Combining Circumflex (U+0302)
    {U'A', 0x0302, 0x00C2}, {U'E', 0x0302, 0x00CA}, {U'I', 0x0302, 0x00CE},
    {U'O', 0x0302, 0x00D4}, {U'U', 0x0302, 0x00DB},
    {U'a', 0x0302, 0x00E2}, {U'e', 0x0302, 0x00EA}, {U'i', 0x0302, 0x00EE},
    {U'o', 0x0302, 0x00F4}, {U'u', 0x0302, 0x00FB},
    // Combining Tilde (U+0303)
    {U'A', 0x0303, 0x00C3}, {U'N', 0x0303, 0x00D1}, {U'O', 0x0303, 0x00D5},
    {U'a', 0x0303, 0x00E3}, {U'n', 0x0303, 0x00F1}, {U'o', 0x0303, 0x00F5},
    // Combining Breve (U+0306) — Turkish Ğ / ğ
    {U'G', 0x0306, 0x011E}, {U'g', 0x0306, 0x011F},
    // Combining Dot Above (U+0307) — Turkish İ and Polish Ż / ż
    {U'I', 0x0307, 0x0130}, {U'Z', 0x0307, 0x017B}, {U'z', 0x0307, 0x017C},
    // Combining Diaeresis (U+0308) — German/Turkish Ö/ö, Ü/ü, Ä/ä
    {U'A', 0x0308, 0x00C4}, {U'E', 0x0308, 0x00CB}, {U'I', 0x0308, 0x00CF},
    {U'O', 0x0308, 0x00D6}, {U'U', 0x0308, 0x00DC}, {U'Y', 0x0308, 0x0178},
    {U'a', 0x0308, 0x00E4}, {U'e', 0x0308, 0x00EB}, {U'i', 0x0308, 0x00EF},
    {U'o', 0x0308, 0x00F6}, {U'u', 0x0308, 0x00FC}, {U'y', 0x0308, 0x00FF},
    // Combining Ring Above (U+030A)
    {U'A', 0x030A, 0x00C5}, {U'a', 0x030A, 0x00E5},
    // Combining Cedilla (U+0327) — Turkish Ç/ç, Ş/ş
    {U'C', 0x0327, 0x00C7}, {U'c', 0x0327, 0x00E7},
    {U'S', 0x0327, 0x015E}, {U's', 0x0327, 0x015F},
    // Combining Caron (U+030C)
    {U'C', 0x030C, 0x010C}, {U'c', 0x030C, 0x010D},
    {U'S', 0x030C, 0x0160}, {U's', 0x030C, 0x0161},
    {U'Z', 0x030C, 0x017D}, {U'z', 0x030C, 0x017E},
    // Combining Comma Below (U+0326) -> Romanian fallback normalized
    {U'S', 0x0326, 0x0218}
}};

[[nodiscard]] char32_t composePair(char32_t base, char32_t mark) noexcept {
    for (const auto& entry : kCompositionTable) {
        if (entry.base == base && entry.mark == mark) {
            return entry.composed;
        }
    }
    return 0;
}

[[nodiscard]] bool decodeUtf8Next(std::string_view input, std::size_t& pos, char32_t& outCp) noexcept {
    if (pos >= input.size()) {
        return false;
    }
    const auto b0 = static_cast<std::uint8_t>(input[pos]);
    if ((b0 & 0x80U) == 0U) {
        outCp = b0;
        pos += 1;
        return true;
    }
    if ((b0 & 0xE0U) == 0xC0U && pos + 1 < input.size()) {
        const auto b1 = static_cast<std::uint8_t>(input[pos + 1]);
        if ((b1 & 0xC0U) == 0x80U) {
            outCp = (static_cast<char32_t>(b0 & 0x1FU) << 6) | static_cast<char32_t>(b1 & 0x3FU);
            pos += 2;
            return true;
        }
    } else if ((b0 & 0xF0U) == 0xE0U && pos + 2 < input.size()) {
        const auto b1 = static_cast<std::uint8_t>(input[pos + 1]);
        const auto b2 = static_cast<std::uint8_t>(input[pos + 2]);
        if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
            outCp = (static_cast<char32_t>(b0 & 0x0FU) << 12) |
                    (static_cast<char32_t>(b1 & 0x3FU) << 6) |
                    static_cast<char32_t>(b2 & 0x3FU);
            pos += 3;
            return true;
        }
    } else if ((b0 & 0xF8U) == 0xF0U && pos + 3 < input.size()) {
        const auto b1 = static_cast<std::uint8_t>(input[pos + 1]);
        const auto b2 = static_cast<std::uint8_t>(input[pos + 2]);
        const auto b3 = static_cast<std::uint8_t>(input[pos + 3]);
        if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U && (b3 & 0xC0U) == 0x80U) {
            outCp = (static_cast<char32_t>(b0 & 0x07U) << 18) |
                    (static_cast<char32_t>(b1 & 0x3FU) << 12) |
                    (static_cast<char32_t>(b2 & 0x3FU) << 6) |
                    static_cast<char32_t>(b3 & 0x3FU);
            pos += 4;
            return true;
        }
    }
    // Invalid byte sequence: preserve byte as U+FFFD replacement char
    outCp = 0xFFFDU;
    pos += 1;
    return true;
}

void encodeUtf8(char32_t cp, std::string& out) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | ((cp >> 6) & 0x1FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | ((cp >> 12) & 0x0FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | ((cp >> 18) & 0x07U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

[[nodiscard]] bool isIllegalWindowsChar(unsigned char ch) noexcept {
    if (ch < kMinPrintableAscii || ch == kDeleteAscii) {
        return true;
    }
    switch (ch) {
        case '<':
        case '>':
        case ':':
        case '"':
        case '|':
        case '?':
        case '*':
            return true;
        default:
            return false;
    }
}

[[nodiscard]] bool equalsAsciiIgnoreCase(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool isValidUtf8Strict(std::string_view input) noexcept {
    std::size_t pos = 0;
    while (pos < input.size()) {
        const auto b0 = static_cast<std::uint8_t>(input[pos]);
        if (b0 == 0U) {
            return false;
        }
        if ((b0 & 0x80U) == 0U) {
            pos += 1;
        } else if ((b0 & 0xE0U) == 0xC0U) {
            if (pos + 1 >= input.size() || (static_cast<std::uint8_t>(input[pos + 1]) & 0xC0U) != 0x80U) {
                return false;
            }
            const auto cp = (static_cast<char32_t>(b0 & 0x1FU) << 6) |
                            static_cast<char32_t>(static_cast<std::uint8_t>(input[pos + 1]) & 0x3FU);
            if (cp < 0x80U) {
                return false; // Overlong encoding
            }
            pos += 2;
        } else if ((b0 & 0xF0U) == 0xE0U) {
            if (pos + 2 >= input.size()) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(input[pos + 1]);
            const auto b2 = static_cast<std::uint8_t>(input[pos + 2]);
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
                return false;
            }
            const auto cp = (static_cast<char32_t>(b0 & 0x0FU) << 12) |
                            (static_cast<char32_t>(b1 & 0x3FU) << 6) |
                            static_cast<char32_t>(b2 & 0x3FU);
            if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU)) {
                return false;
            }
            pos += 3;
        } else if ((b0 & 0xF8U) == 0xF0U) {
            if (pos + 3 >= input.size()) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(input[pos + 1]);
            const auto b2 = static_cast<std::uint8_t>(input[pos + 2]);
            const auto b3 = static_cast<std::uint8_t>(input[pos + 3]);
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
                return false;
            }
            const auto cp = (static_cast<char32_t>(b0 & 0x07U) << 18) |
                            (static_cast<char32_t>(b1 & 0x3FU) << 12) |
                            (static_cast<char32_t>(b2 & 0x3FU) << 6) |
                            static_cast<char32_t>(b3 & 0x3FU);
            if (cp < 0x10000U || cp > 0x10FFFFU) {
                return false;
            }
            pos += 4;
        } else {
            return false;
        }
    }
    return true;
}

} // namespace

std::string normalizeUnicodeNfc(std::string_view utf8) {
    std::vector<char32_t> cps;
    cps.reserve(utf8.size());
    std::size_t pos = 0;
    char32_t cp = 0;
    while (decodeUtf8Next(utf8, pos, cp)) {
        if (!cps.empty()) {
            const char32_t composed = composePair(cps.back(), cp);
            if (composed != 0) {
                cps.back() = composed;
                continue;
            }
        }
        cps.push_back(cp);
    }

    std::string out;
    out.reserve(utf8.size());
    for (const char32_t c : cps) {
        encodeUtf8(c, out);
    }
    return out;
}

std::string caseFoldKey(std::string_view utf8) {
    const std::string nfc = normalizeUnicodeNfc(utf8);
    std::string out;
    out.reserve(nfc.size());
    for (const char ch : nfc) {
        const auto uc = static_cast<unsigned char>(ch);
        if (uc < 0x80U) {
            out.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

bool isWindowsReservedDeviceName(std::string_view fileName) noexcept {
    // Strip extension (Windows reserves CON.txt, NUL.tar.gz, etc.)
    const std::size_t dotPos = fileName.find('.');
    std::string_view stem = (dotPos == std::string_view::npos) ? fileName : fileName.substr(0, dotPos);
    while (!stem.empty() && stem.back() == ' ') {
        stem.remove_suffix(1);
    }

    constexpr std::array<std::string_view, 22> kReserved = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    for (const std::string_view name : kReserved) {
        if (equalsAsciiIgnoreCase(stem, name)) {
            return true;
        }
    }
    return false;
}

Result<std::string> sanitizeRelativePath(std::string_view rawPath) {
    if (rawPath.empty()) {
        return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                           "Path must not be empty");
    }
    if (rawPath.size() > SecurityLimits::kMaxRelativePathBytes) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::UnsafeFileNameRejected,
                           "Path exceeds maximum allowed length");
    }
    if (!isValidUtf8Strict(rawPath)) {
        return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                           "Path contains invalid UTF-8 or NUL byte");
    }

    // Reject absolute roots, drive letters, UNC paths
    if (rawPath.front() == '/' || rawPath.front() == '\\') {
        return Error::make(ErrorCategory::Security, ErrorCode::PathTraversalRejected,
                           "Absolute path is not permitted");
    }
    if (rawPath.size() >= 2 && std::isalpha(static_cast<unsigned char>(rawPath[0])) && rawPath[1] == ':') {
        return Error::make(ErrorCategory::Security, ErrorCode::PathTraversalRejected,
                           "Drive-qualified path is not permitted");
    }

    // Normalize separators to '/' before NFC normalization & component checks
    std::string unified(rawPath);
    std::replace(unified.begin(), unified.end(), '\\', '/');
    const std::string nfc = normalizeUnicodeNfc(unified);

    std::string normalized;
    normalized.reserve(nfc.size());

    std::size_t start = 0;
    while (start <= nfc.size()) {
        const std::size_t slash = nfc.find('/', start);
        const std::size_t end = (slash == std::string::npos) ? nfc.size() : slash;
        const std::string_view part(nfc.data() + start, end - start);

        if (part.empty()) {
            return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                               "Empty path segment or trailing slash is not permitted");
        }
        if (part == "." || part == "..") {
            return Error::make(ErrorCategory::Security, ErrorCode::PathTraversalRejected,
                               "Relative navigation segments '.' and '..' are not permitted");
        }
        if (part.size() > SecurityLimits::kMaxPathComponentBytes) {
            return Error::make(ErrorCategory::ResourceLimit, ErrorCode::UnsafeFileNameRejected,
                               "Path component exceeds maximum allowed byte length");
        }
        if (part.back() == ' ' || part.back() == '.') {
            return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                               "Trailing space or dot in path component is not permitted");
        }
        for (const char ch : part) {
            if (isIllegalWindowsChar(static_cast<unsigned char>(ch))) {
                return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                                   "Path component contains forbidden cross-platform character");
            }
        }
        if (isWindowsReservedDeviceName(part)) {
            return Error::make(ErrorCategory::Security, ErrorCode::UnsafeFileNameRejected,
                               "Path component matches a Windows reserved device name");
        }

        if (!normalized.empty()) {
            normalized.push_back('/');
        }
        normalized.append(part);

        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }

    return normalized;
}

Result<std::filesystem::path> resolveSafelyInsideRoot(
    const std::filesystem::path& rootDir,
    std::string_view rawRelativePath) {
    auto sanitized = sanitizeRelativePath(rawRelativePath);
    if (!sanitized) {
        return sanitized.error();
    }

    std::error_code ec;
    const std::filesystem::path canonicalRoot = std::filesystem::weakly_canonical(rootDir, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed,
                           "Failed to canonicalize destination root directory");
    }

    std::filesystem::path candidate = canonicalRoot;
    std::size_t start = 0;
    const std::string& rel = sanitized.value();
    while (start < rel.size()) {
        const std::size_t slash = rel.find('/', start);
        const std::size_t end = (slash == std::string::npos) ? rel.size() : slash;
        candidate /= std::filesystem::path(std::u8string(
            reinterpret_cast<const char8_t*>(rel.data() + start), end - start));
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }

    const std::filesystem::path canonicalCandidate = std::filesystem::weakly_canonical(candidate, ec);
    if (ec) {
        return Error::make(ErrorCategory::Security, ErrorCode::SymlinkEscapeRejected,
                           "Failed to canonicalize target path safely");
    }

    // Component-by-component prefix check (never naive string prefix!)
    auto rootIt = canonicalRoot.begin();
    auto candIt = canonicalCandidate.begin();
    for (; rootIt != canonicalRoot.end(); ++rootIt, ++candIt) {
        if (candIt == canonicalCandidate.end() || *rootIt != *candIt) {
            return Error::make(ErrorCategory::Security, ErrorCode::SymlinkEscapeRejected,
                               "Resolved path escapes destination root directory");
        }
    }

    // Reject if the resolved path itself is identical to the root directory
    if (candIt == canonicalCandidate.end()) {
        return Error::make(ErrorCategory::Security, ErrorCode::PathTraversalRejected,
                           "Resolved path must refer to a child entry inside root directory");
    }

    return canonicalCandidate;
}

} // namespace evbulut
