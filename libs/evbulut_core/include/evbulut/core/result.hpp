#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>

namespace evbulut {

enum class ErrorCategory : std::uint8_t {
    None = 0,
    Protocol,
    Crypto,
    Security,
    Io,
    Transport,
    Policy,
    ResourceLimit,
    InvalidArgument,
    NotFound,
    Cancelled
};

enum class ErrorCode : std::uint32_t {
    Ok = 0,

    // Protocol
    InvalidMagic = 1001,
    UnsupportedVersion = 1002,
    MalformedFrame = 1003,
    TruncatedInput = 1004,
    UnexpectedFrameType = 1005,
    InvalidStateTransition = 1006,
    ManifestMismatch = 1007,

    // Crypto
    CryptoBackendFailure = 2001,
    HandshakeFailed = 2002,
    AuthenticationFailed = 2003,
    IntegrityCheckFailed = 2004,
    RekeyRequired = 2005,
    NonceExhausted = 2006,
    ReplayDetected = 2007,
    InvalidKeyLength = 2008,

    // Security
    PathTraversalRejected = 3001,
    UnsafeFileNameRejected = 3002,
    CaseCollisionDetected = 3003,
    SymlinkEscapeRejected = 3004,
    DecompressionBombRejected = 3005,
    RateLimitExceeded = 3006,

    // I/O
    FileOpenFailed = 4001,
    FileReadFailed = 4002,
    FileWriteFailed = 4003,
    FileSyncFailed = 4004,
    FileRenameFailed = 4005,
    PreallocateFailed = 4006,
    DirectoryCreateFailed = 4007,
    CorruptJournal = 4008,

    // Transport
    ConnectionFailed = 5001,
    ConnectionClosed = 5002,
    Timeout = 5003,
    UnrecoverableErasure = 5004,

    // Resource / Policy / Misc
    PoolExhausted = 6001,
    FrameTooLarge = 6002,
    TooManyManifestEntries = 6003,
    OverflowDetected = 6004,
    InvalidArgument = 6005,
    NotFound = 6006,
    Cancelled = 6007,
    UnsupportedFeature = 6008
};

struct Error {
    ErrorCategory category{ErrorCategory::None};
    ErrorCode code{ErrorCode::Ok};
    std::string message{};

    [[nodiscard]] constexpr bool ok() const noexcept {
        return code == ErrorCode::Ok;
    }

    static Error make(ErrorCategory cat, ErrorCode c, std::string msg = {}) {
        return Error{cat, c, std::move(msg)};
    }
};

template <typename T>
class Result {
public:
    Result(T value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : storage_(std::move(value)) {}

    Result(Error error) noexcept
        : storage_(std::move(error)) {}

    [[nodiscard]] bool hasValue() const noexcept {
        return std::holds_alternative<T>(storage_);
    }

    [[nodiscard]] explicit operator bool() const noexcept {
        return hasValue();
    }

    [[nodiscard]] T& value() & {
        return std::get<T>(storage_);
    }

    [[nodiscard]] const T& value() const& {
        return std::get<T>(storage_);
    }

    [[nodiscard]] T&& value() && {
        return std::get<T>(std::move(storage_));
    }

    [[nodiscard]] const Error& error() const& {
        return std::get<Error>(storage_);
    }

    [[nodiscard]] Error&& error() && {
        return std::get<Error>(std::move(storage_));
    }

private:
    std::variant<T, Error> storage_;
};

template <>
class Result<void> {
public:
    Result() noexcept : error_(std::nullopt) {}

    Result(Error error) noexcept : error_(std::move(error)) {}

    [[nodiscard]] static Result ok() noexcept { return Result{}; }

    [[nodiscard]] bool hasValue() const noexcept {
        return !error_.has_value();
    }

    [[nodiscard]] explicit operator bool() const noexcept {
        return hasValue();
    }

    [[nodiscard]] const Error& error() const& {
        return *error_;
    }

private:
    std::optional<Error> error_;
};

} // namespace evbulut
