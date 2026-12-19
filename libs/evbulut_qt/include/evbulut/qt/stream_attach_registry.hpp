#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace evbulut::qt {

// Constant-time lookup registry binding incoming parallel TCP data sockets
// (via FrameType::StreamAttach) to an already-authenticated Noise_XX session.
template <typename SessionContext>
class StreamAttachRegistry {
public:
    using Token = std::array<std::uint8_t, MultiStreamConstants::kAttachTokenBytes>;

    explicit StreamAttachRegistry(const ICryptoProvider& crypto) noexcept
        : crypto_(crypto) {}

    void registerSession(const Token& token, std::weak_ptr<SessionContext> ctx) {
        entries_.push_back(Entry{token, std::move(ctx)});
    }

    // Constant-time scan over active sessions (bounded by kMaxGlobalActiveHandshakes).
    [[nodiscard]] std::shared_ptr<SessionContext> find(std::span<const std::uint8_t> candidateToken) {
        if (candidateToken.size() != MultiStreamConstants::kAttachTokenBytes) {
            return nullptr;
        }
        std::shared_ptr<SessionContext> match;
        for (auto it = entries_.begin(); it != entries_.end();) {
            auto locked = it->ctx.lock();
            if (!locked) {
                it = entries_.erase(it);
                continue;
            }
            if (crypto_.constantTimeEquals(it->token, candidateToken)) {
                match = std::move(locked);
            }
            ++it;
        }
        return match;
    }

    void unregisterToken(const Token& token) {
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (crypto_.constantTimeEquals(it->token, token) || it->ctx.expired()) {
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

private:
    struct Entry {
        Token token{};
        std::weak_ptr<SessionContext> ctx{};
    };

    const ICryptoProvider& crypto_;
    std::vector<Entry> entries_{};
};

} // namespace evbulut::qt
