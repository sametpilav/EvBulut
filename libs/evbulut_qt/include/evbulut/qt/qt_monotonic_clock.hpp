#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QElapsedTimer>

namespace evbulut::qt {

class QtMonotonicClock final : public IClock {
public:
    QtMonotonicClock() noexcept {
        timer_.start();
    }

    [[nodiscard]] std::uint64_t nowMicroseconds() const noexcept override {
        return static_cast<std::uint64_t>(timer_.nsecsElapsed() / 1000LL);
    }

private:
    QElapsedTimer timer_;
};

} // namespace evbulut::qt
