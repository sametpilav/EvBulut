#pragma once

#include <QLocale>
#include <QString>

#include <algorithm>
#include <cstdint>

namespace evbulut::app {

struct FormatConstants {
    static constexpr double kBytesPerKiB = 1024.0;
    static constexpr double kBytesPerMiB = kBytesPerKiB * 1024.0;
    static constexpr double kBytesPerGiB = kBytesPerMiB * 1024.0;
    static constexpr std::int64_t kSecondsPerMinute = 60;
    static constexpr std::int64_t kSecondsPerHour = kSecondsPerMinute * 60;
    static constexpr qsizetype kSasHalfLength = 3;
};

[[nodiscard]] inline QString formatByteSize(std::uint64_t bytes) {
    const QLocale loc(QLocale::Turkish, QLocale::Turkey);
    const double val = static_cast<double>(bytes);
    if (val >= FormatConstants::kBytesPerGiB) {
        return QStringLiteral("%1 GB").arg(loc.toString(val / FormatConstants::kBytesPerGiB, 'f', 1));
    }
    if (val >= FormatConstants::kBytesPerMiB) {
        return QStringLiteral("%1 MB").arg(loc.toString(val / FormatConstants::kBytesPerMiB, 'f', 1));
    }
    if (val >= FormatConstants::kBytesPerKiB) {
        return QStringLiteral("%1 KB").arg(loc.toString(val / FormatConstants::kBytesPerKiB, 'f', 0));
    }
    return QStringLiteral("%1 B").arg(bytes);
}

[[nodiscard]] inline QString formatSpeed(double bytesPerSec) {
    if (bytesPerSec <= 0.0) {
        return QString{};
    }
    const auto clamped = static_cast<std::uint64_t>(std::max(0.0, bytesPerSec));
    return QStringLiteral("%1/sn").arg(formatByteSize(clamped));
}

[[nodiscard]] inline QString formatEta(std::int64_t totalSeconds) {
    if (totalSeconds <= 0) {
        return QString{};
    }
    if (totalSeconds < FormatConstants::kSecondsPerMinute) {
        return QStringLiteral("%1 sn kaldı").arg(totalSeconds);
    }
    if (totalSeconds < FormatConstants::kSecondsPerHour) {
        const std::int64_t mins = totalSeconds / FormatConstants::kSecondsPerMinute;
        const std::int64_t secs = totalSeconds % FormatConstants::kSecondsPerMinute;
        if (secs == 0) {
            return QStringLiteral("%1 dk kaldı").arg(mins);
        }
        return QStringLiteral("%1 dk %2 sn kaldı").arg(mins).arg(secs);
    }
    const std::int64_t hours = totalSeconds / FormatConstants::kSecondsPerHour;
    const std::int64_t mins = (totalSeconds % FormatConstants::kSecondsPerHour) / FormatConstants::kSecondsPerMinute;
    return QStringLiteral("%1 sa %2 dk kaldı").arg(hours).arg(mins);
}

[[nodiscard]] inline QString formatVerificationCode(const QString& rawCode) {
    QString digits;
    digits.reserve(rawCode.size());
    for (const QChar ch : rawCode) {
        if (ch.isDigit()) {
            digits.append(ch);
        }
    }
    if (digits.size() == FormatConstants::kSasHalfLength * 2) {
        return digits.left(FormatConstants::kSasHalfLength) +
               QLatin1Char(' ') +
               digits.mid(FormatConstants::kSasHalfLength);
    }
    return rawCode;
}

} // namespace evbulut::app
