#include "app_settings.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/platform_fs.hpp"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStandardPaths>
#include <QSysInfo>

#include <filesystem>

namespace evbulut::app {
namespace {

constexpr int kSettingsSchemaVersion = 1;

std::filesystem::path toFsPath(const QString& path) {
#if defined(_WIN32)
    return std::filesystem::path(path.toStdWString());
#else
    return std::filesystem::path(path.toStdString());
#endif
}

QString sanitizeDeviceName(const QString& raw) {
    QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return AppSettings::defaultDeviceName();
    }
    const auto maxChars = static_cast<qsizetype>(SecurityLimits::kMaxDisplayNameBytes);
    while (trimmed.toUtf8().size() > maxChars && !trimmed.isEmpty()) {
        trimmed.chop(1);
    }
    return trimmed.isEmpty() ? AppSettings::defaultDeviceName() : trimmed;
}

} // namespace

AppSettings::AppSettings(QString filePath, QObject* parent)
    : QObject(parent),
      filePath_(filePath.isEmpty() ? defaultSettingsFilePath() : std::move(filePath)),
      deviceName_(defaultDeviceName()),
      targetDirectory_(defaultTargetDirectory()) {}

QString AppSettings::defaultDeviceName() {
    const QString host = QSysInfo::machineHostName().trimmed();
    if (!host.isEmpty()) {
        return host;
    }
    return QStringLiteral("EvBulut");
}

QString AppSettings::defaultTargetDirectory() {
    const QString downloads = QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    if (!downloads.isEmpty()) {
        return QDir(downloads).filePath(QStringLiteral("EvBulut"));
    }
    return QDir::home().filePath(QStringLiteral("EvBulut"));
}

QString AppSettings::defaultSettingsFilePath() {
    const QString cfgDir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    return QDir(cfgDir).filePath(QStringLiteral("settings.json"));
}

Result<void> AppSettings::load() {
    QFile file(filePath_);
    if (!file.exists()) {
        return Result<void>::ok();
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           file.errorString().toStdString());
    }

    QJsonParseError parseErr{};
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Settings JSON is invalid");
    }

    const QJsonObject root = doc.object();
    const QString name = root.value(QStringLiteral("deviceName")).toString();
    const QString dir = root.value(QStringLiteral("targetDirectory")).toString().trimmed();

    deviceName_ = sanitizeDeviceName(name);
    if (!dir.isEmpty()) {
        targetDirectory_ = QDir::cleanPath(dir);
    }
    emit deviceNameChanged(deviceName_);
    emit targetDirectoryChanged(targetDirectory_);
    return Result<void>::ok();
}

Result<void> AppSettings::save() const {
    const QFileInfo fi(filePath_);
    const QDir dir = fi.dir();
    if (!dir.exists() && !dir.mkpath(QStringLiteral("."))) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed,
                           "Failed to create directory for settings");
    }

    QJsonObject root;
    root.insert(QStringLiteral("version"), kSettingsSchemaVersion);
    root.insert(QStringLiteral("deviceName"), deviceName_);
    root.insert(QStringLiteral("targetDirectory"), targetDirectory_);
    const QByteArray payload = QJsonDocument(root).toJson(QJsonDocument::Indented);

    const QString tmpPath = filePath_ + QStringLiteral(".tmp");
    {
        QFile tmp(tmpPath);
        if (!tmp.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                               tmp.errorString().toStdString());
        }
        if (tmp.write(payload) != payload.size()) {
            tmp.close();
            QFile::remove(tmpPath);
            return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                               "Short write while saving settings");
        }
        tmp.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        tmp.flush();
        tmp.close();
    }

    auto replaceRes = platform_fs::atomicReplaceFile(toFsPath(tmpPath), toFsPath(filePath_));
    if (!replaceRes) {
        QFile::remove(tmpPath);
        return replaceRes;
    }
    return Result<void>::ok();
}

void AppSettings::setDeviceName(const QString& name) {
    const QString clean = sanitizeDeviceName(name);
    if (clean == deviceName_) {
        return;
    }
    deviceName_ = clean;
    (void)save();
    emit deviceNameChanged(deviceName_);
}

void AppSettings::setTargetDirectory(const QString& directory) {
    const QString trimmed = directory.trimmed();
    if (trimmed.isEmpty()) {
        return;
    }
    const QString clean = QDir::cleanPath(trimmed);
    if (clean == targetDirectory_) {
        return;
    }
    targetDirectory_ = clean;
    (void)save();
    emit targetDirectoryChanged(targetDirectory_);
}

void AppSettings::setTargetDirectoryFromUrl(const QUrl& url) {
    const QString local = url.isLocalFile() ? url.toLocalFile() : url.toString();
    setTargetDirectory(local);
}

} // namespace evbulut::app
