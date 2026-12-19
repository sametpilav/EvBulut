#pragma once

#include "evbulut/core/result.hpp"

#include <QObject>
#include <QString>
#include <QUrl>

namespace evbulut::app {

// Opinionated minimal user preferences: ONLY deviceName and targetDirectory.
// All protocol, compression, dedup, theme, security confirmation, and tray behaviors
// use the single optimal default internally.
class AppSettings : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString deviceName READ deviceName WRITE setDeviceName NOTIFY deviceNameChanged)
    Q_PROPERTY(QString targetDirectory READ targetDirectory WRITE setTargetDirectory NOTIFY targetDirectoryChanged)

public:
    explicit AppSettings(QString filePath = {}, QObject* parent = nullptr);

    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> save() const;

    [[nodiscard]] QString deviceName() const { return deviceName_; }
    [[nodiscard]] QString targetDirectory() const { return targetDirectory_; }
    [[nodiscard]] QString filePath() const { return filePath_; }

    void setDeviceName(const QString& name);
    void setTargetDirectory(const QString& directory);
    Q_INVOKABLE void setTargetDirectoryFromUrl(const QUrl& url);

    [[nodiscard]] static QString defaultDeviceName();
    [[nodiscard]] static QString defaultTargetDirectory();
    [[nodiscard]] static QString defaultSettingsFilePath();

signals:
    void deviceNameChanged(const QString& name);
    void targetDirectoryChanged(const QString& directory);

private:
    QString filePath_;
    QString deviceName_;
    QString targetDirectory_;
};

} // namespace evbulut::app
