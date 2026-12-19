#pragma once

#include <QObject>
#include <QString>

#include <memory>

class QMenu;
class QSystemTrayIcon;

namespace evbulut::app {

class TrayManager : public QObject {
    Q_OBJECT
public:
    explicit TrayManager(QObject* parent = nullptr);
    ~TrayManager() override;

    [[nodiscard]] bool isAvailable() const noexcept { return available_; }

    void show();
    void notify(const QString& title, const QString& message);

signals:
    void openRequested();
    void openFolderRequested();
    void quitRequested();

private:
    bool available_{false};
    std::unique_ptr<QMenu> menu_{};
    std::unique_ptr<QSystemTrayIcon> trayIcon_{};
};

} // namespace evbulut::app
