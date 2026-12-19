#include "tray_manager.hpp"

#include <QAction>
#include <QColor>
#include <QIcon>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QSystemTrayIcon>

namespace evbulut::app {
namespace {

struct TrayIconConstants {
    static constexpr int kPixmapSize = 64;
    static constexpr qreal kPenWidth = 4.5;
    static constexpr int kBgRed = 14;
    static constexpr int kBgGreen = 122;
    static constexpr int kBgBlue = 254;
    static constexpr qreal kCornerRadius = 16.0;
    static constexpr int kNotificationMs = 4000;
};

QIcon buildVectorTrayIcon() {
    QPixmap pix(TrayIconConstants::kPixmapSize, TrayIconConstants::kPixmapSize);
    pix.fill(Qt::transparent);

    QPainter painter(&pix);
    painter.setRenderHint(QPainter::Antialiasing, true);

    const QRectF bgRect(2.0, 2.0,
                        static_cast<qreal>(TrayIconConstants::kPixmapSize) - 4.0,
                        static_cast<qreal>(TrayIconConstants::kPixmapSize) - 4.0);
    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(TrayIconConstants::kBgRed,
                            TrayIconConstants::kBgGreen,
                            TrayIconConstants::kBgBlue));
    painter.drawRoundedRect(bgRect,
                            TrayIconConstants::kCornerRadius,
                            TrayIconConstants::kCornerRadius);

    QPen pen(Qt::white, TrayIconConstants::kPenWidth, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    painter.setPen(pen);
    painter.setBrush(Qt::NoBrush);

    // Minimal cloud silhouette
    QPainterPath cloud;
    cloud.moveTo(19.0, 40.0);
    cloud.lineTo(45.0, 40.0);
    cloud.cubicTo(52.0, 40.0, 52.0, 29.0, 44.0, 28.0);
    cloud.cubicTo(43.0, 19.0, 28.0, 18.0, 24.0, 26.0);
    cloud.cubicTo(15.0, 26.0, 13.0, 40.0, 19.0, 40.0);
    painter.drawPath(cloud);

    // Minimal upward arrow signifying instant sharing
    painter.drawLine(QPointF(32.0, 46.0), QPointF(32.0, 30.0));
    painter.drawLine(QPointF(26.0, 35.0), QPointF(32.0, 29.0));
    painter.drawLine(QPointF(38.0, 35.0), QPointF(32.0, 29.0));

    return QIcon(pix);
}

} // namespace

TrayManager::TrayManager(QObject* parent) : QObject(parent) {
    available_ = QSystemTrayIcon::isSystemTrayAvailable();
    if (!available_) {
        return;
    }

    trayIcon_ = std::make_unique<QSystemTrayIcon>(buildVectorTrayIcon(), this);
    trayIcon_->setToolTip(QStringLiteral("EvBulut"));

    menu_ = std::make_unique<QMenu>();
    QAction* openAct = menu_->addAction(QStringLiteral("Aç"));
    QAction* folderAct = menu_->addAction(QStringLiteral("Gelen Klasörü Aç"));
    menu_->addSeparator();
    QAction* quitAct = menu_->addAction(QStringLiteral("Çıkış"));

    connect(openAct, &QAction::triggered, this, &TrayManager::openRequested);
    connect(folderAct, &QAction::triggered, this, &TrayManager::openFolderRequested);
    connect(quitAct, &QAction::triggered, this, &TrayManager::quitRequested);

    trayIcon_->setContextMenu(menu_.get());
    connect(trayIcon_.get(), &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger ||
                    reason == QSystemTrayIcon::DoubleClick) {
                    emit openRequested();
                }
            });
}

TrayManager::~TrayManager() = default;

void TrayManager::show() {
    if (trayIcon_) {
        trayIcon_->show();
    }
}

void TrayManager::notify(const QString& title, const QString& message) {
    if (trayIcon_ && trayIcon_->isVisible()) {
        trayIcon_->showMessage(title, message, QSystemTrayIcon::Information,
                               TrayIconConstants::kNotificationMs);
    }
}

} // namespace evbulut::app
