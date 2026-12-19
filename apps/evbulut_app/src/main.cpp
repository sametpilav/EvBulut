#include "app_controller.hpp"

#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setOrganizationName(QStringLiteral("EvBulut"));
    app.setApplicationName(QStringLiteral("EvBulut"));
    app.setApplicationVersion(QStringLiteral("0.1.0"));

    QQuickStyle::setStyle(QStringLiteral("Basic"));

    evbulut::app::AppController controller;
    if (controller.hasSystemTray()) {
        QApplication::setQuitOnLastWindowClosed(false);
    }

    (void)controller.start();

    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("app"), &controller);

    QObject::connect(&controller, &evbulut::app::AppController::quitApplicationRequested,
                     &app, &QApplication::quit);

    QObject::connect(
        &engine, &QQmlApplicationEngine::objectCreationFailed,
        &app, []() { QCoreApplication::exit(1); },
        Qt::QueuedConnection);

    engine.loadFromModule(QStringLiteral("EvBulutApp"), QStringLiteral("Main"));

    if (!engine.rootObjects().isEmpty()) {
        if (auto* window = qobject_cast<QQuickWindow*>(engine.rootObjects().first())) {
            QObject::connect(&controller, &evbulut::app::AppController::showWindowRequested,
                             window, [window]() {
                                 window->showNormal();
                                 window->raise();
                                 window->requestActivate();
                             });
        }
    }

    return app.exec();
}
