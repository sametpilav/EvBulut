import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import EvBulutApp

Dialog {
    id: sheet
    modal: true
    padding: Theme.spaceLg
    width: Math.min(parent ? parent.width - Theme.spaceXl : Theme.modalMaxWidth, Theme.modalMaxWidth)
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

    property bool showManualConnect: false

    onOpened: {
        nameInput.text = app.settings.deviceName
        showManualConnect = false
    }

    Overlay.modal: Rectangle {
        color: Theme.overlay
    }

    background: Rectangle {
        radius: Theme.radiusLg
        color: Theme.surface
        border.width: 1
        border.color: Theme.border
    }

    FolderDialog {
        id: folderDialog
        title: "Gelen dosyaların kaydedileceği klasörü seçin"
        onAccepted: app.settings.setTargetDirectoryFromUrl(selectedFolder)
    }

    FileDialog {
        id: manualFileDialog
        title: "Gönderilecek dosyayı seçin"
        fileMode: FileDialog.OpenFiles
        onAccepted: {
            if (manualAddressInput.text.trim().length > 0 && selectedFiles.length > 0) {
                app.sendUrlsToEndpoint(manualAddressInput.text.trim(), selectedFiles)
                sheet.close()
            }
        }
    }

    contentItem: ColumnLayout {
        spacing: Theme.spaceMd

        Label {
            text: "Ayarlar"
            color: Theme.textPrimary
            font.pixelSize: Theme.fontLg
            font.weight: Font.DemiBold
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.spaceXs

            Label {
                text: "Cihaz adı"
                color: Theme.textSecondary
                font.pixelSize: Theme.fontSm
            }

            TextField {
                id: nameInput
                Layout.fillWidth: true
                text: app.settings.deviceName
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSm
                selectByMouse: true
                background: Rectangle {
                    radius: Theme.radiusSm
                    color: Theme.background
                    border.width: 1
                    border.color: nameInput.activeFocus ? Theme.accent : Theme.border
                }
                onEditingFinished: app.settings.deviceName = text
            }
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.spaceXs

            Label {
                text: "Gelen dosyaların klasörü"
                color: Theme.textSecondary
                font.pixelSize: Theme.fontSm
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spaceSm

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: Theme.iconButtonSize
                    radius: Theme.radiusSm
                    color: Theme.background
                    border.width: 1
                    border.color: Theme.border

                    Label {
                        anchors.fill: parent
                        anchors.leftMargin: Theme.spaceSm
                        anchors.rightMargin: Theme.spaceSm
                        text: app.settings.targetDirectory
                        color: Theme.textPrimary
                        font.pixelSize: Theme.fontXs
                        verticalAlignment: Text.AlignVCenter
                        elide: Text.ElideMiddle
                    }
                }

                Button {
                    text: "Değiştir"
                    font.pixelSize: Theme.fontSm
                    onClicked: folderDialog.open()
                }
            }
        }

        // Only displayed when at least one trusted device exists
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.spaceXs
            visible: app.trustedPeers.length > 0

            Label {
                text: "Güvenilen cihazlar"
                color: Theme.textSecondary
                font.pixelSize: Theme.fontSm
            }

            Repeater {
                model: app.trustedPeers

                delegate: Rectangle {
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredHeight: Theme.iconButtonSize
                    radius: Theme.radiusSm
                    color: Theme.background

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: Theme.spaceSm
                        anchors.rightMargin: Theme.spaceXs

                        Label {
                            Layout.fillWidth: true
                            text: modelData.displayName
                            color: Theme.textPrimary
                            font.pixelSize: Theme.fontSm
                            elide: Text.ElideRight
                        }

                        Button {
                            text: "Kaldır"
                            flat: true
                            font.pixelSize: Theme.fontXs
                            onClicked: app.revokeTrustedPeer(modelData.peerId)
                        }
                    }
                }
            }
        }

        // Collapsed by default so normal users never see IP/Port clutter
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.spaceXs

            Button {
                id: manualToggleBtn
                text: sheet.showManualConnect ? "Gizle" : "Başka ağdan bağlan"
                flat: true
                font.pixelSize: Theme.fontXs
                contentItem: Text {
                    text: manualToggleBtn.text
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontXs
                }
                onClicked: sheet.showManualConnect = !sheet.showManualConnect
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.spaceSm
                visible: sheet.showManualConnect

                TextField {
                    id: manualAddressInput
                    Layout.fillWidth: true
                    placeholderText: "Örn: 192.168.1.42"
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontSm
                    background: Rectangle {
                        radius: Theme.radiusSm
                        color: Theme.background
                        border.width: 1
                        border.color: manualAddressInput.activeFocus ? Theme.accent : Theme.border
                    }
                }

                Button {
                    text: "Dosya Gönder"
                    enabled: manualAddressInput.text.trim().length > 0
                    font.pixelSize: Theme.fontSm
                    onClicked: manualFileDialog.open()
                }
            }
        }

        Button {
            id: doneBtn
            Layout.alignment: Qt.AlignRight
            Layout.topMargin: Theme.spaceXs
            text: "Tamam"
            font.pixelSize: Theme.fontSm
            background: Rectangle {
                implicitWidth: 96
                implicitHeight: Theme.iconButtonSize
                radius: Theme.radiusSm
                color: doneBtn.hovered ? Theme.accentHover : Theme.accent
            }
            contentItem: Text {
                text: doneBtn.text
                color: "#FFFFFF"
                font.pixelSize: Theme.fontSm
                font.weight: Font.DemiBold
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
            onClicked: {
                app.settings.deviceName = nameInput.text
                sheet.close()
            }
        }
    }
}
