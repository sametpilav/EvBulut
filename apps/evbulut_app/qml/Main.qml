import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import EvBulutApp

ApplicationWindow {
    id: root
    visible: true
    width: Theme.windowWidth
    height: Theme.windowHeight
    minimumWidth: Theme.windowMinWidth
    minimumHeight: Theme.windowMinHeight
    title: "EvBulut"
    color: Theme.background

    property string pendingTargetPeerId: ""
    property bool windowDragActive: false

    onClosing: function(close) {
        if (!app.isQuitting && app.hasSystemTray) {
            close.accepted = false
            root.hide()
        }
    }

    FileDialog {
        id: peerFileDialog
        title: "Gönderilecek dosyayı seçin"
        fileMode: FileDialog.OpenFiles
        onAccepted: {
            if (root.pendingTargetPeerId.length > 0 && selectedFiles.length > 0) {
                app.sendUrlsToPeer(root.pendingTargetPeerId, selectedFiles)
            }
            root.pendingTargetPeerId = ""
        }
        onRejected: root.pendingTargetPeerId = ""
    }

    SettingsSheet {
        id: settingsSheet
        anchors.centerIn: parent
    }

    IncomingOfferDialog {
        id: offerDialog
        anchors.centerIn: parent
    }

    Connections {
        target: app
        function onPendingOfferChanged() {
            if (app.hasPendingOffer) {
                if (!offerDialog.visible) {
                    offerDialog.open()
                }
            } else if (offerDialog.visible) {
                offerDialog.close()
            }
        }
    }

    // Window-wide drag hint (only shown when dragging outside a peer card)
    DropArea {
        anchors.fill: parent
        z: 0
        onEntered: function(drag) {
            if (drag.hasUrls) {
                root.windowDragActive = true
            }
        }
        onExited: root.windowDragActive = false
        onDropped: root.windowDragActive = false
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Minimal header: own device name + single settings gear
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.headerHeight
            color: Theme.surface

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Theme.spaceLg
                anchors.rightMargin: Theme.spaceMd
                spacing: Theme.spaceSm

                Rectangle {
                    Layout.preferredWidth: 10
                    Layout.preferredHeight: 10
                    radius: 5
                    color: Theme.accent
                }

                Label {
                    text: app.settings.deviceName
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontLg
                    font.weight: Font.DemiBold
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Button {
                    id: settingsBtn
                    Layout.preferredWidth: Theme.iconButtonSize
                    Layout.preferredHeight: Theme.iconButtonSize
                    hoverEnabled: true
                    ToolTip.visible: hovered
                    ToolTip.text: "Ayarlar"
                    background: Rectangle {
                        radius: Theme.radiusSm
                        color: settingsBtn.hovered ? Theme.surfaceHover : "transparent"
                    }
                    contentItem: Text {
                        text: "\u2699"
                        font.pixelSize: Theme.fontLg
                        color: Theme.textSecondary
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                    onClicked: settingsSheet.open()
                }
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: Theme.border
            }
        }

        // Contextual warning banner (hidden unless a real network error occurs)
        Rectangle {
            Layout.fillWidth: true
            Layout.leftMargin: Theme.spaceLg
            Layout.rightMargin: Theme.spaceLg
            Layout.topMargin: Theme.spaceMd
            visible: app.networkWarning.length > 0
            implicitHeight: warningLabel.implicitHeight + Theme.spaceMd
            radius: Theme.radiusSm
            color: Theme.dangerSoft

            Label {
                id: warningLabel
                anchors.fill: parent
                anchors.margins: Theme.spaceSm
                text: app.networkWarning
                color: Theme.danger
                font.pixelSize: Theme.fontSm
                wrapMode: Text.Wrap
                horizontalAlignment: Text.AlignHCenter
            }
        }

        // Main stage: nearby peers or calm searching indicator
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            // Calm empty state
            ColumnLayout {
                anchors.centerIn: parent
                spacing: Theme.spaceMd
                visible: app.peers.count === 0

                Item {
                    Layout.alignment: Qt.AlignHCenter
                    Layout.preferredWidth: Theme.peerAvatarSize
                    Layout.preferredHeight: Theme.peerAvatarSize

                    Rectangle {
                        id: pulseRing
                        anchors.centerIn: parent
                        width: Theme.peerAvatarSize
                        height: Theme.peerAvatarSize
                        radius: width / 2
                        color: Theme.accentSoft
                        SequentialAnimation on scale {
                            running: app.peers.count === 0
                            loops: Animation.Infinite
                            NumberAnimation { from: 0.7; to: 1.5; duration: Theme.animPulseMs; easing.type: Easing.OutCubic }
                            NumberAnimation { from: 1.5; to: 0.7; duration: 0 }
                        }
                        SequentialAnimation on opacity {
                            running: app.peers.count === 0
                            loops: Animation.Infinite
                            NumberAnimation { from: 0.85; to: 0.0; duration: Theme.animPulseMs; easing.type: Easing.OutCubic }
                        }
                    }

                    Rectangle {
                        anchors.centerIn: parent
                        width: 18
                        height: 18
                        radius: 9
                        color: Theme.accent
                    }
                }

                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: "Aynı ağdaki cihazlar aranıyor…"
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontMd
                    font.weight: Font.Medium
                }

                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: "Diğer bilgisayarda da EvBulut'u açın."
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontSm
                }
            }

            // Friendly peer cards
            ScrollView {
                anchors.fill: parent
                anchors.margins: Theme.spaceLg
                visible: app.peers.count > 0
                clip: true

                ColumnLayout {
                    width: parent.width
                    spacing: Theme.spaceMd

                    Label {
                        Layout.alignment: Qt.AlignHCenter
                        text: root.windowDragActive
                              ? "Göndermek için bir cihazın üzerine bırakın"
                              : "Dosya bırakın veya göndermek için cihaza tıklayın"
                        color: root.windowDragActive ? Theme.accent : Theme.textSecondary
                        font.pixelSize: Theme.fontSm
                        font.weight: root.windowDragActive ? Font.DemiBold : Font.Normal
                    }

                    Flow {
                        Layout.fillWidth: true
                        spacing: Theme.spaceMd

                        Repeater {
                            model: app.peers

                            delegate: Rectangle {
                                id: peerCard
                                required property string peerId
                                required property string name
                                required property string platform
                                required property int trustStatus

                                width: Theme.peerCardWidth
                                height: Theme.peerCardHeight
                                radius: Theme.radiusLg
                                color: cardDrop.containsDrag || cardMouse.containsMouse
                                       ? Theme.surfaceHover
                                       : Theme.surface
                                border.width: cardDrop.containsDrag ? 2 : (trustStatus === 2 ? 2 : 1)
                                border.color: cardDrop.containsDrag
                                              ? Theme.accent
                                              : (trustStatus === 2 ? Theme.danger : Theme.border)

                                Behavior on color { ColorAnimation { duration: Theme.animFastMs } }

                                ColumnLayout {
                                    anchors.fill: parent
                                    anchors.margins: Theme.spaceMd
                                    spacing: Theme.spaceSm

                                    Rectangle {
                                        Layout.alignment: Qt.AlignHCenter
                                        Layout.preferredWidth: Theme.peerAvatarSize
                                        Layout.preferredHeight: Theme.peerAvatarSize
                                        radius: Theme.peerAvatarSize / 2
                                        color: Theme.accentSoft

                                        Text {
                                            anchors.centerIn: parent
                                            text: peerCard.name.length > 0
                                                  ? peerCard.name.charAt(0).toUpperCase()
                                                  : "?"
                                            color: Theme.accent
                                            font.pixelSize: Theme.fontAvatar
                                            font.weight: Font.DemiBold
                                        }
                                    }

                                    Label {
                                        Layout.fillWidth: true
                                        text: peerCard.name
                                        color: Theme.textPrimary
                                        font.pixelSize: Theme.fontMd
                                        font.weight: Font.DemiBold
                                        horizontalAlignment: Text.AlignHCenter
                                        elide: Text.ElideRight
                                    }

                                    Label {
                                        Layout.alignment: Qt.AlignHCenter
                                        text: peerCard.trustStatus === 2
                                              ? "Kimlik değişti"
                                              : (peerCard.trustStatus === 1 ? "Güvenilir" : "")
                                        visible: peerCard.trustStatus !== 0
                                        color: peerCard.trustStatus === 2 ? Theme.danger : Theme.success
                                        font.pixelSize: Theme.fontXs
                                        font.weight: Font.Medium
                                    }
                                }

                                MouseArea {
                                    id: cardMouse
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: {
                                        root.pendingTargetPeerId = peerCard.peerId
                                        peerFileDialog.open()
                                    }
                                }

                                DropArea {
                                    id: cardDrop
                                    anchors.fill: parent
                                    onEntered: function(drag) {
                                        if (drag.hasUrls) {
                                            root.windowDragActive = true
                                        }
                                    }
                                    onDropped: function(drop) {
                                        root.windowDragActive = false
                                        if (drop.hasUrls) {
                                            app.sendUrlsToPeer(peerCard.peerId, drop.urls)
                                            drop.acceptProposedAction()
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Compact transfer strip (hidden when there are no active/recent transfers)
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(transferColumn.implicitHeight + Theme.spaceMd * 2,
                                             Theme.transferBarMaxHeight)
            visible: app.transfers.hasItems
            color: Theme.surface

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: Theme.border
            }

            Flickable {
                anchors.fill: parent
                anchors.margins: Theme.spaceMd
                contentHeight: transferColumn.implicitHeight
                clip: true

                ColumnLayout {
                    id: transferColumn
                    width: parent.width
                    spacing: Theme.spaceSm

                    Repeater {
                        model: app.transfers

                        delegate: Rectangle {
                            id: txRow
                            required property string transferId
                            required property string name
                            required property string detail
                            required property double ratio
                            required property bool canPause
                            required property bool canResume
                            required property bool canCancel
                            required property bool isCompleted
                            required property bool isFailed
                            required property bool isFinished
                            required property string direction

                            Layout.fillWidth: true
                            implicitHeight: txInner.implicitHeight + Theme.spaceMd
                            radius: Theme.radiusMd
                            color: Theme.background
                            border.width: 1
                            border.color: Theme.border

                            ColumnLayout {
                                id: txInner
                                anchors.fill: parent
                                anchors.margins: Theme.spaceSm
                                spacing: Theme.spaceXs

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: Theme.spaceSm

                                    Label {
                                        Layout.fillWidth: true
                                        text: txRow.name
                                        color: Theme.textPrimary
                                        font.pixelSize: Theme.fontSm
                                        font.weight: Font.Medium
                                        elide: Text.ElideMiddle
                                    }

                                    Button {
                                        visible: txRow.canPause
                                        text: "Duraklat"
                                        font.pixelSize: Theme.fontXs
                                        flat: true
                                        onClicked: app.pauseTransfer(txRow.transferId)
                                    }

                                    Button {
                                        visible: txRow.canResume
                                        text: "Devam"
                                        font.pixelSize: Theme.fontXs
                                        flat: true
                                        onClicked: app.resumeTransfer(txRow.transferId)
                                    }

                                    Button {
                                        visible: txRow.canCancel
                                        text: "İptal"
                                        font.pixelSize: Theme.fontXs
                                        flat: true
                                        onClicked: app.cancelTransfer(txRow.transferId)
                                    }

                                    Button {
                                        visible: txRow.isCompleted && txRow.direction === "receive"
                                        text: "Klasörü Aç"
                                        font.pixelSize: Theme.fontXs
                                        flat: true
                                        onClicked: app.openTargetDirectory()
                                    }

                                    Button {
                                        visible: txRow.isFinished
                                        text: "\u2715"
                                        font.pixelSize: Theme.fontXs
                                        flat: true
                                        onClicked: app.dismissTransfer(txRow.transferId)
                                    }
                                }

                                Rectangle {
                                    Layout.fillWidth: true
                                    Layout.preferredHeight: Theme.progressBarHeight
                                    radius: Theme.progressBarHeight / 2
                                    color: Theme.border

                                    Rectangle {
                                        anchors.left: parent.left
                                        anchors.top: parent.top
                                        anchors.bottom: parent.bottom
                                        radius: parent.radius
                                        width: parent.width * txRow.ratio
                                        color: txRow.isFailed
                                               ? Theme.danger
                                               : (txRow.isCompleted ? Theme.success : Theme.accent)
                                    }
                                }

                                Label {
                                    Layout.fillWidth: true
                                    text: txRow.detail
                                    color: txRow.isFailed ? Theme.danger : Theme.textSecondary
                                    font.pixelSize: Theme.fontXs
                                    elide: Text.ElideRight
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
