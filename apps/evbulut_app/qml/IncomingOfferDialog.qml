import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import EvBulutApp

Dialog {
    id: dlg
    modal: true
    padding: Theme.spaceLg
    width: Math.min(parent ? parent.width - Theme.spaceXl : Theme.modalMaxWidth, Theme.modalMaxWidth)
    closePolicy: Popup.NoAutoClose

    onOpened: trustBox.checked = false

    Overlay.modal: Rectangle {
        color: Theme.overlay
    }

    background: Rectangle {
        radius: Theme.radiusLg
        color: Theme.surface
        border.width: app.pendingOfferKeyChanged ? 2 : 1
        border.color: app.pendingOfferKeyChanged ? Theme.danger : Theme.border
    }

    contentItem: ColumnLayout {
        spacing: Theme.spaceMd

        Rectangle {
            Layout.fillWidth: true
            visible: app.pendingOfferKeyChanged
            implicitHeight: dangerText.implicitHeight + Theme.spaceMd
            radius: Theme.radiusSm
            color: Theme.dangerSoft

            Label {
                id: dangerText
                anchors.fill: parent
                anchors.margins: Theme.spaceSm
                text: "Dikkat: Bu cihazın kimliği değişti!\nCihazı yeni kurmadıysanız reddedin."
                color: Theme.danger
                font.pixelSize: Theme.fontSm
                font.weight: Font.DemiBold
                wrapMode: Text.Wrap
                horizontalAlignment: Text.AlignHCenter
            }
        }

        Label {
            Layout.fillWidth: true
            text: app.pendingOfferSenderName + " size dosya göndermek istiyor"
            color: Theme.textPrimary
            font.pixelSize: Theme.fontLg
            font.weight: Font.DemiBold
            wrapMode: Text.Wrap
            horizontalAlignment: Text.AlignHCenter
        }

        Label {
            Layout.fillWidth: true
            text: app.pendingOfferFileName + " · " + app.pendingOfferSizeText
            color: Theme.textSecondary
            font.pixelSize: Theme.fontSm
            elide: Text.ElideMiddle
            horizontalAlignment: Text.AlignHCenter
        }

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: codeCol.implicitHeight + Theme.spaceMd * 2
            radius: Theme.radiusMd
            color: Theme.background
            border.width: 1
            border.color: Theme.border

            ColumnLayout {
                id: codeCol
                anchors.centerIn: parent
                spacing: Theme.spaceXs

                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: app.pendingOfferCode
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontCode
                    font.weight: Font.Bold
                    font.family: "monospace"
                }

                Label {
                    Layout.alignment: Qt.AlignHCenter
                    text: "Diğer ekrandaki kodla aynı mı?"
                    color: Theme.textSecondary
                    font.pixelSize: Theme.fontXs
                }
            }
        }

        CheckBox {
            id: trustBox
            visible: !app.pendingOfferTrusted
            text: "Bu cihaza güven"
            font.pixelSize: Theme.fontSm
            contentItem: Text {
                text: trustBox.text
                color: Theme.textPrimary
                font.pixelSize: Theme.fontSm
                leftPadding: trustBox.indicator.width + trustBox.spacing
                verticalAlignment: Text.AlignVCenter
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.spaceSm

            Button {
                id: rejectBtn
                Layout.fillWidth: true
                text: "Reddet"
                background: Rectangle {
                    implicitHeight: Theme.iconButtonSize + Theme.spaceXs
                    radius: Theme.radiusSm
                    color: rejectBtn.hovered ? Theme.surfaceHover : Theme.background
                    border.width: 1
                    border.color: Theme.border
                }
                contentItem: Text {
                    text: rejectBtn.text
                    color: Theme.textPrimary
                    font.pixelSize: Theme.fontSm
                    font.weight: Font.Medium
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: app.rejectPendingOffer()
            }

            Button {
                id: acceptBtn
                Layout.fillWidth: true
                text: "Kabul Et"
                background: Rectangle {
                    implicitHeight: Theme.iconButtonSize + Theme.spaceXs
                    radius: Theme.radiusSm
                    color: app.pendingOfferKeyChanged
                           ? Theme.danger
                           : (acceptBtn.hovered ? Theme.accentHover : Theme.accent)
                }
                contentItem: Text {
                    text: acceptBtn.text
                    color: "#FFFFFF"
                    font.pixelSize: Theme.fontSm
                    font.weight: Font.DemiBold
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
                onClicked: app.acceptPendingOffer(trustBox.visible && trustBox.checked)
            }
        }
    }
}
