pragma Singleton
import QtQuick

QtObject {
    // Always follows the operating system light/dark color scheme.
    readonly property bool isDark: Qt.styleHints.colorScheme === Qt.ColorScheme.Dark

    // Window & layout tokens
    readonly property int windowWidth: 680
    readonly property int windowHeight: 520
    readonly property int windowMinWidth: 500
    readonly property int windowMinHeight: 380
    readonly property int headerHeight: 56
    readonly property int peerCardWidth: 164
    readonly property int peerCardHeight: 148
    readonly property int peerAvatarSize: 56
    readonly property int modalMaxWidth: 420
    readonly property int iconButtonSize: 36
    readonly property int transferBarMaxHeight: 180
    readonly property int progressBarHeight: 6

    // Spacing tokens
    readonly property int spaceXs: 4
    readonly property int spaceSm: 8
    readonly property int spaceMd: 16
    readonly property int spaceLg: 24
    readonly property int spaceXl: 32

    // Radius tokens
    readonly property int radiusSm: 8
    readonly property int radiusMd: 14
    readonly property int radiusLg: 20

    // Typography tokens
    readonly property int fontXs: 11
    readonly property int fontSm: 13
    readonly property int fontMd: 15
    readonly property int fontLg: 18
    readonly property int fontCode: 32
    readonly property int fontAvatar: 22

    // Animation tokens
    readonly property int animFastMs: 140
    readonly property int animPulseMs: 1800

    // Color palette (system dark / system light)
    readonly property color background: isDark ? "#111317" : "#F5F7FA"
    readonly property color surface: isDark ? "#1B1F27" : "#FFFFFF"
    readonly property color surfaceHover: isDark ? "#232833" : "#F0F4F9"
    readonly property color border: isDark ? "#2D3340" : "#E1E6EE"
    readonly property color textPrimary: isDark ? "#F2F4F8" : "#181C24"
    readonly property color textSecondary: isDark ? "#9AA3B2" : "#5F6B7E"
    readonly property color accent: isDark ? "#4D9BFF" : "#0E7AFE"
    readonly property color accentHover: isDark ? "#66AAFF" : "#0064DF"
    readonly property color accentSoft: isDark ? "#1E314A" : "#E8F2FF"
    readonly property color success: isDark ? "#4ADE80" : "#16A34A"
    readonly property color danger: isDark ? "#F87171" : "#DC2626"
    readonly property color dangerSoft: isDark ? "#3B1D20" : "#FEECEC"
    readonly property color overlay: isDark ? "#99000000" : "#66181C24"
    readonly property color dropTint: isDark ? "#CC142235" : "#E6F0F7FF"
}
