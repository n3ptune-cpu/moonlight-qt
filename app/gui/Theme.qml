pragma Singleton
import QtQuick

// Design tokens for the Moonlight UI.
//
// World: a darkened room lit by the screen. Near-black cool-tinted
// surfaces in visible steps, three grey text roles, and one violet
// accent reserved for interactive and active elements. All spacing
// sits on a 4px grid; radius values nest (control < card < dialog).

QtObject {
    // Spacing (4px grid)
    readonly property int s1: 4
    readonly property int s2: 8
    readonly property int s3: 12
    readonly property int s4: 16
    readonly property int s5: 20
    readonly property int s6: 24

    // Surfaces (depth comes from steps, not shadows)
    readonly property color bg: "#0F1115"
    readonly property color surface: "#161A20"
    readonly property color surfaceHigh: "#1E232B"
    readonly property color hairline: "#1AFFFFFF"

    // Text roles
    readonly property color textPrimary: "#E6E9F0"
    readonly property color textSecondary: "#9AA3B2"
    readonly property color textMuted: "#5F6672"

    // Accent (used sparingly: actions, active and focused states)
    readonly property color accent: "#9B8CFF"
    readonly property color accentDim: "#3A3654"

    // Status colors
    readonly property color statusOnline: "#7BC98B"
    readonly property color statusWarn: "#D9B36B"

    // Radius: square UI per user preference
    readonly property int radiusControl: 0
    readonly property int radiusCard: 0
    readonly property int radiusDialog: 0

    // Type scale (pt), weights 400/500 only
    readonly property real typeTitle: 16      // toolbar / page title
    readonly property real typeSection: 13    // settings card titles
    readonly property real typeBody: 12       // rows, controls
    readonly property real typeSecondary: 11  // hints, metadata
    readonly property real typeCardName: 14   // grid card labels
}
