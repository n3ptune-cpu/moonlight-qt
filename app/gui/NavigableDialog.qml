import QtQuick 2.0
import QtQuick.Controls 2.5
import QtQuick.Controls.Material 2.5

Dialog {
    modal: true
    anchors.centerIn: Overlay.overlay

    // Let the Material style draw the dialog surface (it knows how to
    // lay out the content and footer); we only override its colors.
    Material.background: Theme.surfaceHigh
    Material.elevation: 0
    Material.roundedScale: Material.NotRounded

    onClosed: {
        // We must force focus back to the last item. If we don't,
        // gamepad and keyboard navigation will break after a
        // dialog appears.
        stackView.forceActiveFocus()
    }
}
