import SwiftUI

/// The menu-bar panel's window (DESIGN.md §32.16): a borderless panel
/// with the popover material under the icon, not an NSPopover. Measured
/// with the same SwiftUI content: an NSPopover costs ~130 MB of graphics
/// memory for as long as it shows (animated or not), this ~7 MB.
final class MenuPanel: NSPanel {
    init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 340, height: 200),
                   styleMask: [.borderless], backing: .buffered, defer: true)
        isFloatingPanel = true
        level = .statusBar
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        backgroundColor = .clear
        isOpaque = false
        hasShadow = true
        isReleasedWhenClosed = false
        hidesOnDeactivate = false
        animationBehavior = .utilityWindow
    }

    // Key, so native controls draw active (an inactive window draws them
    // grey, which read as "off", §21.14).
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    override func cancelOperation(_ sender: Any?) { close() }
}

/// Tells the panel when its SwiftUI content wants another size (a
/// confirm row appeared), so the window follows with its top fixed.
/// Also tracks when the pointer rests over the bottom toolbar band so
/// async card/banner/error growth does not move the buttons under the cursor
/// (DESIGN §152.3; zero timers).
final class PanelHostingView<Content: View>: NSHostingView<Content> {
    var onResize: (() -> Void)?
    var onToolbarHoverExit: (() -> Void)?
    /// Test seam: overrides `window.mouseLocationOutsideOfEventStream` when set.
    var mouseLocationOverride: (() -> NSPoint?)?
    private var pending = false
    private var toolbarTracking: NSTrackingArea?
    private(set) var pointerInToolbar = false

    override func invalidateIntrinsicContentSize() {
        super.invalidateIntrinsicContentSize()
        guard !pending else { return }
        pending = true
        DispatchQueue.main.async { [weak self] in
            self?.pending = false
            self?.onResize?()
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        updateTrackingAreas()
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        let wasInside = pointerInToolbar
        if let toolbarTracking { removeTrackingArea(toolbarTracking) }
        toolbarTracking = nil
        guard bounds.width > 0, bounds.height > 0 else {
            pointerInToolbar = false
            if wasInside { onToolbarHoverExit?() }
            return
        }
        let rect = PanelController.toolbarTrackingRect(in: bounds, isFlipped: isFlipped)
        let windowPoint = mouseLocationOverride?() ?? window?.mouseLocationOutsideOfEventStream
        let inside = windowPoint.map { rect.contains(convert($0, from: nil)) } ?? false
        pointerInToolbar = inside
        var options: NSTrackingArea.Options = [.mouseEnteredAndExited, .activeAlways]
        if inside { options.insert(.assumeInside) }
        let area = NSTrackingArea(rect: rect, options: options, owner: self, userInfo: nil)
        addTrackingArea(area)
        toolbarTracking = area
        if wasInside && !inside {
            onToolbarHoverExit?()
        }
    }

    override func mouseEntered(with event: NSEvent) {
        super.mouseEntered(with: event)
        guard event.trackingArea === toolbarTracking else { return }
        pointerInToolbar = true
    }

    override func mouseExited(with event: NSEvent) {
        super.mouseExited(with: event)
        guard event.trackingArea === toolbarTracking else { return }
        pointerInToolbar = false
        onToolbarHoverExit?()
    }
}

class PanelController: NSObject, NSWindowDelegate {
    /// Height from the bottom edge of the panel covering the toolbar buttons
    /// and bottom padding (16 pt padding + ~28 pt button row + 12 pt spacing).
    static let toolbarBandHeight: CGFloat = 56

    private var panel: MenuPanel?
    private weak var hostView: PanelHostingView<PanelView>?
    private weak var anchor: NSStatusBarButton?
    private var outsideClicks: Any?
    private var placed = false
    private var deferredResize = false
    private var confirmationActive = false
    /// Times since boot. A press on the icon counts as outside and closes the
    /// panel first; the icon's own action follows when that same press is
    /// released, and opened it again (§132). Any later press is a click of its
    /// own (§164): told apart by the icon's own events. The system's "last
    /// press" lags seconds behind and took new clicks for the old one.
    private var openedAt = -TimeInterval.infinity
    private var closingPress = -TimeInterval.infinity
    private var iconClicks: Any?
    /// The last press on the icon, from its event. Set by the tests too.
    var iconPress = -TimeInterval.infinity
    /// Test seam.
    var uptime: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    private let manager: HelperClient

    init(manager: HelperClient) {
        self.manager = manager
    }

    var isShown: Bool { panel?.isVisible ?? false }

    /// Whether the icon's action belongs to the click that just closed the
    /// panel: that press began before the panel closed, however long it is held.
    /// With no press seen since it opened (VoiceOver, keyboard), only an action
    /// right after the close counts as the same.
    static func isRestOfClosingClick(iconPress: TimeInterval, openedAt: TimeInterval,
                                     closingPress: TimeInterval, now: TimeInterval) -> Bool {
        iconPress > openedAt ? iconPress < closingPress + 0.05 : now - closingPress < 0.3
    }

    func toggle(relativeTo button: NSStatusBarButton) {
        if isShown {
            closePanel()
            return
        }
        let press = closingPress
        closingPress = -.infinity
        if Self.isRestOfClosingClick(iconPress: iconPress, openedAt: openedAt, closingPress: press, now: uptime()) { return }
        openedAt = uptime()
        open(relativeTo: button)
    }

    func closePanel() { panel?.close() }

    func open(relativeTo button: NSStatusBarButton) {
        ApprovalPrompt.shared.panelOpened()
        // Fresh profile on every open: Settings may have changed it
        // since launch, and the panel must not show stale values.
        // Re-attach too: re-registers for pushes after a Helper
        // restart and corrects availability.
        manager.refreshStatus()
        UpdateChecker.shared.checkOnPanelOpen()
        GeoUpdater.shared.checkIfDue()
        let view = PanelView(
            manager: manager,
            profile: ProfileStore.loadProfile(),
            onStart: { [weak self] in self?.startTapped() },
            onStop: { ActionDispatcher.ui("disconnect") },
            onOpenSettings: { [weak self] tab in
                self?.closePanel()
                SettingsWindow.shared.show(tab: tab)
            },
            onClose: { [weak self] in self?.panel?.close() },
            onConfirmationChange: { [weak self] active in self?.setConfirmationActive(active) }
        )
        let panel = MenuPanel()
        let effect = NSVisualEffectView()
        effect.material = .popover
        effect.state = .active
        effect.blendingMode = .behindWindow
        effect.wantsLayer = true
        effect.layer?.cornerRadius = 12
        effect.layer?.masksToBounds = true
        let host = PanelHostingView(rootView: view)
        host.sizingOptions = .intrinsicContentSize
        host.onResize = { [weak self, weak host] in
            guard let self, let host, let panel = self.panel else { return }
            let hovering = host.pointerInToolbar || Self.toolbarFrame(in: panel.frame).contains(NSEvent.mouseLocation)
            self.place(panel, size: host.fittingSize, pointerOverToolbar: hovering)
        }
        host.onToolbarHoverExit = { [weak self, weak host] in
            guard let self, let host, let panel = self.panel, self.deferredResize, !self.confirmationActive else { return }
            self.deferredResize = false
            self.place(panel, size: host.fittingSize, pointerOverToolbar: false)
        }
        // A window kept inside the screen wins over the content's height.
        host.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(100), for: .vertical)
        host.translatesAutoresizingMaskIntoConstraints = false
        effect.addSubview(host)
        NSLayoutConstraint.activate([
            host.leadingAnchor.constraint(equalTo: effect.leadingAnchor),
            host.trailingAnchor.constraint(equalTo: effect.trailingAnchor),
            host.topAnchor.constraint(equalTo: effect.topAnchor),
            host.bottomAnchor.constraint(equalTo: effect.bottomAnchor),
        ])
        panel.contentView = effect
        panel.delegate = self
        self.panel = panel
        hostView = host
        anchor = button
        placed = false
        deferredResize = false
        confirmationActive = false
        effect.layoutSubtreeIfNeeded()
        place(panel, size: host.fittingSize, pointerOverToolbar: false)
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        // A click anywhere else closes it, as a popover's would.
        outsideClicks = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] event in
            self?.closeFromOutside(press: event.timestamp)
        }
        if iconClicks == nil {
            iconClicks = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
                if let self, event.window !== self.panel { self.iconPress = event.timestamp }
                return event
            }
        }
    }

    func closeFromOutside(press: TimeInterval) {
        guard isShown else { return }
        closingPress = press
        closePanel()
    }

    private func setConfirmationActive(_ active: Bool) {
        let wasActive = confirmationActive
        confirmationActive = active
        guard wasActive && !active else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self, let host = self.hostView, let panel = self.panel, !self.confirmationActive else { return }
            let hovering = host.pointerInToolbar || Self.toolbarFrame(in: panel.frame).contains(NSEvent.mouseLocation)
            if hovering {
                self.deferredResize = true
                return
            }
            self.deferredResize = false
            self.place(panel, size: host.fittingSize, pointerOverToolbar: false)
        }
    }

    private func place(_ panel: NSPanel, size: NSSize, pointerOverToolbar: Bool? = nil) {
        guard let button = anchor, let window = button.window else { return }
        let icon = window.convertToScreen(button.convert(button.bounds, to: nil))
        let bounds = (window.screen ?? NSScreen.main)?.visibleFrame ?? icon
        let hovering = placed && (pointerOverToolbar ?? Self.toolbarFrame(in: panel.frame).contains(NSEvent.mouseLocation))
        if placed && (confirmationActive || hovering) {
            deferredResize = true
            return
        }
        deferredResize = false
        let next = Self.nextFrame(size: size, current: panel.frame, placed: placed,
                                  under: icon, in: bounds, pointerOverToolbar: false,
                                  confirmationActive: false)
        placed = true
        if let next { panel.setFrame(next, display: true) }
    }

    /// Screen-space rectangle of the bottom toolbar band (bottom-left origin).
    static func toolbarFrame(in panelFrame: NSRect) -> NSRect {
        NSRect(x: panelFrame.minX,
               y: panelFrame.minY,
               width: panelFrame.width,
               height: min(toolbarBandHeight, panelFrame.height))
    }

    /// View-space rectangle of the bottom toolbar band for `NSTrackingArea`.
    static func toolbarTrackingRect(in bounds: NSRect, isFlipped: Bool) -> NSRect {
        let band = min(toolbarBandHeight, bounds.height)
        return isFlipped
            ? NSRect(x: 0, y: bounds.height - band, width: bounds.width, height: band)
            : NSRect(x: 0, y: 0, width: bounds.width, height: band)
    }

    /// Computes the next window frame, or nil when unchanged or deferred while
    /// the pointer rests on the bottom toolbar or an inline confirmation is visible (§152.3).
    static func nextFrame(size: NSSize, current: NSRect, placed: Bool,
                          under icon: NSRect, in bounds: NSRect,
                          pointerOverToolbar: Bool,
                          confirmationActive: Bool = false) -> NSRect? {
        if placed && (pointerOverToolbar || confirmationActive) { return nil }
        let frame = Self.frame(size: size, under: icon, in: bounds)
        guard abs(frame.minX - current.minX) > 0.5 || abs(frame.minY - current.minY) > 0.5
                || abs(frame.width - current.width) > 0.5 || abs(frame.height - current.height) > 0.5 else {
            return nil
        }
        return frame
    }

    /// Under the menu-bar icon, top edge fixed (the panel grows and shrinks
    /// downwards as rows appear) and never past the screen: what does not fit
    /// scrolls inside.
    static func frame(size: NSSize, under icon: NSRect, in bounds: NSRect) -> NSRect {
        let x = min(max(icon.midX - size.width / 2, bounds.minX + 6), bounds.maxX - size.width - 6)
        let top = min(icon.minY - 4, bounds.maxY)
        let height = min(size.height, top - bounds.minY - 6)
        return NSRect(x: x.rounded(), y: (top - height).rounded(), width: size.width, height: height)
    }

    func windowDidResignKey(_ notification: Notification) {
        // A menu or sheet of the panel itself takes key briefly; anything
        // else (another app, the desktop) closes it.
        let lost = uptime()
        DispatchQueue.main.async { [weak self] in
            guard let self, let panel = self.panel, panel.isVisible, !panel.isKeyWindow else { return }
            if NSApp.keyWindow == nil || NSApp.keyWindow?.parent === panel { return }
            self.closeFromOutside(press: lost)
        }
    }

    /// Closed = gone (DESIGN.md §32.1): its SwiftUI tree, timers and
    /// polls go with it; the next open builds a fresh one.
    func windowWillClose(_ notification: Notification) {
        guard let closing = notification.object as? MenuPanel, closing === panel else { return }
        if let outsideClicks { NSEvent.removeMonitor(outsideClicks) }
        outsideClicks = nil
        placed = false
        deferredResize = false
        confirmationActive = false
        hostView = nil
        closing.delegate = nil
        DispatchQueue.main.async { [weak self] in
            closing.contentView = nil
            if self?.panel === closing { self?.panel = nil }
            ApprovalPrompt.shared.panelClosed()
            MemoryRelief.soon()  // what the panel used goes back (§45.5)
        }
    }

    private func startTapped() {
        // Credentials come from the Keychain; without them the panel
        // switch is disabled, so this guard is a second line only.
        ActionDispatcher.ui("connect")
    }
}
