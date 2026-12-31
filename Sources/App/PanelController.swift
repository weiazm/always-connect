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

/// Which click on the menu-bar icon an action belongs to (DESIGN §180).
///
/// One click there reaches the App twice from macOS 27 on: the outside monitor
/// hears the press with the time it happened, and the icon gets a copy made
/// later, stamped when it was made: 7–30 ms after the press, a second after it
/// when the App was busy. Either may come first. So the icon's own time never
/// says whether a click is new; it is new only when another real press was heard
/// since the one that closed the panel.
struct IconClicks {
    enum Verdict { case open, drop, wait }
    private struct Closing {
        var press: TimeInterval
        /// The press itself was heard. Until then `press` is when the focus went.
        var heard: Bool
        var inMenuBar: Bool
        var at: TimeInterval
    }
    private var openedAt = -TimeInterval.infinity
    private var closing: Closing?
    private var later: [TimeInterval] = []
    private var icon: (time: TimeInterval, copy: Bool)?

    mutating func opened(at now: TimeInterval) { self = IconClicks(); openedAt = now }
    /// Closed by the icon itself, or long enough ago.
    mutating func settle() { closing = nil; later = []; icon = nil }
    mutating func iconPressed(_ time: TimeInterval, copy: Bool) { icon = (time, copy) }
    mutating func focusLost(at time: TimeInterval, now: TimeInterval) {
        closing = Closing(press: time, heard: false, inMenuBar: false, at: now)
        later = []
    }

    /// A press outside the App's windows; true when it closes the open panel.
    mutating func pressed(_ time: TimeInterval, inMenuBar: Bool, shown: Bool, now: TimeInterval) -> Bool {
        if shown {
            // The very press that opened the panel can be heard after it.
            guard time > openedAt else { return false }
            closing = Closing(press: time, heard: true, inMenuBar: inMenuBar, at: now)
            later = []
            return true
        }
        guard let known = closing else { return false }
        if time > known.press {
            later.append(time)
        } else if !known.heard {
            closing = Closing(press: time, heard: true, inMenuBar: inMenuBar, at: known.at)
        }
        return false
    }

    /// The icon's action with the panel closed. `last`: nothing more to wait for.
    mutating func action(now: TimeInterval, last: Bool = false) -> Verdict {
        let verdict = judge(now: now, last: last)
        if verdict != .wait { settle() }
        return verdict
    }

    private func judge(now: TimeInterval, last: Bool) -> Verdict {
        guard let closing else { return .open }
        // VoiceOver or the keyboard: no press on the icon.
        guard let icon else { return now - closing.at < 0.3 ? .drop : .open }
        // The press itself, as before macOS 27.
        guard icon.copy else { return icon.time > closing.press ? .open : .drop }
        if later.contains(where: { $0 <= icon.time }) { return .open }
        if closing.heard {
            if !closing.inMenuBar { return .open }
            if !later.isEmpty { return .drop }  // presses come in order: its own was heard before
        }
        // The closing click, or a new one whose real press is still to be heard.
        return last ? (closing.heard ? .drop : .open) : .wait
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
    private var iconEvents: Any?
    /// Times since boot.
    private var clicks = IconClicks()
    private var waiting: (() -> Void)?
    private var closes = 0
    /// Test seams.
    var uptime: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    var after: (TimeInterval, @escaping () -> Void) -> Void = { delay, work in
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }
    private let manager: HelperClient

    init(manager: HelperClient) {
        self.manager = manager
    }

    var isShown: Bool { panel?.isVisible ?? false }

    /// `byIcon`: false when something else asks, such as the bubble.
    func toggle(relativeTo button: NSStatusBarButton, byIcon: Bool = true) {
        waiting = nil
        if isShown {
            clicks.settle()
            closePanel()
            return
        }
        guard byIcon else { return show(button) }
        decide(button, clicks.action(now: uptime()))
    }

    private func decide(_ button: NSStatusBarButton, _ verdict: IconClicks.Verdict) {
        waiting = nil
        switch verdict {
        case .open: show(button)
        case .drop: break
        case .wait:
            waiting = { [weak self, weak button] in
                guard let self, let button else { return }
                self.decide(button, self.clicks.action(now: self.uptime()))
            }
            whenIdle(after: 0.2) { [weak self, weak button] in
                guard let self, let button, self.waiting != nil, !self.isShown else { return }
                self.decide(button, self.clicks.action(now: self.uptime(), last: true))
            }
        }
    }

    /// A timer can run before the events a busy App has not read yet: one that
    /// comes late waits once more.
    private func whenIdle(after delay: TimeInterval, tries: Int = 4, _ work: @escaping () -> Void) {
        let due = uptime() + delay
        after(delay) { [weak self] in
            guard let self else { return }
            let late = self.uptime() > due + max(0.1, delay / 5)
            if late && tries > 1 { self.whenIdle(after: delay, tries: tries - 1, work) } else { work() }
        }
    }

    private func show(_ button: NSStatusBarButton) {
        clicks.opened(at: uptime())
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
        if outsideClicks == nil {
            outsideClicks = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] event in
                self?.pressedOutside(event.timestamp, inMenuBar: Self.inMenuBar(event.locationInWindow))
            }
        }
        if iconEvents == nil {
            iconEvents = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
                if let self, event.window !== self.panel { self.pressedIcon(event.timestamp, copy: event.eventNumber == 0) }
                return event
            }
        }
    }

    /// Any screen's: with several, the icon's own frame may be on another one.
    private static func inMenuBar(_ point: NSPoint) -> Bool {
        NSScreen.screens.contains { screen in
            screen.frame.insetBy(dx: -1, dy: -1).contains(point)
                && point.y >= min(screen.visibleFrame.maxY, screen.frame.maxY - 24)
        }
    }

    func pressedIcon(_ time: TimeInterval, copy: Bool) { clicks.iconPressed(time, copy: copy) }

    func pressedOutside(_ time: TimeInterval, inMenuBar: Bool) {
        if clicks.pressed(time, inMenuBar: inMenuBar, shown: isShown, now: uptime()) {
            closePanel()
        } else {
            waiting?()
        }
    }

    func focusLost(at time: TimeInterval) {
        guard isShown else { return }
        clicks.focusLost(at: time, now: uptime())
        closePanel()
    }

    /// Presses are heard for a little longer than the panel is open: the one that
    /// took its focus, and a new click right after it, come later than the close.
    private func forgetClicksLater() {
        let close = closes
        whenIdle(after: 3) { [weak self] in
            guard let self, !self.isShown, self.closes == close else { return }
            if NSEvent.pressedMouseButtons & 1 != 0 { return self.forgetClicksLater() }
            self.clicks.settle()
            self.stopHearingPresses()
        }
    }

    private func stopHearingPresses() {
        if let outsideClicks { NSEvent.removeMonitor(outsideClicks) }
        outsideClicks = nil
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
            self.focusLost(at: lost)
        }
    }

    /// Closed = gone (DESIGN.md §32.1): its SwiftUI tree, timers and
    /// polls go with it; the next open builds a fresh one.
    func windowWillClose(_ notification: Notification) {
        guard let closing = notification.object as? MenuPanel, closing === panel else { return }
        closes += 1
        forgetClicksLater()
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
