import Combine
import Darwin
import SwiftUI

@main
enum AlwaysConnectEntry {
    static func main() {
        let arguments = CommandLine.arguments.dropFirst()
        if arguments.first == "ctl" { exit(ControlClient.run(Array(arguments.dropFirst()))) }
        AlwaysConnectApp.main()
    }
}

/// Menu-bar-only app (LSUIElement): no Dock icon.
/// The menu bar panel is the primary interface; the main window remains as
/// the second entry point for Settings and rule editing (per Apple HIG,
/// a menu bar extra must not be the sole route to a feature).
struct AlwaysConnectApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        // The real Settings window is AppKit-managed (SettingsWindow)
        // and opened from the menu bar panel.
        // An empty Settings scene is only the required placeholder:
        // unlike a WindowGroup, it opens no window at launch (a
        // WindowGroup put a blank 900x450 window on screen, measured
        // 2026-11-03).
        Settings {
            EmptyView()
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem?
    private var panelController: PanelController?
    private var cancellables = Set<AnyCancellable>()
    private var wizardWindow: NSWindow?
    private var controlServer: ControlServer?
    private var powerOffObserver: NSObjectProtocol?
    private var systemPoweringOff = false

    private static func removeLegacyUserScript(in directory: URL) {
        let path = directory.path
        let fd = open(path.hasSuffix("/") ? String(path.dropLast()) : path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return }
        defer { close(fd) }
        let name = "alwaysconnect-vpnc.sh"
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0,
              (info.st_mode & S_IFMT) == S_IFREG else { return }
        _ = unlinkat(fd, name, 0)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // One administrator AppleScript for the App, then gone (§32.16).
        if AdminScript.isChild { AdminScript.serveAndExit() }
        // The settings process (§32.15): only the Settings window, its
        // state mirrored from the menu-bar App that started it.
        if AppRole.isSettings {
            SettingsLink.shared.startSettingsSide { SettingsWindow.shared.show() }
            return
        }
        // One App at a time (§25.4, F13): a second copy would see the
        // first one's disconnect as a drop and fight over the relay
        // port. Hand over to the running one and leave WITHOUT the quit
        // path — that would disconnect the first copy's VPN.
        if let other = Self.otherRunningCopy() {
            other.activate(options: [])
            exit(0)
        }
        // Cache signing pin and bundled helper digest before the App could be
        // moved or renamed while running (DESIGN §140.5).
        HelperInstaller.warmLaunchCaches()
        if let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            Observability.start(at: support.appendingPathComponent("AlwaysConnect", isDirectory: true))
        }
        DispatchQueue.global(qos: .utility).async {
            let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            if let support {
                Self.removeLegacyUserScript(in: support.appendingPathComponent("AlwaysConnect", isDirectory: true))
            }
        }
        ControlServer.writeHandler = { action, args in
            await ActionDispatcher.perform(action, args: args, source: .cli)
        }
        ControlServer.snapshotExporter = { path in
            ActionDispatcher.exportSnapshot(path: path)
        }
        let control = ControlServer(snapshot: ControlStatus.snapshot, observe: ControlStatus.observe,
                                    runFallback: ControlStatus.runFallback,
                                    read: ControlStatus.perform)
        if control.start() { controlServer = control }
        panelController = PanelController(manager: HelperClient.shared)
        // On a notched display the space right of the notch is shared
        // with the frontmost app's overflowing menus; the newest status
        // item (leftmost) is the first one macOS hides — the "icon
        // vanishes when I switch displays" report (2026-11-03). Start
        // next to the system items on the right instead, unless the
        // user has already ⌘-dragged it somewhere (then keep that).
        let positionKey = "NSStatusItem Preferred Position AlwaysConnectStatusItem"
        if UserDefaults.standard.object(forKey: positionKey) == nil {
            UserDefaults.standard.set(230, forKey: positionKey)
        }
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem?.autosaveName = "AlwaysConnectStatusItem"
        // The icon is the App's only way in, so it always comes back on
        // launch. AppKit saves isVisible under the autosave name: the
        // quit path hides the icon at once (§23.8), that "hidden" was
        // saved, and the next launch showed no icon at all (2026-11-05).
        statusItem?.isVisible = true
        statusItem?.button?.target = self
        statusItem?.button?.action = #selector(togglePanel(_:))
        updateStatusIcon()
        HelperClient.shared.$state
            .combineLatest(HelperClient.shared.$networkHeld, HelperClient.shared.$onDemandPaused, HelperClient.shared.$gatewayTrustFailed)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] state, _, _, rejected in
                self?.updateStatusIcon()
                // Connecting leaves freed buffers behind (§45.5).
                if state == .connected && !rejected { MemoryRelief.soon(after: 10) }
            }
            .store(in: &cancellables)
        HelperClient.shared.$detail.map { _ in () }
            .merge(with: HelperClient.shared.$preparingEngine.map { _ in () },
                   HelperClient.shared.$loginProtectionNotice.map { _ in () },
                   HelperClient.shared.$networkVerdict.map { _ in () },
                   HelperClient.shared.$loginChallengePending.map { _ in () })
            .merge(with: HelperClient.shared.$awaitingCertificatePermission.map { _ in () },
                   HelperClient.shared.$helperUpdatePending.map { _ in () },
                   HelperClient.shared.$dropRetryCount.map { _ in () },
                   HelperClient.shared.$authRefused.map { _ in () },
                   HelperClient.shared.$rejectedLoginHeld.map { _ in () })
            .merge(with: HelperClient.shared.$pfConfirmed.map { _ in () })
            .receive(on: DispatchQueue.main)
            .sink { [weak self] in self?.updateStatusIcon() }
            .store(in: &cancellables)
        // Proxies running by themselves show on the icon too (§69.20).
        HelperClient.shared.$proxyOnlyRunning
            .removeDuplicates()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateStatusIcon() }
            .store(in: &cancellables)
        // Attach to the Helper first: a session it kept running while
        // the App was closed must show up even without auto-connect.
        HelperClient.shared.refreshStatus()
        Notifier.shared.requestAuthorization()
        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.systemPoweringOff = true
        }
        SettingsLink.shared.startAppSide()
        SettingsLink.shared.beforeShow = { [weak self] in self?.panelController?.closePanel() }
        ApprovalPrompt.shared.anchor = { [weak self] in self?.statusItem?.button }
        ApprovalPrompt.shared.openPanel = { [weak self] in self?.togglePanel(nil) }
        ApprovalPrompt.shared.isPanelOpen = { [weak self] in self?.panelController?.isShown ?? false }
        ApprovalPrompt.shared.start()
        HelperClient.shared.checkLastRelease()
        // Update check (DESIGN.md §三十三): no timer; at most once a day,
        // here and on panel open, after the launch's own work settled.
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            UpdateChecker.shared.checkIfDue()
        }
        // Site lists (§66.30): at once, so a fresh install has them as soon
        // as the network lets it out (user, 2026-11-25: "可以先下载").
        GeoUpdater.shared.checkIfDue()
        // Auto-connect on launch when credentials are stored — after
        // updating a background service older than this App (one
        // password prompt, §30.5), so the update never lands on a live
        // session.
        // Servers saved in the Mac's Cisco join the list, changes there
        // are followed (DESIGN.md §三十八): read-only, once per launch.
        ProfileStore.syncWithCisco()
        let profile = ProfileStore.loadProfile()
        HelperClient.shared.updateHelperAtLaunch(thenConnect: profile.autoConnectOnLaunch)
        // Global hotkey (General page): toggles the connection.
        HotkeyManager.shared.onHotkey = {
            guard !SettingsLink.shared.settingsInFront else { return }
            if HelperClient.shared.switchIsOn {
                ActionDispatcher.ui("disconnect")
            } else {
                ActionDispatcher.ui("connect")
            }
        }
        HotkeyManager.shared.apply(ProfileStore.loadAppSettings())
        // First run: no username stored and wizard not yet completed -> show the wizard.
        if WizardLogic.shouldShowWizard(username: ProfileStore.loadUsername(),
                                        wizardCompleted: ProfileStore.loadAppSettings().isWizardCompleted) {
            showWizard()
        }
    }

    /// Another running AlwaysConnect (same bundle id, another pid).
    static func otherRunningCopy() -> NSRunningApplication? {
        guard let id = Bundle.main.bundleIdentifier else { return nil }
        let me = ProcessInfo.processInfo.processIdentifier
        return NSRunningApplication.runningApplications(withBundleIdentifier: id)
            .first { $0.processIdentifier != me && !$0.isTerminated }
    }

    @objc private func togglePanel(_ sender: Any?) {
        guard let button = statusItem?.button else { return }
        panelController?.toggle(relativeTo: button, byIcon: sender != nil)
    }

    private func showWizard() {
        let view = WizardView(onDone: { [weak self] in
            self?.wizardWindow?.close()
        })
        let size = WizardView.windowSize
        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false)
        window.isReleasedWhenClosed = false
        window.title = "欢迎使用 AlwaysConnect"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        let controller = NSHostingController(rootView: view)
        controller.sizingOptions = []
        window.contentViewController = controller
        window.setContentSize(size)
        window.center()
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
        wizardWindow = window
        // Closed = gone (§32.1): the wizard is shown once, its pages
        // need not stay for the rest of the run.
        var token: NSObjectProtocol?
        token = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification, object: window, queue: .main) { [weak self] _ in
            token.map(NotificationCenter.default.removeObserver)
            DispatchQueue.main.async {
                window.contentViewController = nil
                if self?.wizardWindow === window { self?.wizardWindow = nil }
            }
        }
    }

    /// Opening the App again (Finder, Spotlight, Launchpad) while it
    /// runs shows the Settings window: with a crowded menu bar (notch,
    /// many icons, the other display active) macOS may hide our status
    /// icon, and this keeps every function reachable anyway.
    ///
    /// Not right after launch, though (DESIGN.md §21.20): several
    /// `open` calls landing together (a script, a login item plus a
    /// click, an impatient double launch) start the App once and send
    /// every later one as a reopen event, which put the Settings
    /// window on screen at launch (measured 2026-11-04: three `open`
    /// within 90 ms -> one launch + two reopens). A reopen within the
    /// first few seconds is part of that same launch, not a request.
    private let launchedAt = Date()
    static let reopenGraceSeconds: TimeInterval = 5

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if AppRole.isSettings {
            SettingsWindow.shared.show()
            return false
        }
        if Date().timeIntervalSince(launchedAt) < Self.reopenGraceSeconds {
            return false
        }
        SettingsLink.shared.reopen()
        return false
    }

    /// Every quit path (panel button, ⌘Q in Settings, logout) ends the
    /// VPN and restores the direct network first (DESIGN.md §21.5). A
    /// Helper that does not answer cannot hold the quit hostage: after
    /// 15 s the App quits anyway.
    private var quitPhase: QuitRecovery.Phase = .idle

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // ⌘Q in the settings process closes Settings only; the VPN is the
        // menu-bar App's (§32.15).
        if AppRole.isSettings { return .terminateNow }
        // Capture shutdown/logout AppleEvent reason synchronously before
        // the AppleEvent stack unwinds.
        let isSystemQuit = systemPoweringOff || QuitRecovery.isSystemLogoutOrShutdown()
        let decision = QuitRecovery.shouldTerminateDecision(phase: &quitPhase, systemQuit: isSystemQuit && quitPhase != .idle)
        guard decision == .terminateLater else { return decision }
        Observability.record(.disconnected, .quit)
        // Answer the click at once (DESIGN.md §23.8): the icon and any
        // window go now; the VPN wind-down below can take a while in the
        // middle of a login waiting for the phone.
        statusItem?.isVisible = false
        NSApp.windows.forEach { $0.orderOut(nil) }
        var replied = false
        let reply = { [weak self] in
            guard !replied else { return }
            replied = true
            self?.quitPhase = .exiting
            Observability.flush()
            // Nothing of ours outlives the App (DESIGN.md §23.11): a
            // command the 15 s cap cut short, an openssl or ping still
            // running.
            DispatchQueue.global(qos: .userInitiated).async {
                Self.cleanUpBeforeExit()
                // From the run loop, not the main queue (§37): the
                // reply must land even if terminate was called from
                // inside a main-queue block.
                AppQuit.onRunLoop {
                    NSApp.reply(toApplicationShouldTerminate: true)
                }
            }
        }
        let suppressRecoveryPrompt = isSystemQuit
            || QuitRecovery.consumeNonInteractiveQuit()
            || UpdateChecker.shared.installing
        // The 15 s cap is a run-loop timer in every mode, not a main-queue
        // block: it fires even when the quit was started from inside one
        // and the main queue is stalled (§37).
        let cap = Timer(timeInterval: 15, repeats: false) { _ in reply() }
        RunLoop.main.add(cap, forMode: .common)
        QuitRecovery.shutdown { [weak self] released in
            guard let self else { reply(); return }
            if released || suppressRecoveryPrompt || self.systemPoweringOff || UpdateChecker.shared.installing {
                cap.invalidate()
                reply()
                return
            }
            // The service did not answer while the network was held: do not
            // quit silently and strand the Mac offline (DESIGN §140.1).
            // Keep quitPhase = .awaitingForcedRecovery across the alert and
            // admin password dialog so duplicate ⌘Q cannot re-enter (§153.3).
            cap.invalidate()
            self.statusItem?.isVisible = true
            self.quitPhase = .awaitingForcedRecovery
            AppQuit.onRunLoop { [weak self] in
                guard let self else { return }
                QuitRecovery.offerForcedRecovery(
                    thenExit: reply,
                    onRestoreSucceeded: { [weak self] in
                        self?.quitPhase = .exiting
                        self?.statusItem?.isVisible = false
                    },
                    onCancel: { [weak self] in
                        self?.quitPhase = .idle
                        AppQuit.onRunLoop { NSApp.reply(toApplicationShouldTerminate: false) }
                    }
                )
            }
        }
        return .terminateLater
    }

    private static func cleanUpBeforeExit() {
        let killed = ProcessSweep.terminateDescendants(grace: 2)
        if !killed.isEmpty {
            NSLog("AlwaysConnect: quit force-ended %d child process(es)", killed.count)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        controlServer?.stop()
        // The VPN was already ended in applicationShouldTerminate.
        // A crash never gets here: then the Helper keeps whatever kill
        // switch was in force (fail closed), and reopening the App
        // shows it with the restore button.
    }

    /// Color + shape double encoding (UI-DESIGN.md §一.2/§三): green
    /// solid = connected, yellow triangle = connecting/authenticating/
    /// awaiting approval, red hollow = disconnected with kill switch
    /// on (reconnecting, or disconnected with the network still held),
    /// gray ring = manual disconnect.
    private func updateStatusIcon() {
        guard let button = statusItem?.button else { return }
        // Globe + state badge (GlobeIcon); drawn with label
        // colours, so it follows the light/dark menu bar by itself.
        StatusLook.updateMenuButton(button, client: HelperClient.shared)
    }

}
