import AppKit
import ServiceManagement
import SwiftUI

// Settings window. Every page is a grouped Form in the style of macOS
// System Settings (2026-11-03, after the owner called the first version
// crude): rounded cards, label left / control right, one short footer per
// card. Since 2026-11-26 the pages share one design language
// (SettingsDesign.swift; UI-DESIGN.md 设置, DESIGN.md §69.14): seven tabs
// in the see-through title bar, a status card at the top of each page,
// coloured icons by meaning.

struct SettingsView: View {
    @AppStorage("settingsTab") private var tab = "general"
    @AppStorage("splitSection") private var splitSection = "direct"
    var connectionPreview: [ConnectionRow]? = nil
    var splitPreview: SplitPagePreview? = nil

    var body: some View {
        let current = SettingsPages.all.firstIndex { $0.tag == SettingsPages.resolve(tab) } ?? 0
        VStack(spacing: 0) {
            SettingsTabBar(tab: $tab)
            Divider()
            SettingsPageContainer(selection: current, pages: SettingsPages.all.map { page in
                AnyView(content(for: page.tag)
                    .environment(\.dnsPickerVisible, SettingsPages.resolve(tab) == page.tag && splitPreview == nil && connectionPreview == nil)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .toggleStyle(.always)
                    // The tab row above already keeps the title bar clear.
                    .ignoresSafeArea(.container, edges: .top))
            })
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        // The tab row goes up into the see-through title bar.
        .ignoresSafeArea(.container, edges: .top)
        .frame(minWidth: SettingsWindow.minimumSize.width, maxWidth: .infinity,
               minHeight: SettingsWindow.minimumSize.height, maxHeight: .infinity)
        .onAppear(perform: openLegacyTab)
        .onChange(of: tab) { _ in openLegacyTab() }
    }

    @ViewBuilder private func content(for tag: String) -> some View {
        switch tag {
        case "credentials": CredentialsPage(preview: splitPreview != nil)
        case "connect": ConnectPage()
        case "split": SplitPage(preview: splitPreview, visible: SettingsPages.resolve(tab) == "split", section: $splitSection)
        case "egress": EgressProtectionPage()
        case "traffic": ConnectionsPage(preview: connectionPreview)
        case "diagnostics": DiagnosticsPage()
        default: GeneralPage()
        }
    }

    /// "proxy" opens 分流代理 inside 分流; "connections" is now 流量.
    private func openLegacyTab() {
        if tab == "proxy" { splitSection = "proxy" }
        let resolved = SettingsPages.resolve(tab)
        if resolved != tab { tab = resolved }
    }
}

/// AppKit displays only the selected page and keeps its view state while
/// the window is open, including unsaved edits when switching tabs.
private struct SettingsPageContainer: NSViewControllerRepresentable {
    let selection: Int
    let pages: [AnyView]

    func makeNSViewController(context: Context) -> NSTabViewController {
        let controller = NSTabViewController()
        controller.tabStyle = .unspecified
        controller.tabView.tabViewType = .noTabsNoBorder
        controller.transitionOptions = []
        for page in pages {
            controller.addChild(NSHostingController(rootView: page))
        }
        controller.selectedTabViewItemIndex = selection
        return controller
    }

    func updateNSViewController(_ controller: NSTabViewController, context: Context) {
        for (child, page) in zip(controller.children, pages) {
            (child as? NSHostingController<AnyView>)?.rootView = page
        }
        if controller.selectedTabViewItemIndex != selection {
            controller.selectedTabViewItemIndex = selection
        }
    }
}

/// A card footer: one or two short lines, secondary.
struct Footnote: View {
    var text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A question-mark button whose help shows the moment the pointer is on
/// it. `.help` is the system tooltip, which waits about a second
/// (user, 2026-11-05: show it immediately, §26.18). The popover sits
/// beside the icon, never under the pointer, so it cannot flicker by
/// stealing the hover. Clicking still runs `action`.
struct HoverHelp<Content: View>: View {
    var action: () -> Void
    @ViewBuilder var content: () -> Content
    @State private var showing = false

    var body: some View {
        Button {
            showing = false
            action()
        } label: {
            Image(systemName: "questionmark.circle")
        }
        .buttonStyle(.borderless)
        .onHover { showing = $0 }
        .popover(isPresented: $showing, arrowEdge: .trailing) {
            content()
                .padding(12)
                .fixedSize()
        }
    }
}
