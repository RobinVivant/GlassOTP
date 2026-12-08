import AppKit
import GlassOTPCore
import SwiftUI

@main
struct GlassOTPMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        Settings {
            EmptyView()
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let vault = MacVaultViewModel()
    let panelController = QuickAccessPanelController()
    private var statusItem: NSStatusItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        setupStatusItem()
        setupHotKeyCallbacks()
        startMenuBarObservation()
        vault.agentAccess.start()
    }

    func applicationWillTerminate(_ notification: Notification) {
        vault.hotKeyManager.unregisterAll()
        vault.agentAccess.shutdown()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            vault.handleIncomingURL(url)
        }
    }

    private func setupStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = item.button {
            let image = NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "GlassOTP")
            image?.isTemplate = true
            button.image = image
            button.imagePosition = .imageLeading
            button.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
            button.target = self
            button.action = #selector(toggleFromStatusItem(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        statusItem = item
    }

    private func setupHotKeyCallbacks() {
        vault.hotKeyManager.onQuickPicker = { [weak self] in
            guard let self else { return }
            self.panelController.toggle(anchor: .centerUpperThird, vault: self.vault)
        }
        vault.hotKeyManager.onAccountHotKey = { [weak self] accountID in
            self?.vault.handleAccountHotKey(accountID)
        }
    }

    private func startMenuBarObservation() {
        withObservationTracking {
            updateStatusItemAppearance()
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                self?.startMenuBarObservation()
            }
        }
    }

    private func updateStatusItemAppearance() {
        guard let button = statusItem?.button else { return }
        if let pinnedID = vault.menuBarAccountID,
           let account = vault.accounts.first(where: { $0.id == pinnedID }) {
            if !account.isSupportedAlgorithm {
                button.title = " Unsupported"
            } else if account.type == .totp {
                let snapshot = OTPGenerator.snapshot(for: account, at: vault.clock.now, includeNextCode: false)
                let remaining = max(0, Int(ceil(snapshot.remainingSeconds)))
                button.title = " \(snapshot.formattedCode) • \(remaining)s"
            } else {
                let snapshot = OTPGenerator.snapshot(for: account, at: Date(), includeNextCode: false)
                button.title = " \(snapshot.formattedCode)"
            }
            button.toolTip = "\(account.displayTitle) • GlassOTP"
        } else {
            button.title = ""
            button.toolTip = "GlassOTP (\(vault.quickPickerHotKey?.displayString ?? "Menu Bar"))"
        }
        if vault.agentAccess.isEnabled {
            button.toolTip = (button.toolTip ?? "GlassOTP") + " • Agent access on (right-click to turn off)"
        }
    }

    @objc private func toggleFromStatusItem(_ sender: NSStatusBarButton) {
        if let event = NSApp.currentEvent,
           event.type == .rightMouseUp || event.modifierFlags.contains(.control) {
            showStatusMenu(from: sender)
            return
        }
        panelController.toggle(anchor: .statusItem(sender), vault: vault)
    }

    /// Right-click menu: the agent access kill switch and quick actions.
    private func showStatusMenu(from button: NSStatusBarButton) {
        let menu = NSMenu()
        menu.autoenablesItems = false

        let open = NSMenuItem(title: "Open GlassOTP", action: #selector(openPanelFromMenu), keyEquivalent: "")
        open.target = self
        menu.addItem(open)
        menu.addItem(.separator())

        let agent = NSMenuItem(title: "Allow Agent Access", action: #selector(toggleAgentAccess), keyEquivalent: "")
        agent.target = self
        agent.state = vault.agentAccess.isEnabled ? .on : .off
        agent.toolTip = "Lets local agents on this account fetch codes of accounts you enabled. Off removes the socket at once."
        menu.addItem(agent)

        let log = NSMenuItem(title: "Show Agent Access Log", action: #selector(showAgentLog), keyEquivalent: "")
        log.target = self
        menu.addItem(log)
        menu.addItem(.separator())

        let quit = NSMenuItem(title: "Quit GlassOTP", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)

        statusItem?.menu = menu
        button.performClick(nil)
        statusItem?.menu = nil
    }

    @objc private func openPanelFromMenu() {
        guard let button = statusItem?.button else { return }
        panelController.toggle(anchor: .statusItem(button), vault: vault)
    }

    @objc private func toggleAgentAccess() {
        vault.agentAccess.setEnabled(!vault.agentAccess.isEnabled)
    }

    @objc private func showAgentLog() {
        vault.agentAccess.revealAuditLog()
    }
}
