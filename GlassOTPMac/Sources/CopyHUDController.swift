import AppKit
import GlassOTPCore
import SwiftUI

@MainActor
final class CopyHUDController {
    static let shared = CopyHUDController()

    private var panel: NSPanel?
    private var dismissTask: Task<Void, Never>?
    private var presentationToken = UUID()

    private init() {}

    func show(account: OTPAccount, formattedCode: String, remainingSeconds: Int?, didAutoType: Bool) {
        present(CopyHUDCardView(
            account: account,
            formattedCode: formattedCode,
            remainingSeconds: remainingSeconds,
            didAutoType: didAutoType
        ), duration: 1.8)
    }

    /// Notice that an agent fetched a code. It never shows the code.
    func showAgentServe(account: OTPAccount, caller: String, waitedSeconds: Double) {
        present(AgentServeHUDCardView(
            account: account,
            caller: caller,
            waitedSeconds: Int(waitedSeconds.rounded())
        ), duration: 2.6)
    }

    private func present<Content: View>(_ hudView: Content, duration: TimeInterval) {
        dismissTask?.cancel()
        let token = UUID()
        presentationToken = token

        let hostingView = NSHostingView(rootView: hudView)
        let fittingSize = hostingView.fittingSize
        let size = NSSize(
            width: max(250, fittingSize.width.rounded(.up)),
            height: max(54, fittingSize.height.rounded(.up))
        )
        let width = size.width
        let height = size.height
        hostingView.sizingOptions = []
        hostingView.frame = NSRect(origin: .zero, size: size)
        hostingView.autoresizingMask = [.width, .height]

        // The panel is sized here, so the hosting view sits in a plain
        // container instead of being the panel's content view. As a content
        // view it resizes the window to its SwiftUI content after every
        // layout (even with empty sizingOptions). The one-line title then
        // truncates, the content narrows, the window shrinks again, and
        // AppKit aborts the app ("more Update Constraints in Window passes
        // than there are views in the window").
        let container = NSView(frame: NSRect(origin: .zero, size: size))
        container.addSubview(hostingView)

        let hudPanel = ensurePanel()
        hudPanel.contentView = container
        hudPanel.setContentSize(size)

        let mouseScreen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) }
            ?? NSScreen.main
            ?? NSScreen.screens.first
        if let screen = mouseScreen {
            let visible = screen.visibleFrame
            let originX = visible.midX - width / 2.0
            let originY = visible.maxY - height - 28.0
            hudPanel.setFrameOrigin(NSPoint(x: originX, y: originY))
        }

        hudPanel.alphaValue = 0
        hudPanel.orderFrontRegardless()
        NSAnimationContext.runAnimationGroup { context in
            context.duration = 0.14
            hudPanel.animator().alphaValue = 1
        }

        dismissTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(duration))
            guard !Task.isCancelled,
                  let self,
                  self.presentationToken == token,
                  let panel = self.panel else {
                return
            }
            NSAnimationContext.runAnimationGroup(
                { context in
                    context.duration = 0.22
                    panel.animator().alphaValue = 0
                },
                completionHandler: { [weak self, weak panel] in
                    Task { @MainActor in
                        guard let self, self.presentationToken == token else { return }
                        panel?.orderOut(nil)
                    }
                }
            )
        }
    }

    private func ensurePanel() -> NSPanel {
        if let existing = panel {
            return existing
        }
        let newPanel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 260, height: 56),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        newPanel.level = .statusBar
        newPanel.isOpaque = false
        newPanel.backgroundColor = .clear
        newPanel.hasShadow = true
        newPanel.ignoresMouseEvents = true
        newPanel.collectionBehavior = [.canJoinAllSpaces, .transient, .ignoresCycle, .fullScreenAuxiliary]
        self.panel = newPanel
        return newPanel
    }
}

private struct CopyHUDCardView: View {
    let account: OTPAccount
    let formattedCode: String
    let remainingSeconds: Int?
    let didAutoType: Bool

    var body: some View {
        HStack(spacing: 10) {
            MacBrandBadgeView(account: account, size: 30)
                .equatable()

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    Image(systemName: didAutoType ? "keyboard.fill" : "checkmark.circle.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.green)
                    Text(didAutoType ? "Typed & Copied \(account.displayTitle)" : "Copied \(account.displayTitle)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Text(formattedCode)
                    .font(.system(size: 18, weight: .bold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
            }

            if let remainingSeconds {
                Text("\(remainingSeconds)s")
                    .font(.caption2.weight(.bold))
                    .monospacedDigit()
                    .foregroundStyle(remainingSeconds <= 5 ? Color.red : Color.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(.quaternary.opacity(0.75), in: Capsule())
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(.white.opacity(0.22), lineWidth: 1)
        )
    }
}

private struct AgentServeHUDCardView: View {
    let account: OTPAccount
    let caller: String
    let waitedSeconds: Int

    var body: some View {
        HStack(spacing: 10) {
            MacBrandBadgeView(account: account, size: 30)
                .equatable()

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    Image(systemName: "terminal.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.blue)
                    Text("Agent fetched \(account.displayTitle)")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }

                Text(waitedSeconds > 0 ? "via \(caller) • waited \(waitedSeconds)s" : "via \(caller)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(.white.opacity(0.22), lineWidth: 1)
        )
    }
}
