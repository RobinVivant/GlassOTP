import GlassOTPCore
import SwiftUI

/// Settings section for local agent access: master switch, per-account
/// opt-in, serve notice, log and the MCP command to configure in agents.
struct AgentAccessSettingsSection: View {
    @Bindable var vault: MacVaultViewModel

    private var agent: MacAgentAccessController { vault.agentAccess }

    private var eligibleAccounts: [OTPAccount] {
        vault.accounts.filter { $0.type == .totp && $0.isSupportedAlgorithm }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("AGENT ACCESS")
                .font(.caption2.weight(.bold))
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 10) {
                Toggle("Allow Local Agents to Fetch Codes", isOn: Binding(
                    get: { agent.isEnabled },
                    set: { agent.setEnabled($0) }
                ))
                .font(.caption.weight(.medium))

                Text("Agents on this Mac account (via the bundled glassotp-mcp) can fetch codes of the accounts enabled below, one per 30 s window, logged. Private Unix socket only: nothing listens on the network.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if let message = agent.statusMessage {
                    Label(message, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if agent.isEnabled {
                    if eligibleAccounts.isEmpty {
                        Text("No TOTP account in the vault.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    } else {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(eligibleAccounts) { account in
                                Toggle(isOn: Binding(
                                    get: { agent.isAccountEnabled(account.id) },
                                    set: { agent.setAccount(account.id, enabled: $0) }
                                )) {
                                    Text(account.displaySubtitle.isEmpty
                                        ? account.displayTitle
                                        : "\(account.displayTitle) — \(account.displaySubtitle)")
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                .toggleStyle(.checkbox)
                                .font(.caption)
                            }
                        }
                    }

                    Toggle("Show a Notice When an Agent Fetches a Code", isOn: Binding(
                        get: { agent.settings.showHUDOnServe },
                        set: { agent.setShowHUDOnServe($0) }
                    ))
                    .font(.caption.weight(.medium))

                    if let last = agent.lastServe {
                        Text("Last: \(last.accountName) via \(last.caller), \(last.date.formatted(date: .omitted, time: .shortened))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    HStack(spacing: 10) {
                        Button("Copy MCP Command Path") {
                            agent.copyCLIPath()
                        }
                        .help(agent.cliPath)
                        Button("Show Access Log") {
                            agent.revealAuditLog()
                        }
                    }
                    .font(.caption2.weight(.semibold))
                    .buttonStyle(.borderless)
                }
            }
            .padding(10)
            .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
    }
}
