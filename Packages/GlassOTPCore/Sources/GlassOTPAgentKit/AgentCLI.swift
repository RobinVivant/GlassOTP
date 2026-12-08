import Darwin
import Foundation

/// `glassotp-mcp`: the command shipped inside GlassOTP.app.
///
///     glassotp-mcp                     stdio MCP server (what agent hosts run)
///     glassotp-mcp list                accounts enabled for agent access
///     glassotp-mcp code [ACCOUNT]      write a code to a 0600 file, print its path
///         [--inline] [--min-validity S] [--timeout S]
public enum AgentCLI {
    public static let version = "1.3.0"

    public enum ExitCode: Int32 {
        case ok = 0
        case failure = 1
        case usage = 2
        case unreachable = 3
        case refused = 4
        case rateLimited = 5
    }

    public static let usage = """
    glassotp-mcp \(version): local bridge from AI agents to GlassOTP agent access.

    Usage:
      glassotp-mcp [mcp]                Run the stdio MCP server (tools: get_otp, list_otp_accounts).
      glassotp-mcp list                 List accounts enabled for agent access.
      glassotp-mcp code [ACCOUNT] [--inline] [--min-validity SECONDS] [--timeout SECONDS]
                                        Write the account's current TOTP code to a new 0600 file and
                                        print the file path (or the code with --inline).

    Example:
      f="$(glassotp-mcp code jumpcloud)" && SAML2AWS_MFA_TOKEN="$(cat "$f")" saml2aws login -a <profile> --skip-prompt; rm -f "$f"

    Talks only to the GlassOTP app over the Unix socket
    ~/Library/Application Support/GlassOTP/Agent/agent.sock. Exit codes: 0 ok, 2 usage,
    3 app unreachable, 4 refused, 5 rate limited, 1 other.
    """

    public static func main(arguments: [String], client: (any AgentServiceClient)? = nil) async -> Int32 {
        signal(SIGPIPE, SIG_IGN)
        let service = client ?? AgentSocketClient()
        guard let command = arguments.first else {
            await AgentMCPServer(client: service, serverVersion: version).run()
            return ExitCode.ok.rawValue
        }
        switch command {
        case "mcp":
            await AgentMCPServer(client: service, serverVersion: version).run()
            return ExitCode.ok.rawValue
        case "-h", "--help", "help":
            print(usage)
            return ExitCode.ok.rawValue
        case "--version", "version":
            print(version)
            return ExitCode.ok.rawValue
        case "list":
            return await list(service)
        case "code":
            return await code(Array(arguments.dropFirst()), service)
        default:
            printError("Unknown command \"\(command)\".\n\n\(usage)")
            return ExitCode.usage.rawValue
        }
    }

    static func list(_ service: any AgentServiceClient) async -> Int32 {
        do {
            let response = try await service.send(AgentRequest(op: .list, client: "cli"), timeout: 15)
            guard response.ok else { return report(response) }
            for account in response.accounts ?? [] {
                print("\(account.name)\t\(account.id.uuidString)")
            }
            return ExitCode.ok.rawValue
        } catch {
            return report(error)
        }
    }

    static func code(_ arguments: [String], _ service: any AgentServiceClient) async -> Int32 {
        var account: String?
        var delivery = AgentDelivery.file
        var minValidity: Double?
        var timeout: Double?
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            switch argument {
            case "--inline":
                delivery = .inline
            case "--min-validity", "--timeout":
                guard index + 1 < arguments.count, let value = Double(arguments[index + 1]) else {
                    printError("\(argument) needs a number of seconds.")
                    return ExitCode.usage.rawValue
                }
                if argument == "--timeout" { timeout = value } else { minValidity = value }
                index += 1
            default:
                if argument.hasPrefix("-") || account != nil {
                    printError("Unexpected argument \"\(argument)\".\n\n\(usage)")
                    return ExitCode.usage.rawValue
                }
                account = argument
            }
            index += 1
        }

        let request = AgentRequest(
            op: .code,
            account: account,
            delivery: delivery,
            minValiditySeconds: minValidity,
            timeoutSeconds: timeout,
            client: "cli"
        )
        let effectiveTimeout = AgentRequestProcessor.clamp(
            timeout,
            default: AgentProtocol.defaultTimeoutSeconds,
            max: AgentProtocol.maxTimeoutSeconds
        )
        do {
            let response = try await service.send(request, timeout: effectiveTimeout + 15)
            guard response.ok else { return report(response) }
            if delivery == .inline {
                guard let code = response.code else { return report(AgentClientError.malformedResponse) }
                print(code)
            } else {
                guard let path = response.path else { return report(AgentClientError.malformedResponse) }
                print(path)
            }
            if let expiresAt = response.expiresAt {
                let left = max(0, Int(expiresAt.timeIntervalSinceNow.rounded(.down)))
                printError("\(response.account?.name ?? "code"): valid for about \(left) s more.")
            }
            return ExitCode.ok.rawValue
        } catch {
            return report(error)
        }
    }

    static func report(_ response: AgentResponse) -> Int32 {
        var message = "glassotp-mcp: \(response.error?.rawValue ?? "error"): \(response.message ?? "refused")"
        if let retry = response.retryAfterSeconds {
            message += " (retry after \(retry) s)"
        }
        printError(message)
        switch response.error {
        case .rateLimited:
            return ExitCode.rateLimited.rawValue
        case .agentAccessDisabled, .accountNotFound, .accountAmbiguous, .unsupportedAccount, .forbidden:
            return ExitCode.refused.rawValue
        default:
            return ExitCode.failure.rawValue
        }
    }

    static func report(_ error: Error) -> Int32 {
        printError("glassotp-mcp: \(error.localizedDescription)")
        if case AgentClientError.appNotReachable = error {
            return ExitCode.unreachable.rawValue
        }
        return ExitCode.failure.rawValue
    }

    static func printError(_ message: String) {
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }
}
