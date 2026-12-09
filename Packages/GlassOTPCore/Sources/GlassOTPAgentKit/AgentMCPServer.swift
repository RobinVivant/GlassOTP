import Foundation

/// Minimal Model Context Protocol server over stdio (newline-delimited
/// JSON-RPC 2.0). It exposes two tools and forwards each call to the GlassOTP
/// app over the local agent socket. It never sees an OTP secret, and in the
/// default file delivery it never sees the code either.
public final class AgentMCPServer: @unchecked Sendable {
    public static let serverName = "glassotp"
    public static let supportedProtocolVersions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
    public static let getCodeTool = "get_otp"
    public static let listAccountsTool = "list_otp_accounts"

    private let client: any AgentServiceClient
    private let serverVersion: String
    private let now: @Sendable () -> Date
    private let lock = NSLock()
    private var clientName: String?

    public init(
        client: any AgentServiceClient,
        serverVersion: String,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.client = client
        self.serverVersion = serverVersion
        self.now = now
    }

    /// Longest accepted input line; longer lines are answered with a parse error.
    static let maxLineBytes = 1 << 20

    /// Serves stdin until EOF. Messages are split on LF bytes only (U+2028
    /// and friends are legal inside JSON strings). Requests run concurrently;
    /// responses are written one line at a time.
    public func run(
        input: FileHandle = .standardInput,
        output: FileHandle = .standardOutput
    ) async {
        let writeLock = NSLock()
        await withTaskGroup(of: Void.self) { group in
            func dispatch(_ data: Data) {
                group.addTask { [self] in
                    guard let response = await handle(line: data) else { return }
                    writeLock.withLock {
                        try? output.write(contentsOf: response + Data([0x0A]))
                    }
                }
            }
            var buffer = Data()
            var overflow = false
            do {
                for try await byte in input.bytes {
                    if byte == 0x0A {
                        dispatch(overflow ? Data("{".utf8) : buffer)
                        buffer.removeAll(keepingCapacity: true)
                        overflow = false
                    } else if buffer.count < Self.maxLineBytes {
                        buffer.append(byte)
                    } else {
                        overflow = true
                    }
                }
            } catch {
                return
            }
            if overflow {
                dispatch(Data("{".utf8))
            } else if !buffer.isEmpty {
                dispatch(buffer)
            }
        }
    }

    /// Handles one JSON-RPC message or batch. Returns the response line, or
    /// nil for notifications and empty lines.
    public func handle(line: Data) async -> Data? {
        let trimmed = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let parsed = try? JSONSerialization.jsonObject(with: Data(trimmed.utf8), options: [.fragmentsAllowed]) else {
            return encode(Self.errorObject(id: NSNull(), code: -32700, message: "Parse error"))
        }
        if let batch = parsed as? [Any] {
            guard !batch.isEmpty else {
                return encode(Self.errorObject(id: NSNull(), code: -32600, message: "Invalid Request"))
            }
            var responses: [[String: Any]] = []
            for element in batch {
                if let response = await handleMessage(element) { responses.append(response) }
            }
            guard !responses.isEmpty else { return nil }
            return try? JSONSerialization.data(withJSONObject: responses, options: [.withoutEscapingSlashes])
        }
        guard let response = await handleMessage(parsed) else { return nil }
        return encode(response)
    }

    private func handleMessage(_ message: Any) async -> [String: Any]? {
        guard let object = message as? [String: Any] else {
            return Self.errorObject(id: NSNull(), code: -32600, message: "Invalid Request")
        }
        let id = object["id"]
        guard let method = object["method"] as? String else {
            // A response or something unknown from the client; nothing to answer.
            return nil
        }
        guard let id else {
            // Notification (initialized, cancelled, ...): no response.
            return nil
        }
        let params = object["params"] as? [String: Any] ?? [:]

        switch method {
        case "initialize":
            return result(id: id, initializeResult(params: params))
        case "ping":
            return result(id: id, [String: Any]())
        case "tools/list":
            return result(id: id, ["tools": Self.toolDefinitions()])
        case "tools/call":
            let name = params["name"] as? String ?? ""
            let arguments = params["arguments"] as? [String: Any] ?? [:]
            switch name {
            case Self.getCodeTool:
                return result(id: id, await callGetCode(arguments))
            case Self.listAccountsTool:
                return result(id: id, await callListAccounts())
            default:
                return error(id: id, code: -32602, message: "Unknown tool: \(name)")
            }
        default:
            return error(id: id, code: -32601, message: "Method not found: \(method)")
        }
    }

    private func initializeResult(params: [String: Any]) -> [String: Any] {
        let requested = params["protocolVersion"] as? String
        let version = requested.flatMap { Self.supportedProtocolVersions.contains($0) ? $0 : nil }
            ?? Self.supportedProtocolVersions[0]
        if let info = params["clientInfo"] as? [String: Any], let name = info["name"] as? String {
            lock.lock()
            clientName = "mcp:\(name)"
            lock.unlock()
        }
        return [
            "protocolVersion": version,
            "capabilities": ["tools": ["listChanged": false]],
            "serverInfo": ["name": Self.serverName, "version": serverVersion],
            "instructions": """
            GlassOTP serves TOTP codes for accounts the user enabled for agent access in the GlassOTP Mac app \
            (for example the JumpCloud code saml2aws asks for). Call get_otp right before the command that needs \
            the code. By default the code is written to a private file and only its path is returned; read it \
            straight into the command (SAML2AWS_MFA_TOKEN="$(cat <path>)" saml2aws login -a <profile> --skip-prompt) \
            and delete the file. Never print or echo the code. One code per account per 30 s window.
            """,
        ]
    }

    private var currentClientName: String {
        lock.lock()
        defer { lock.unlock() }
        return clientName ?? "mcp"
    }

    private func callListAccounts() async -> [String: Any] {
        let request = AgentRequest(op: .list, client: currentClientName)
        do {
            let response = try await client.send(request, timeout: 15)
            guard response.ok else { return toolError(response) }
            let accounts = response.accounts ?? []
            if accounts.isEmpty {
                return toolText("Agent access is on, but no account is enabled for it. The user enables accounts in GlassOTP (Settings -> Agent Access).", isError: false)
            }
            let lines = accounts.map { "- \($0.name) (id \($0.id.uuidString), \($0.digits) digits, \($0.period) s)" }
            return toolText("Accounts enabled for agent access:\n" + lines.joined(separator: "\n"), isError: false)
        } catch {
            return toolText(error.localizedDescription, isError: true)
        }
    }

    private func callGetCode(_ arguments: [String: Any]) async -> [String: Any] {
        let delivery: AgentDelivery
        if let raw = arguments["delivery"] as? String {
            guard let parsed = AgentDelivery(rawValue: raw.lowercased()) else {
                return toolText("delivery must be \"file\" (default) or \"inline\".", isError: true)
            }
            delivery = parsed
        } else {
            delivery = .file
        }
        let timeout = Self.number(arguments["timeout_seconds"])
        let request = AgentRequest(
            op: .code,
            account: (arguments["account"] as? String).flatMap { $0.isEmpty ? nil : $0 },
            delivery: delivery,
            minValiditySeconds: Self.number(arguments["min_validity_seconds"]),
            timeoutSeconds: timeout,
            client: currentClientName
        )
        let effectiveTimeout = AgentRequestProcessor.clamp(
            timeout,
            default: AgentProtocol.defaultTimeoutSeconds,
            max: AgentProtocol.maxTimeoutSeconds
        )
        do {
            let response = try await client.send(request, timeout: effectiveTimeout + 15)
            guard response.ok else { return toolError(response) }
            return toolText(Self.describeCode(response, now: now()), isError: false)
        } catch {
            return toolText(error.localizedDescription, isError: true)
        }
    }

    static func describeCode(_ response: AgentResponse, now: Date) -> String {
        let name = response.account?.name ?? "the account"
        let formatter = ISO8601DateFormatter()
        let expiry = response.expiresAt.map { formatter.string(from: $0) } ?? "unknown"
        let left = response.expiresAt.map { max(0, Int($0.timeIntervalSince(now).rounded(.down))) }
        let leftText = left.map { "about \($0) s left" } ?? "expiry unknown"
        let waitedSeconds = Int((response.waitedSeconds ?? 0).rounded())
        let waited = waitedSeconds > 0 ? " Waited \(waitedSeconds) s for a fresh window." : ""

        if response.delivery == .inline, let code = response.code {
            return "Code for \(name): \(code) (valid until \(expiry), \(leftText)). Single use.\(waited)"
        }
        guard let path = response.path else {
            return "GlassOTP returned no code path for \(name)."
        }
        let quoted = "'" + path.replacingOccurrences(of: "'", with: "'\\''") + "'"
        return """
        Code for \(name) written to \(path) (mode 0600). Valid until \(expiry) (\(leftText)).\(waited)
        Use it at once without printing it, then delete the file, for example:
        SAML2AWS_MFA_TOKEN="$(cat \(quoted))" saml2aws login -a <profile> --skip-prompt; rm -f \(quoted)
        GlassOTP deletes the file about 60 s after the code expires.
        """
    }

    private func toolError(_ response: AgentResponse) -> [String: Any] {
        var text = "\(response.error?.rawValue ?? "error"): \(response.message ?? "GlassOTP refused the request.")"
        if let retry = response.retryAfterSeconds {
            text += " (retry after \(Int(retry.rounded(.up))) s)"
        }
        return toolText(text, isError: true)
    }

    private func toolText(_ text: String, isError: Bool) -> [String: Any] {
        ["content": [["type": "text", "text": text]], "isError": isError]
    }

    private func result(id: Any, _ value: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": value]
    }

    private func error(id: Any, code: Int, message: String) -> [String: Any] {
        Self.errorObject(id: id, code: code, message: message)
    }

    private static func errorObject(id: Any, code: Int, message: String) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]
    }

    private func encode(_ object: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes])
    }

    static func number(_ value: Any?) -> Double? {
        if let number = value as? NSNumber { return number.doubleValue }
        if let string = value as? String { return Double(string) }
        return nil
    }

    static func toolDefinitions() -> [[String: Any]] {
        [
            [
                "name": getCodeTool,
                "title": "Get a TOTP code from GlassOTP",
                "description": """
                Returns the current TOTP code of a GlassOTP account the user enabled for agent access, such as the \
                JumpCloud MFA code saml2aws needs. Default delivery "file": the code goes into a new 0600 file and \
                only the path comes back, so the code never enters the transcript. Run, for example: \
                SAML2AWS_MFA_TOKEN="$(cat <path>)" saml2aws login -a <profile> --skip-prompt; rm -f <path>. \
                One code per account per 30 s window: a call in a window already used waits for the next one \
                (up to timeout_seconds), because a code is never served twice. Call it right before the login.
                """,
                "inputSchema": [
                    "type": "object",
                    "properties": [
                        "account": [
                            "type": "string",
                            "description": "Account name, issuer, label or id from list_otp_accounts. Optional when exactly one account is enabled.",
                        ],
                        "delivery": [
                            "type": "string",
                            "enum": ["file", "inline"],
                            "default": "file",
                            "description": "\"file\" (default) returns a path to a 0600 file holding the code; \"inline\" returns the code itself. Use inline only when a file cannot work.",
                        ],
                        "min_validity_seconds": [
                            "type": "number",
                            "minimum": 0,
                            "maximum": 25,
                            "default": 8,
                            "description": "If the current window has less time left than this, wait for the next one.",
                        ],
                        "timeout_seconds": [
                            "type": "number",
                            "minimum": 1,
                            "maximum": 110,
                            "default": 45,
                            "description": "Longest wait for a fresh window before giving up with rate_limited.",
                        ],
                    ],
                    "additionalProperties": false,
                ],
                "annotations": [
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false,
                ],
            ],
            [
                "name": listAccountsTool,
                "title": "List GlassOTP accounts enabled for agents",
                "description": "Lists the GlassOTP accounts the user enabled for agent access (names only, never secrets or codes).",
                "inputSchema": [
                    "type": "object",
                    "properties": [String: Any](),
                    "additionalProperties": false,
                ],
                "annotations": [
                    "readOnlyHint": true,
                    "openWorldHint": false,
                ],
            ],
        ]
    }
}
