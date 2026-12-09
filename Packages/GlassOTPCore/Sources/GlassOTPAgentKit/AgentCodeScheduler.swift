import Foundation

/// A TOTP time step reserved for one agent request.
public struct AgentWindowReservation: Equatable, Sendable {
    public var counter: UInt64
    public var windowStart: Date
    public var windowEnd: Date
    /// Seconds the caller must wait before the window opens (0 when it is open).
    public var wait: TimeInterval
}

public enum AgentWindowPlanError: Error, Equatable, Sendable {
    /// The next window this caller may receive opens later than its timeout.
    case rateLimited(retryAfter: TimeInterval)
}

/// Pure planning for the rate limit: at most one code per account per TOTP
/// window. A window already handed out (or used by the person in the app) is
/// never handed out again; a later request waits for the next window.
public enum AgentWindowPlanner {
    public static func plan(
        now: Date,
        period: Int,
        lastIssuedCounter: UInt64?,
        minValidity: TimeInterval,
        maxWait: TimeInterval
    ) -> Result<AgentWindowReservation, AgentWindowPlanError> {
        let safePeriod = TimeInterval(period > 0 ? period : 30)
        let timestamp = max(0, now.timeIntervalSince1970)
        let currentCounter = UInt64(floor(timestamp / safePeriod))
        let currentEnd = TimeInterval(currentCounter + 1) * safePeriod
        let remaining = currentEnd - timestamp

        var candidate = remaining >= minValidity ? currentCounter : currentCounter + 1
        if let lastIssuedCounter, candidate <= lastIssuedCounter {
            candidate = lastIssuedCounter + 1
        }

        let start = TimeInterval(candidate) * safePeriod
        let wait = max(0, start - timestamp)
        if wait > maxWait {
            return .failure(.rateLimited(retryAfter: wait))
        }
        return .success(AgentWindowReservation(
            counter: candidate,
            windowStart: Date(timeIntervalSince1970: start),
            windowEnd: Date(timeIntervalSince1970: start + safePeriod),
            wait: wait
        ))
    }
}

/// Serializes reservations per account so concurrent requests receive
/// distinct, increasing windows.
public actor AgentCodeScheduler {
    private var lastIssuedCounter: [UUID: UInt64] = [:]
    private let now: @Sendable () -> Date

    /// `usedCounters` seeds windows already used before this scheduler
    /// existed (for example before an app restart).
    public init(now: @escaping @Sendable () -> Date = { Date() }, usedCounters: [UUID: UInt64] = [:]) {
        self.now = now
        self.lastIssuedCounter = usedCounters
    }

    public func reserve(
        accountID: UUID,
        period: Int,
        minValidity: TimeInterval,
        maxWait: TimeInterval
    ) -> Result<AgentWindowReservation, AgentWindowPlanError> {
        let result = AgentWindowPlanner.plan(
            now: now(),
            period: period,
            lastIssuedCounter: lastIssuedCounter[accountID],
            minValidity: minValidity,
            maxWait: maxWait
        )
        if case .success(let reservation) = result {
            lastIssuedCounter[accountID] = reservation.counter
        }
        return result
    }

    /// Marks a window as used outside the agent service (the person copied the
    /// code in the app), so an agent never receives that same code.
    public func markUsed(accountID: UUID, counter: UInt64) {
        if let existing = lastIssuedCounter[accountID], existing >= counter {
            return
        }
        lastIssuedCounter[accountID] = counter
    }

    public func lastIssued(accountID: UUID) -> UInt64? {
        lastIssuedCounter[accountID]
    }
}
