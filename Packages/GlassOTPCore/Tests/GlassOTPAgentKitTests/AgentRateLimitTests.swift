import Foundation
import Testing
@testable import GlassOTPAgentKit

struct AgentRateLimitTests {
    // t = 1000 s lies in window 33 (990..1020), 20 s left.

    @Test("An open window with enough time left is served at once")
    func servesCurrentWindow() throws {
        let plan = try AgentWindowPlanner.plan(
            now: Date(timeIntervalSince1970: 1000), period: 30,
            lastIssuedCounter: nil, minValidity: 8, maxWait: 45
        ).get()
        #expect(plan.counter == 33)
        #expect(plan.wait == 0)
        #expect(plan.windowStart == Date(timeIntervalSince1970: 990))
        #expect(plan.windowEnd == Date(timeIntervalSince1970: 1020))
    }

    @Test("A window about to expire is skipped for the next one")
    func skipsWindowBelowMinValidity() throws {
        let plan = try AgentWindowPlanner.plan(
            now: Date(timeIntervalSince1970: 1015), period: 30,
            lastIssuedCounter: nil, minValidity: 8, maxWait: 45
        ).get()
        #expect(plan.counter == 34)
        #expect(plan.wait == 5)
    }

    @Test("A window already served is never served again; the caller waits for the next")
    func neverReservesAWindowTwice() throws {
        let plan = try AgentWindowPlanner.plan(
            now: Date(timeIntervalSince1970: 1000), period: 30,
            lastIssuedCounter: 33, minValidity: 8, maxWait: 45
        ).get()
        #expect(plan.counter == 34)
        #expect(plan.wait == 20)
    }

    @Test("A wait longer than the caller's timeout is refused as rate limited")
    func refusesWaitBeyondTimeout() {
        let result = AgentWindowPlanner.plan(
            now: Date(timeIntervalSince1970: 1000), period: 30,
            lastIssuedCounter: 33, minValidity: 8, maxWait: 10
        )
        #expect(result == .failure(.rateLimited(retryAfter: 20)))
    }

    @Test("Concurrent reservations for one account get distinct, increasing windows")
    func concurrentReservationsAreSerialized() async throws {
        let clock = TestClock(1000)
        let scheduler = AgentCodeScheduler(now: { clock.now })
        let id = AgentFixtures.jumpCloudID
        async let first = scheduler.reserve(accountID: id, period: 30, minValidity: 8, maxWait: 100)
        async let second = scheduler.reserve(accountID: id, period: 30, minValidity: 8, maxWait: 100)
        async let third = scheduler.reserve(accountID: id, period: 30, minValidity: 8, maxWait: 100)
        let counters = try await [first.get().counter, second.get().counter, third.get().counter].sorted()
        #expect(counters == [33, 34, 35])
    }

    @Test("A refused reservation does not consume a window")
    func refusedReservationKeepsState() async {
        let clock = TestClock(1000)
        let scheduler = AgentCodeScheduler(now: { clock.now })
        let id = AgentFixtures.jumpCloudID
        _ = await scheduler.reserve(accountID: id, period: 30, minValidity: 8, maxWait: 45)
        let refused = await scheduler.reserve(accountID: id, period: 30, minValidity: 8, maxWait: 5)
        #expect(refused == .failure(.rateLimited(retryAfter: 20)))
        #expect(await scheduler.lastIssued(accountID: id) == 33)
    }

    @Test("Accounts are rate limited independently")
    func accountsAreIndependent() async throws {
        let clock = TestClock(1000)
        let scheduler = AgentCodeScheduler(now: { clock.now })
        let first = try await scheduler.reserve(accountID: AgentFixtures.jumpCloudID, period: 30, minValidity: 8, maxWait: 45).get()
        let other = try await scheduler.reserve(accountID: AgentFixtures.githubID, period: 30, minValidity: 8, maxWait: 45).get()
        #expect(first.counter == 33)
        #expect(other.counter == 33)
        #expect(other.wait == 0)
    }

    @Test("A code the person copied in the app is not handed to an agent")
    func humanUseBlocksWindow() async throws {
        let clock = TestClock(1000)
        let scheduler = AgentCodeScheduler(now: { clock.now })
        await scheduler.markUsed(accountID: AgentFixtures.jumpCloudID, counter: 33)
        let plan = try await scheduler.reserve(accountID: AgentFixtures.jumpCloudID, period: 30, minValidity: 8, maxWait: 45).get()
        #expect(plan.counter == 34)
        await scheduler.markUsed(accountID: AgentFixtures.jumpCloudID, counter: 20)
        #expect(await scheduler.lastIssued(accountID: AgentFixtures.jumpCloudID) == 34)
    }

    @Test("Two agent requests in one window receive different codes, the second after the window turns")
    func secondRequestWaitsForNextWindow() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(1000)
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: clock, scratch: scratch)

        let request = AgentRequest(op: .code, account: "jumpcloud", delivery: .inline)
        let first = await processor.handle(request, peer: AgentFixtures.peer)
        let second = await processor.handle(request, peer: AgentFixtures.peer)

        #expect(first.ok && second.ok)
        #expect(first.code == FakeVaultBackend.code(for: 33))
        #expect(second.code == FakeVaultBackend.code(for: 34))
        #expect(first.code != second.code)
        #expect(first.waitedSeconds == 0)
        #expect(second.waitedSeconds == 20)
        #expect(second.validFrom == Date(timeIntervalSince1970: 1020))
        #expect(clock.now.timeIntervalSince1970 >= 1020)
    }

    @Test("A request whose next window is beyond its timeout is refused with retry_after")
    func rateLimitedResponse() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(1000)
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: clock, scratch: scratch)

        _ = await processor.handle(AgentRequest(op: .code, account: "JumpCloud"), peer: AgentFixtures.peer)
        let limited = await processor.handle(
            AgentRequest(op: .code, account: "JumpCloud", timeoutSeconds: 5),
            peer: AgentFixtures.peer
        )
        #expect(!limited.ok)
        #expect(limited.error == .rateLimited)
        #expect(limited.retryAfterSeconds == 20)
        #expect(limited.code == nil && limited.path == nil)
    }

    @Test("A wait that overruns (the Mac slept) never serves the expired window")
    func oversleptWaitTakesAFreshWindow() async throws {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let clock = TestClock(1000)
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: AgentFixtures.all)
        let (processor, _, _) = makeProcessor(backend: backend, clock: clock, scratch: scratch)

        let first = await processor.handle(AgentRequest(op: .code, delivery: .inline), peer: AgentFixtures.peer)
        #expect(first.ok)
        clock.setOnSleep { _ in clock.advance(600) } // ten minutes asleep mid-wait
        let second = await processor.handle(AgentRequest(op: .code, delivery: .inline), peer: AgentFixtures.peer)
        #expect(second.ok)
        let expiry = try #require(second.expiresAt)
        #expect(expiry.timeIntervalSince(clock.now) >= 8)
        #expect(await backend.generated.map(\.1) == [33, 54])
        #expect(second.code == FakeVaultBackend.code(for: 54))
    }

    @Test("A scheduler seeded with windows used before a restart never hands them out again")
    func seededSchedulerSkipsUsedWindow() async {
        let clock = TestClock(1000)
        let scheduler = AgentCodeScheduler(now: { clock.now }, usedCounters: [AgentFixtures.jumpCloudID: 33])
        let reserved = await scheduler.reserve(accountID: AgentFixtures.jumpCloudID, period: 30, minValidity: 8, maxWait: 45)
        #expect((try? reserved.get())?.counter == 34)
        let other = await scheduler.reserve(accountID: AgentFixtures.githubID, period: 30, minValidity: 8, maxWait: 45)
        #expect((try? other.get())?.counter == 33)
    }

    @Test("A minimum validity above the account's period is capped instead of starving the request")
    func minValidityCappedToPeriod() async {
        let scratch = ScratchDirectory()
        defer { scratch.remove() }
        let short = AgentAccountDescriptor(
            id: AgentFixtures.jumpCloudID, issuer: "JumpCloud", label: "dev@example.com",
            displayName: "JumpCloud", isTOTP: true, isSupported: true, digits: 6, period: 20
        )
        let backend = FakeVaultBackend(settings: AgentFixtures.settings([AgentFixtures.jumpCloudID]), accounts: [short])
        let (processor, _, _) = makeProcessor(backend: backend, clock: TestClock(1000), scratch: scratch)
        let response = await processor.handle(
            AgentRequest(op: .code, delivery: .inline, minValiditySeconds: 25),
            peer: AgentFixtures.peer
        )
        #expect(response.ok)
        #expect(await backend.generated.map(\.1) == [50])
    }
}
