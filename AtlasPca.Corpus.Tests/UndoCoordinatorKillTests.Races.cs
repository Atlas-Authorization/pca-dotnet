using AtlasPca;
using Xunit;
using JD = System.Collections.Generic.Dictionary<string, object?>;
using JL = System.Collections.Generic.List<object?>;

namespace AtlasPca.Corpus.Tests;

// What the compensation returns when the record is changed by somebody else while it runs: every re-read of the stored record, every refused or replayed apply.
// The other writer is played by a callback the coordinator itself awaits (the grant resolver, the compensator, the operation store), so the change lands at an exact step.
public partial class UndoCoordinatorKillTests
{
    static async Task MoveTo(Rig rig, string id, string state)
    {
        var cur = (await rig.Store.GetAsync(id))!;
        var next = new JD(cur) { ["state"] = state, ["ver"] = IntentJs.OfLong(Lg(cur["ver"]) + 1) };
        Assert.True(await rig.Store.ReplaceAsync(id, Lg(cur["ver"]), next));
    }

    static void MoveToNow(Rig rig, string id, string state) => MoveTo(rig, id, state).GetAwaiter().GetResult();

    [Fact]
    public async Task AFailureThatIsRefusedBecauseTheRecordMovedOnReturnsTheStoredRecordAndRaisesNothing()
    {
        var (rig, adm) = await Waiting();
        rig.T = Due;
        rig.Resolve = async (_, _) => { await MoveTo(rig, adm.Id, "compensated"); return null; };
        var noticesBefore = rig.N.Notices.Count;
        var res = await rig.C.CompensateAsync(adm.Id);
        var stored = (await rig.C.GetAsync(adm.Id))!;
        Assert.Equal("compensated", State(res));
        Assert.Equal(Lg(stored["ver"]), Lg(res["ver"]));
        Assert.Empty(rig.Alerts);
        Assert.Equal(noticesBefore, rig.N.Notices.Count);
        Assert.Empty(rig.Calls);
    }

    [Fact]
    public async Task AFailureThatWasAlreadyRecordedIsReplayedWithoutASecondAlertOrNoticeOrRead()
    {
        var hook = new HookStore(new MemoryUndoStore());
        var (rig, adm) = await Waiting(store: hook);
        rig.T = Due;
        rig.Resolve = async (_, _) => { await MoveTo(rig, adm.Id, "compensation_failed"); return null; };
        var sightings = 0;
        // the apply that replays the failure is the one read that finds the record failed; a second read would see it finalized
        hook.OnGet = (_, r) => r != null && State(r) == "compensation_failed" && ++sightings > 1 ? new JD(r) { ["state"] = "finalized" } : r;
        var noticesBefore = rig.N.Notices.Count;
        var res = await rig.C.CompensateAsync(adm.Id);
        Assert.Equal("compensation_failed", State(res));
        Assert.Equal(1, sightings);
        Assert.Empty(rig.Alerts);
        Assert.Equal(noticesBefore, rig.N.Notices.Count);
        Assert.DoesNotContain(rig.N.Notices, n => n.Kind == "compensation_failed");
    }

    [Fact]
    public async Task AnAdoptedCommittedAttemptWhoseRecordMovedOnLeavesTheRecordAsItWas()
    {
        var ops = new MemoryOperationStore();
        var (rig, adm) = await Waiting(ops: ops);
        var key = OpId((await rig.C.GetAsync(adm.Id))!);
        ops.Create(Seed(key, OperationStates.Committed, T0));
        rig.T = Due;
        rig.Resolve = async (_, _) => { await MoveTo(rig, adm.Id, "finalized"); return Grant; };
        var res = await rig.C.CompensateAsync(adm.Id);
        // the compensated event is refused for a finalized record: the caller gets the record it read, and nothing is announced
        Assert.Equal("vetoed", State(res));
        Assert.Empty(rig.Calls);
        Assert.DoesNotContain(rig.N.Notices, n => n.Kind == "compensated");
    }

    [Fact]
    public async Task ARetryThatIsRefusedAfterTheNeverStartedFailureReturnsTheFailedRecord()
    {
        var ops = new MemoryOperationStore();
        var hook = new HookStore(new MemoryUndoStore());
        var (rig, adm) = await Waiting(ops: ops, store: hook);
        var key = OpId((await rig.C.GetAsync(adm.Id))!);
        ops.Create(Seed(key, OperationStates.Aborted, T0));
        rig.T = Due;
        var flipped = false;
        // the first read that finds the record failed is the retry's own: it sees a finalized record instead, so the retry is refused
        hook.OnGet = (_, r) =>
        {
            if (flipped || r == null || State(r) != "compensation_failed") return r;
            flipped = true;
            return new JD(r) { ["state"] = "finalized" };
        };
        var res = await rig.C.CompensateAsync(adm.Id);
        Assert.True(flipped);
        Assert.Equal("compensation_failed", State(res));
        Assert.Equal("attempt never started", ((JD)((JL)res["receipts"]!)[^1]!)["note"]);
        Assert.Empty(rig.Calls);
    }

    [Fact]
    public async Task AStaleAttemptIsSettledAndTheCompensationRunsAgainOnTheRecordNowStored()
    {
        var ops = new HookOps(new MemoryOperationStore());
        var (rig, adm) = await Waiting(ops: ops);
        var key = OpId((await rig.C.GetAsync(adm.Id))!);
        ops.Create(Seed(key, OperationStates.Pending, Due - 300_001));
        rig.T = Due;
        // while the stale attempt is settled somebody compensates the record for real
        ops.Transitioning = (_, _, _) => { MoveToNow(rig, adm.Id, "compensated"); return null; };
        var res = await rig.C.CompensateAsync(adm.Id);
        Assert.Equal("compensated", State(res));
        Assert.Empty(rig.Calls);
        Assert.Equal(OperationStates.Aborted, ops.Get(key)!.State);
    }

    [Fact]
    public async Task ACompensationThatCannotBeClaimedReturnsTheRecordNowStored()
    {
        var ops = new HookOps(new MemoryOperationStore());
        var (rig, adm) = await Waiting(ops: ops);
        rig.T = Due;
        ops.Transitioning = (_, _, next) =>
        {
            if (next.State != OperationStates.Executing) return null;
            MoveToNow(rig, adm.Id, "compensated");
            return false;
        };
        var res = await rig.C.CompensateAsync(adm.Id);
        Assert.Equal("compensated", State(res));
        Assert.Empty(rig.Calls);
    }

    [Fact]
    public async Task AnAppliedCompensationRefusedBecauseTheRecordMovedOnReturnsTheStoredRecord()
    {
        var (rig, adm) = await Waiting();
        rig.T = Due;
        rig.Comp = async _ => { await MoveTo(rig, adm.Id, "finalized"); return new JD { ["refund"] = "r1" }; };
        var res = await rig.C.CompensateAsync(adm.Id);
        Assert.Single(rig.Calls);
        Assert.Equal("finalized", State(res));
        Assert.DoesNotContain(rig.N.Notices, n => n.Kind == "compensated");
    }
}
