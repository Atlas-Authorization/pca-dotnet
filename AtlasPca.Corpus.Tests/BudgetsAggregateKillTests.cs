using AtlasPca;
using Xunit;
using D = System.Collections.Generic.Dictionary<string, object?>;
using L = System.Collections.Generic.List<object?>;

namespace AtlasPca.Corpus.Tests;

/// <summary>Mutation kills for Budgets.AdmitAggregateAction, StartAggregate and SettleAggregate over a scripted ledger: the order of reserve and release calls, the retry on a moved key,
/// the exact refusal reasons and the pre-states handed to the verifier. A ledger that keeps answering <c>conflict</c> ends the test with an exception after a bound, so a retry loop
/// that no longer ends fails here instead of hanging.</summary>
public class BudgetsAggregateKillTests
{
    sealed class Scripted : IBudgetLedger
    {
        public bool Durable { get; init; } = true;
        public readonly List<string> Log = new();
        public Func<string, int, BudgetReserveOutcome> OnReserve = (_, _) => new BudgetReserveOutcome("reserved", 1, null, null, null, null, null);
        public Func<string, string, BudgetSettleOutcome> OnStart = (_, _) => new BudgetSettleOutcome("settled", 1, null);
        readonly Dictionary<string, int> _reserves = new();
        int _snaps;
        public D? LastEvidence;

        public BudgetSnapshot Snapshot(string key)
        {
            if (++_snaps > 60) throw new InvalidOperationException("the retry loop did not end");
            Log.Add("snap " + key);
            return new BudgetSnapshot(7, new List<D>());
        }

        public BudgetReserveOutcome Reserve(string key, BudgetReserveRequest req)
        {
            _reserves[key] = _reserves.GetValueOrDefault(key) + 1;
            Log.Add("reserve " + key + " v" + req.ExpectedVersion);
            return OnReserve(key, _reserves[key]);
        }

        public BudgetSettleOutcome Start(string key, string id) { Log.Add("start " + key + " " + id); return OnStart(key, id); }
        public BudgetSettleOutcome Commit(string key, string id) { Log.Add("commit " + key + " " + id); return new BudgetSettleOutcome("settled", 2, "committed"); }
        public BudgetSettleOutcome Release(string key, string id, D? evidence) { Log.Add("release " + key + " " + id); LastEvidence = evidence; return new BudgetSettleOutcome("settled", 2, "released"); }
        public BudgetExpired Expire(string key, long now) => new(new List<string>(), 1);
    }

    static D Acc(string id, string scope, string? key = null, string holder = "site_local") => new()
    {
        ["id"] = id, ["agg"] = "sum", ["val"] = "action.params.amount", ["sel"] = new D { ["verbs"] = new L { "pay" } },
        ["win"] = new D { ["kind"] = "task" }, ["key"] = key, ["domain_max"] = new Num("100"), ["holder"] = new D { ["kind"] = holder }, ["scope"] = scope,
    };

    static D Evt(D? prms = null) => new()
    {
        ["id"] = "e1", ["verb"] = "pay", ["resource"] = "r", ["params"] = prms ?? new D { ["amount"] = new Num("5") }, ["t"] = new Num("1000"),
    };

    static readonly Dictionary<string, string> Ids = new() { ["principal"] = "p1", ["org"] = "o1" };
    static D Allow(D _) => new() { ["allow"] = true };
    static BudgetReserveOutcome Reserved() => new("reserved", 1, null, null, null, null, null);

    [Fact]
    public void ASessionOrUnscopedAccumulatorHasNoAggregateKey()
    {
        Assert.Null(Budgets.AggregateKeyOf(Acc("a", "session"), Ids));
        var unscoped = Acc("a", "session"); unscoped.Remove("scope");
        Assert.Null(Budgets.AggregateKeyOf(unscoped, new Dictionary<string, string>()));
        Assert.Equal("principal/p1", Budgets.AggregateKeyOf(Acc("a", "principal"), Ids));
        var e = Assert.Throws<BudgetLedgerError>(() => Budgets.AggregateKeyOf(Acc("a", "fleet"), Ids));
        Assert.Equal("scope_unbound", e.Code);
        Assert.Equal("scope_unbound: accumulator a is fleet-scoped but no fleet id was given", e.Message);
    }

    [Fact]
    public void AVolatileLedgerIsRefusedForAScopedAccumulatorWithTheExactMessage()
    {
        var e = Assert.Throws<BudgetLedgerError>(() => Budgets.AdmitAggregateAction(new Scripted { Durable = false }, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow));
        Assert.Equal("not_durable: a principal, org or fleet aggregate needs a durable BudgetLedger (a restart would reset every cap)", e.Message);
        // no scoped accumulator: nothing needs the ledger
        var r = Budgets.AdmitAggregateAction(null, Ids, new[] { Acc("a", "session") }, null, Evt(), Allow);
        Assert.True(r.Admitted);
        Assert.Empty(r.Reservations!);
    }

    [Fact]
    public void KeysAreReservedInOrderAndAFailureReleasesWhatEarlierKeysHeld()
    {
        var l = new Scripted { OnReserve = (k, _) => k == "principal/p1" ? new BudgetReserveOutcome("over_cap", 3, null, null, "a2", 120, 100.0) : Reserved() };
        var r = Budgets.AdmitAggregateAction(l, Ids, new[] { Acc("a2", "principal"), Acc("a1", "org") }, null, Evt(), Allow);
        Assert.False(r.Admitted);
        Assert.Equal("aggregate: over_cap: a2 would reach 120 (cap 100)", r.Reason);
        Assert.Equal(new[] { "snap org/o1", "snap principal/p1", "reserve org/o1 v7", "reserve principal/p1 v7", "release org/o1 e1" }, l.Log);
    }

    [Fact]
    public void AReplayedReservationCountsOnlyWhenItIsStillReserved()
    {
        var l = new Scripted { OnReserve = (_, _) => new BudgetReserveOutcome("replayed", 2, null, "reserved", null, null, null) };
        var ok = Budgets.AdmitAggregateAction(l, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow);
        Assert.True(ok.Admitted);
        Assert.Equal(new[] { new BudgetReservation("principal/p1", "e1") }, ok.Reservations);
        var l2 = new Scripted { OnReserve = (_, _) => new BudgetReserveOutcome("replayed", 2, null, "committed", null, null, null) };
        var no = Budgets.AdmitAggregateAction(l2, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow);
        Assert.False(no.Admitted);
        Assert.Equal("aggregate: already committed", no.Reason);
        var l3 = new Scripted { OnReserve = (_, _) => new BudgetReserveOutcome("id_conflict", 2, null, null, null, null, null) };
        var idc = Budgets.AdmitAggregateAction(l3, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow);
        Assert.Equal("aggregate: id_conflict", idc.Reason);
        Assert.NotNull(idc.Verdict);
    }

    [Fact]
    public void AMovedKeyRepeatsFromTheTopAndStopsAtTheFirstConflict()
    {
        var l = new Scripted { OnReserve = (k, n) => k == "org/o1" && n == 1 ? new BudgetReserveOutcome("conflict", 9, null, null, null, null, null) : Reserved() };
        var r = Budgets.AdmitAggregateAction(l, Ids, new[] { Acc("a2", "principal"), Acc("a1", "org") }, null, Evt(), Allow);
        Assert.True(r.Admitted);
        Assert.Equal(2, r.Reservations!.Count);
        // the first attempt reserved the org key, saw it move and went no further; the second attempt took both
        Assert.Equal(new[]
        {
            "snap org/o1", "snap principal/p1", "reserve org/o1 v7",
            "snap org/o1", "snap principal/p1", "reserve org/o1 v7", "reserve principal/p1 v7",
        }, l.Log);
    }

    [Fact]
    public void AKeyThatKeepsMovingEndsAfterExactlyTheAttemptBound()
    {
        var l = new Scripted { OnReserve = (_, _) => new BudgetReserveOutcome("conflict", 9, null, null, null, null, null) };
        var e = Assert.Throws<BudgetLedgerError>(() => Budgets.AdmitAggregateAction(l, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow, null, 3));
        Assert.Equal("conflict_exhausted", e.Code);
        Assert.Equal("conflict_exhausted: the aggregate kept moving under this admission", e.Message);
        Assert.Equal(3, l.Log.Count(x => x.StartsWith("snap", StringComparison.Ordinal)));
        // with no bound given the default is far above that
        var l2 = new Scripted { OnReserve = (_, n) => n < 5 ? new BudgetReserveOutcome("conflict", 9, null, null, null, null, null) : Reserved() };
        Assert.True(Budgets.AdmitAggregateAction(l2, Ids, new[] { Acc("a", "principal") }, null, Evt(), Allow).Admitted);
    }

    [Fact]
    public void OnlySiteLocalAccumulatorsWithAReadableKeyGetAPreState()
    {
        D? seen = null;
        D Capture(D state) { seen = state; return new D { ["allow"] = true }; }
        var accs = new[]
        {
            Acc("local", "principal"),
            Acc("remote", "principal", holder: "sequenced"),
            Acc("keyed", "principal", key: "action.params.user"),
            Acc("keyless-param", "principal", key: "action.params.nope"),
        };
        var l = new Scripted();
        var r = Budgets.AdmitAggregateAction(l, Ids, accs, null, Evt(new D { ["amount"] = new Num("5"), ["user"] = "u1" }), Capture);
        Assert.True(r.Admitted);
        Assert.Equal(new[] { "keyed", "local" }, seen!.Keys.OrderBy(x => x, StringComparer.Ordinal).ToArray());
        Assert.NotNull(seen["keyed"]);
        Assert.NotNull(seen["local"]);
        Assert.Same(seen, r.State);
        // a key the event does not carry: that accumulator is left out of the state
        seen = null;
        Budgets.AdmitAggregateAction(new Scripted(), Ids, new[] { Acc("keyed", "principal", key: "action.params.user") }, null, Evt(), Capture);
        Assert.Empty(seen!);
    }

    [Fact]
    public void StartAggregateFailsOnTheFirstRefusal()
    {
        var res = new[] { new BudgetReservation("k1", "a"), new BudgetReservation("k2", "b"), new BudgetReservation("k3", "c") };
        var l = new Scripted { OnStart = (k, _) => new BudgetSettleOutcome(k == "k1" ? "settled" : k == "k2" ? "replayed" : "refused", 1, null) };
        Assert.False(Budgets.StartAggregate(l, res));
        Assert.Equal(new[] { "start k1 a", "start k2 b", "start k3 c" }, l.Log);
        Assert.True(Budgets.StartAggregate(l, res.Take(2)));
        var unknown = new Scripted { OnStart = (_, _) => new BudgetSettleOutcome("unknown", 1, null) };
        Assert.False(Budgets.StartAggregate(unknown, res));
    }

    [Fact]
    public void SettleAggregateCommitsOnCommittedAndOtherwiseReleasesWithTheEvidence()
    {
        var res = new[] { new BudgetReservation("k1", "a"), new BudgetReservation("k2", "b") };
        var l = new Scripted();
        var outs = Budgets.SettleAggregate(l, res, "committed");
        Assert.Equal(new[] { "commit k1 a", "commit k2 b" }, l.Log);
        Assert.Equal(new[] { "committed", "committed" }, outs.Select(o => o.Status).ToArray());
        var l2 = new Scripted();
        var ev = new D { ["sig"] = "s" };
        var rel = Budgets.SettleAggregate(l2, res, "released", r => r.Key == "k2" ? ev : new D { ["sig"] = "t" });
        Assert.Equal(new[] { "release k1 a", "release k2 b" }, l2.Log);
        Assert.Same(ev, l2.LastEvidence);
        Assert.Equal(2, rel.Count);
        var l3 = new Scripted();
        Budgets.SettleAggregate(l3, res, "released");
        Assert.Null(l3.LastEvidence);
    }
}
