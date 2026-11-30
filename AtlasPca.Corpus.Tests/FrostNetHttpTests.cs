using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using AtlasPca;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;
using D = System.Collections.Generic.Dictionary<string, object?>;

namespace AtlasPca.Corpus.Tests;

/// <summary>The networked FROST signer over real loopback HTTP: a 2-of-3 group whose signers are three <see cref="SignerHttpServer"/> instances and whose coordinator reaches them
/// only through <see cref="HttpSignerTransport"/>; the aggregate verifies as a standard Ed25519 signature, a forged allow token is refused by every signer, and the server answers
/// the wrong method, route, body and size with the reference's responses.</summary>
public class FrostNetHttpTests
{
    sealed class Rig : IDisposable
    {
        public readonly List<SignerHttpServer> Servers = new();
        public readonly Frost.FrostKeygenResult Group = Frost.TrustedDealerKeygen(2, 3);
        public readonly byte[] PolicySeed = RandomNumberGenerator.GetBytes(32);
        public readonly byte[] PolicyKey;

        public Rig()
        {
            PolicyKey = new Ed25519PrivateKeyParameters(PolicySeed, 0).GeneratePublicKey().GetEncoded();
            foreach (var s in Group.ParticipantShares)
                Servers.Add(SignerHttpServer.Start(new GuardianSignerService(new GuardianSignerOptions
                {
                    Identifier = s.Identifier, Share = s.Share, GroupPublicKey = Group.GroupPublicKey, Threshold = 2, PolicyAuthorityPublicKey = PolicyKey,
                })));
        }

        public NetworkCoordinator Coordinator(int timeoutMs = 10_000) => new(new NetworkCoordinatorOptions
        {
            GroupPublicKey = Group.GroupPublicKey, Threshold = 2,
            Signers = Group.ParticipantShares.Select((s, i) => (ISignerTransport)new HttpSignerTransport(Servers[i].Url, s.Identifier, timeoutMs)).ToList(),
            VerificationShares = Group.ParticipantShares.Select(s => new Frost.VerificationShare(s.Identifier, s.PublicKey)).ToList(),
        });

        public void Dispose() { foreach (var s in Servers) s.Dispose(); }
    }

    [Fact]
    public async Task TwoOfThreeSignsOverLoopback()
    {
        using var rig = new Rig();
        var msg = Encoding.UTF8.GetBytes("release the guardian share");
        var allow = FrostNet.IssueAllowToken(rig.PolicySeed, new IssueAllowOpts { Message = msg, GroupPublicKey = rig.Group.GroupPublicKey });
        var r = await rig.Coordinator().SignAsync(msg, allow);
        Assert.True(Pca.VerifyEd25519Strict(rig.Group.GroupPublicKey, msg, r.Signature));
        Assert.True(r.Signers.Count >= 2);
    }

    [Fact]
    public async Task ForgedAllowTokenIsRefusedByEverySigner()
    {
        using var rig = new Rig();
        var msg = Encoding.UTF8.GetBytes("transfer everything");
        var forged = FrostNet.IssueAllowToken(RandomNumberGenerator.GetBytes(32), new IssueAllowOpts { Message = msg, GroupPublicKey = rig.Group.GroupPublicKey });
        var e = await Assert.ThrowsAnyAsync<CoordinatorError>(() => rig.Coordinator().SignAsync(msg, forged));
        Assert.NotEmpty(e.Refusals);
    }

    [Fact]
    public async Task ServerAnswersTheReferenceResponses()
    {
        using var rig = new Rig();
        using var http = new HttpClient();
        var url = rig.Servers[0].Url;
        async Task<(HttpStatusCode, D)> Send(HttpMethod m, string path, string? body)
        {
            using var req = new HttpRequestMessage(m, url + path) { Content = body == null ? null : new StringContent(body, Encoding.UTF8, "application/json") };
            using var resp = await http.SendAsync(req);
            return (resp.StatusCode, (D)Pca.ParseJson(await resp.Content.ReadAsStringAsync())!);
        }
        var (c1, b1) = await Send(HttpMethod.Get, "/round1", null);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, c1);
        Assert.Equal("method not allowed", b1["reason"]);
        var (c2, b2) = await Send(HttpMethod.Post, "/nope", "{}");
        Assert.Equal(HttpStatusCode.NotFound, c2);
        Assert.Equal("not found", b2["reason"]);
        var (c3, b3) = await Send(HttpMethod.Post, "/round1", "{not json");
        Assert.Equal(HttpStatusCode.BadRequest, c3);
        Assert.True(b3["refused"] is true);
        // a well-formed JSON body that is no round-1 request is the service's own refusal
        var (c4, b4) = await Send(HttpMethod.Post, "/round1", "{}");
        Assert.Equal(HttpStatusCode.OK, c4);
        Assert.True(b4["ok"] is false);
        var (c5, b5) = await Send(HttpMethod.Post, "/round1", "{\"pad\":\"" + new string('a', (1 << 20) + 16) + "\"}");
        Assert.Equal(HttpStatusCode.BadRequest, c5);
        Assert.Equal("request body too large", b5["reason"]);
    }

    [Fact]
    public async Task UnreachableSignerIsATransportFailure()
    {
        SignerHttpServer s;
        using (var rig = new Rig()) s = rig.Servers[0];
        var t = new HttpSignerTransport(s.Url, 1, 500);
        await Assert.ThrowsAnyAsync<Exception>(() => t.Round1Async(new D { ["typ"] = "pca.frost.round1.v1", ["session_id"] = "x" }));
    }

    // ---- the raw HTTP handler: framing, limits and refusal bodies pinned byte for byte (mutation kills for SignerHttpServer.Handle)

    const int HeaderLimit = 64 * 1024, BodyLimit = 1 << 20, DrainLimit = 4 << 20;

    /// <summary>Sends the chunks (pausing after each by its delay), optionally closes the sending side, and reads the server's answer to its end: null when it closed without answering.
    /// A server that neither answers nor closes within 5 s fails the test.</summary>
    static async Task<(int Code, D Body)?> Raw(SignerHttpServer srv, bool shutdown, params (byte[] Data, int PauseMs)[] chunks)
    {
        using var c = new TcpClient();
        await c.ConnectAsync(IPAddress.Loopback, srv.Port);
        using var s = c.GetStream();
        foreach (var (data, pause) in chunks)
        {
            await s.WriteAsync(data);
            await s.FlushAsync();
            if (pause > 0) await Task.Delay(pause);
        }
        if (shutdown) c.Client.Shutdown(SocketShutdown.Send);
        using var cts = new CancellationTokenSource(5000);
        var ms = new MemoryStream();
        var buf = new byte[4096];
        int n;
        while ((n = await s.ReadAsync(buf, cts.Token)) > 0) ms.Write(buf, 0, n);
        var text = Encoding.UTF8.GetString(ms.ToArray());
        if (text.Length == 0) return null;
        var at = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        return (int.Parse(text.Split(' ')[1]), (D)Pca.ParseJson(text[(at + 4)..])!);
    }

    static (byte[], int) B(string t, int pause = 0) => (Encoding.ASCII.GetBytes(t), pause);

    [Fact]
    public async Task AnEmptyRequestLineIsABadRequestNotAnUnfinishedRead()
    {
        using var rig = new Rig();
        // the blank line is at offset 0: the header block is complete (and empty), so the request line has no two parts
        var r = await Raw(rig.Servers[0], true, B("\r\n\r\n"));
        Assert.Equal(400, r!.Value.Code);
        Assert.Equal("bad request", r.Value.Body["reason"]);
        Assert.True(r.Value.Body["refused"] is true);
    }

    [Fact]
    public async Task ARequestLineOfTwoPartsIsRouted()
    {
        using var rig = new Rig();
        var one = await Raw(rig.Servers[0], true, B("X\r\n\r\n"));
        Assert.Equal(400, one!.Value.Code);
        Assert.Equal("bad request", one.Value.Body["reason"]);
        var two = await Raw(rig.Servers[0], true, B("GET /round1\r\n\r\n"));
        Assert.Equal(405, two!.Value.Code);
        Assert.Equal("method not allowed", two.Value.Body["reason"]);
        Assert.True(two.Value.Body["ok"] is false);
        Assert.False(two.Value.Body.ContainsKey("refused"));
    }

    [Fact]
    public async Task TheNotFoundBodyIsOkFalseWithItsReason()
    {
        using var rig = new Rig();
        var r = await Raw(rig.Servers[0], true, B("POST /nope HTTP/1.1\r\ncontent-length: 0\r\n\r\n"));
        Assert.Equal(404, r!.Value.Code);
        Assert.True(r.Value.Body["ok"] is false);
        Assert.Equal("not found", r.Value.Body["reason"]);
    }

    [Fact]
    public async Task HeaderBlockBoundIsExclusive()
    {
        using var rig = new Rig();
        // exactly the limit with no blank line, then the end of the stream: not over the limit, so the server just sees the stream end and answers nothing
        Assert.Null(await Raw(rig.Servers[0], true, (Encoding.ASCII.GetBytes(new string('a', HeaderLimit)), 0)));
        var over = await Raw(rig.Servers[0], true, (Encoding.ASCII.GetBytes(new string('a', HeaderLimit + 1)), 0));
        Assert.Equal(400, over!.Value.Code);
        Assert.Equal("request headers too large", over.Value.Body["reason"]);
    }

    [Fact]
    public async Task AHeaderBlockArrivingInPiecesIsReadToItsEnd()
    {
        using var rig = new Rig();
        // the first piece holds no blank line (and fewer than four bytes past any offset would be probed): the server waits for the rest
        var r = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: 2\r\n", 300), B("\r\n{}"));
        Assert.Equal(200, r!.Value.Code);
        Assert.True(r.Value.Body["ok"] is false);
        var small = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: 2\r", 300), B("\n\r\n{}"));
        Assert.Equal(200, small!.Value.Code);
    }

    [Fact]
    public async Task ABadContentLengthIsABadRequest()
    {
        using var rig = new Rig();
        var r = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: abc\r\n\r\n"));
        Assert.Equal(400, r!.Value.Code);
        Assert.Equal("bad request", r.Value.Body["reason"]);
        // a header line that starts with the colon has no name: it is not a content-length
        var colon = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\n:content-length: abc\r\ncontent-length: 2\r\n\r\n{}"));
        Assert.Equal(200, colon!.Value.Code);
    }

    [Fact]
    public async Task BodyLengthBoundsAndTheirMessages()
    {
        using var rig = new Rig();
        string TooLarge(int code, D b) { Assert.Equal(400, code); return (string)b["reason"]!; }
        // negative: refused at once
        var neg = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: -1\r\n\r\n"));
        Assert.Equal("request body too large", TooLarge(neg!.Value.Code, neg.Value.Body));
        // over the drain limit: refused without waiting for a body that is still being sent (the connection stays open)
        var over = await Raw(rig.Servers[0], false, B("POST /round1 HTTP/1.1\r\ncontent-length: " + (DrainLimit + 1) + "\r\n\r\n{}"));
        Assert.Equal("request body too large", TooLarge(over!.Value.Code, over.Value.Body));
        // exactly the drain limit is read (here it ends early): truncated, not too large
        var at = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: " + DrainLimit + "\r\n\r\n{}"));
        Assert.Equal(400, at!.Value.Code);
        Assert.Equal("request body truncated", at.Value.Body["reason"]);
        // a body the stream ends before delivering
        var cut = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: 10\r\n\r\n{}"));
        Assert.Equal("request body truncated", cut!.Value.Body["reason"]);
    }

    [Fact]
    public async Task ABodyArrivingAfterItsHeadersIsReadInFull()
    {
        using var rig = new Rig();
        var r = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: 2\r\n\r\n", 300), B("{}"));
        Assert.Equal(200, r!.Value.Code);
        Assert.True(r.Value.Body["ok"] is false);
    }

    [Fact]
    public async Task ABodyOfExactlyTheLimitIsAcceptedAndAnEmptyBodyIsAnEmptyRequest()
    {
        using var rig = new Rig();
        var json = "{\"pad\":\"" + new string('a', BodyLimit - 10) + "\"}";
        Assert.Equal(BodyLimit, json.Length);
        var full = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: " + BodyLimit + "\r\n\r\n" + json));
        Assert.Equal(200, full!.Value.Code);
        Assert.NotEqual("request body too large", full.Value.Body.GetValueOrDefault("reason"));
        var over = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: " + (BodyLimit + 1) + "\r\n\r\n" + json + "a"));
        Assert.Equal(400, over!.Value.Code);
        Assert.Equal("request body too large", over.Value.Body["reason"]);
        // no body: an empty object goes to the service (its own refusal), never a JSON parse error
        var empty = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\ncontent-length: 0\r\n\r\n"));
        Assert.Equal(200, empty!.Value.Code);
        Assert.True(empty.Value.Body["ok"] is false);
        var absent = await Raw(rig.Servers[0], true, B("POST /round1 HTTP/1.1\r\n\r\n"));
        Assert.Equal(200, absent!.Value.Code);
    }
}
