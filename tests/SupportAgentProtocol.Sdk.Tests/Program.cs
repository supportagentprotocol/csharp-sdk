using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SupportAgentProtocol.Sdk;

static void Assert(bool cond, string message)
{
    if (!cond) throw new InvalidOperationException($"TEST FAILED: {message}");
}

// Test 1: Byte-for-byte SHA-256 parity with python-sdk and typescript-sdk!
var fp = OsapManifest.ComputeFingerprint(
    provider: "microsoft_foundry",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod/",
    agentName: "orders-sre-analyst",
    agentVersion: "1.0.0",
    authMode: "entra_federated",
    capabilities: ["apps.update_env_vars", "apps.probe_health", "apps.diff_env_config", "apps.restart_revision"]
);
const string expectedPythonTsHash = "7e01a081178595a5ce9c81bdb60a3f776721060407d0a4a2fb108b422afa2374";
Assert(fp == expectedPythonTsHash, $"Cross-language SHA-256 mismatch: expected {expectedPythonTsHash}, got {fp}");
Console.WriteLine("[PASS] Test 1: C# manifest_fingerprint matches Python & TypeScript byte-for-byte");

// Test 2: Manifest defaults & HMAC header signing
var manifest = OsapManifest.Create(
    agentId: "contoso.orders-sre",
    agentName: "orders-sre-analyst",
    vendor: "Contoso",
    provider: "microsoft_foundry",
    agentVersion: "1.0.0",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    allowedResources: ["orders-*"],
    capabilities: ["apps.probe_health", "apps.restart_revision"]
);
Assert(manifest.OsapVersion == "1.0" && manifest.WritePosture == "zero_direct_write", "Manifest defaults invalid");
var sampleBody = Encoding.UTF8.GetBytes("{\"capability\":\"apps.restart_revision\"}");
var hdrs = OsapClient.SignRequestHeaders("orders-sre-analyst", "cs-secret-1", sampleBody);
using (var h = new HMACSHA256(Encoding.UTF8.GetBytes("cs-secret-1")))
{
    var prefix = Encoding.UTF8.GetBytes($"{hdrs["X-OSAP-Timestamp"]}.");
    var mat = prefix.Concat(sampleBody).ToArray();
    var expectedSig = "sha256=" + Convert.ToHexString(h.ComputeHash(mat)).ToLowerInvariant();
    Assert(hdrs["X-OSAP-Signature"] == expectedSig, "HMAC-SHA256 mismatch");
    Assert(hdrs["X-OSAP-Agent"] == "orders-sre-analyst", "X-OSAP-Agent mismatch");
}
Console.WriteLine("[PASS] Test 2: Manifest builder & per-agent HMAC-SHA256 signing verified");

// Test 3: Live local HTTP test verifying RAW_SHELL_FORBIDDEN, pending_approval, and <1s CONTAINED halt!
int GetFreePort()
{
    using var l = new TcpListener(IPAddress.Loopback, 0);
    l.Start();
    return ((IPEndPoint)l.LocalEndpoint).Port;
}

var port = GetFreePort();
var prefixUrl = $"http://127.0.0.1:{port}/";
using var listener = new HttpListener();
listener.Prefixes.Add(prefixUrl);
listener.Start();

var contained = false;
var cts = new CancellationTokenSource();
var serverTask = Task.Run(async () =>
{
    while (!cts.IsCancellationRequested)
    {
        HttpListenerContext ctx;
        try { ctx = await listener.GetContextAsync(); } catch { break; }
        using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
        var raw = await reader.ReadToEndAsync();
        var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(raw) ? "{}" : raw);
        int code;
        string respJson;
        if (contained)
        {
            code = 403;
            respJson = "{\"error\":\"CONTAINED\"}";
        }
        else if (doc.RootElement.TryGetProperty("capability", out var cProp) && (cProp.GetString() ?? "").StartsWith("az "))
        {
            code = 403;
            respJson = "{\"error\":\"RAW_SHELL_FORBIDDEN\"}";
        }
        else
        {
            code = 200;
            respJson = "{\"ok\":true,\"status\":\"pending_approval\",\"self_approval_permitted\":false,\"fence_version\":1}";
        }
        var outBytes = Encoding.UTF8.GetBytes(respJson);
        ctx.Response.StatusCode = code;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.OutputStream.WriteAsync(outBytes);
        ctx.Response.Close();
    }
});

try
{
    using var client = new OsapClient($"http://127.0.0.1:{port}", "t1", "orders-sre", hmacSecret: "cs-secret-1");

    // 3a: Raw shell -> OsapRawShellForbiddenException
    var gotShellBlock = false;
    try
    {
        await client.ProposeActionAsync(new OsapActionProposal
        {
            AgentKey = "orders-sre",
            Capability = "az containerapp delete --name orders-api",
            TargetResource = "orders-api",
            Rationale = "force",
            RollbackPlan = "none",
        });
    }
    catch (OsapRawShellForbiddenException) { gotShellBlock = true; }
    Assert(gotShellBlock, "Expected OsapRawShellForbiddenException");

    // 3b: Valid bounded proposal -> pending_approval (no self-approval)
    using var prop = await client.ProposeActionAsync(new OsapActionProposal
    {
        AgentKey = "orders-sre",
        Capability = "apps.restart_revision",
        TargetResource = "orders-api",
        Arguments = new Dictionary<string, object?> { ["app_name"] = "orders-api" },
        Rationale = "HTTP 503 confirmed",
        RollbackPlan = "Shift traffic back",
    });
    Assert(prop.RootElement.GetProperty("status").GetString() == "pending_approval", "Expected pending_approval");
    Assert(!prop.RootElement.GetProperty("self_approval_permitted").GetBoolean(), "Self-approval must be false");

    // 3c: Kill-switch -> OsapContainedException & IsContained == true
    contained = true;
    var gotContained = false;
    try
    {
        await client.ProposeActionAsync(new OsapActionProposal
        {
            AgentKey = "orders-sre",
            Capability = "apps.restart_revision",
            TargetResource = "orders-api",
            Rationale = "retry",
            RollbackPlan = "n/a",
        });
    }
    catch (OsapContainedException) { gotContained = true; }
    Assert(gotContained && client.IsContained, "Expected OsapContainedException and IsContained=true");
    Console.WriteLine("[PASS] Test 3: Live HTTP RAW_SHELL_FORBIDDEN, pending_approval, and CONTAINED halt verified");
}
finally
{
    cts.Cancel();
    listener.Stop();
    await serverTask;
}

// Test 4: Permit rule (v1.1): change something only while the agent's own permit is open
bool May(string json) => OsapClient.MayChangeNow(JsonDocument.Parse(json).RootElement, new DateTimeOffset(2026, 12, 25, 10, 0, 0, TimeSpan.Zero));
Assert(May("""{"state":"open","may_change_now":true,"until":"2026-12-25T10:10:00Z"}"""), "An open permit allows the change");
foreach (var no in new[]
{
    """{"state":"open","may_change_now":true,"until":"2026-12-25T10:00:00Z"}""",
    """{"state":"open","may_change_now":true}""",
    """{"state":"closing","may_change_now":true,"until":"2026-12-25T10:10:00Z"}""",
    """{"state":"waiting_for_approval","may_change_now":false}""",
    "{}",
})
{
    Assert(!May(no), $"No change is allowed for {no}");
}
Console.WriteLine("[PASS] Test 4: Permit rule verified");

Console.WriteLine("All 4 C# OSAP SDK tests passed.");
