# Support Agent Protocol — C# / .NET SDK (`SupportAgentProtocol.Sdk`)

Zero-dependency Apache-2.0 **.NET / C# SDK** for making any Support or SRE AI agent built with **Microsoft Agent Framework**, **Semantic Kernel**, **Azure Functions**, or **ASP.NET Core** **OSAP v1.0 Level 2/3 compliant**.

## Features
* **Zero third-party dependencies** — pure `System.Text.Json`, `System.Security.Cryptography`, and `System.Net.Http`.
* **Cross-language SHA-256 parity** — `OsapManifest.ComputeFingerprint()` matches `python-sdk` and `typescript-sdk` byte-for-byte.
* **Per-agent authentication** — OIDC workload Bearer token (Entra Managed Identity / FIC), revocable per-agent Bearer token, or timed per-agent HMAC-SHA256 + timestamp + replay nonce.
* **6 agent-side wire operations** — `AcquireLeaseAsync`, `ReleaseLeaseAsync`, `SubmitFindingAsync` (by `caseReference` or `targetResource`), `ProposeActionAsync`, `HandoffCapsuleAsync`, and `GetTrustReceiptAsync`.
* **Fail-safe error handling** — typed `OsapContainedException` (auto-halts client on `403 CONTAINED`), `OsapStaleFenceException`, `OsapLockConflictException`, and `OsapRawShellForbiddenException`.

## Quickstart

```csharp
using SupportAgentProtocol.Sdk;

var manifest = OsapManifest.Create(
    agentId: "contoso.orders-sre",
    agentName: "orders-sre-analyst",
    vendor: "Contoso Cloud SRE",
    provider: "microsoft_foundry",
    agentVersion: "1.0.0",
    endpoint: "https://contoso-foundry.services.ai.azure.com/api/projects/orders-prod",
    authMode: "entra_federated",
    allowedResources: ["orders-*"],
    capabilities: ["apps.probe_health", "apps.restart_revision"]
);

using var client = new OsapClient(
    baseUrl: "https://control-plane.example.com",
    tenantId: "tenant_example",
    agentKey: "orders-sre-analyst",
    hmacSecret: Environment.GetEnvironmentVariable("OSAP_AGENT_SECRET")!
);

var result = await client.ProposeActionAsync(new OsapActionProposal
{
    AgentKey = "orders-sre-analyst",
    Capability = "apps.restart_revision",
    TargetResource = "orders-api",
    Arguments = new Dictionary<string, object?> { ["app_name"] = "orders-api" },
    Rationale = "HTTP 503 worker_pool_wedged confirmed by live runner probe.",
    RollbackPlan = "Shift 100% traffic to prior healthy revision via rollback token.",
    CaseReference = "INC0091201"
});
```

## Make One Approved Change Yourself (v1.1)

With a permit, your agent makes an approved change with its own tools. It has no write access before the approval and none afterwards.

```csharp
var permitId = result.RootElement.GetProperty("permit_id").GetString()!;
using var status = await client.GetPermitStatusAsync(permitId, waitSeconds: 20);   // repeat until it is open
if (OsapClient.MayChangeNow(status.RootElement))
{
    // Make exactly the approved change here, and only until "until".
    await client.ReportDoneAsync(permitId, "Restarted it.");                       // the access closes at once
}
```

## Build & Test

```bash
dotnet build src/SupportAgentProtocol.Sdk/SupportAgentProtocol.Sdk.csproj
dotnet run --project tests/SupportAgentProtocol.Sdk.Tests/SupportAgentProtocol.Sdk.Tests.csproj
```
