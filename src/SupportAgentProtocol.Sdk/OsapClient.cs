using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SupportAgentProtocol.Sdk;

public sealed class OsapClient : IDisposable
{
    private readonly string _baseUrl;
    private readonly string _tenantId;
    private readonly string _agentKey;
    private readonly string? _hmacSecret;
    private readonly string? _oidcBearerToken;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public bool IsContained { get; private set; }

    public OsapClient(
        string baseUrl,
        string tenantId,
        string agentKey,
        string? hmacSecret = null,
        string? oidcBearerToken = null,
        HttpClient? httpClient = null)
    {
        if (string.IsNullOrWhiteSpace(hmacSecret) && string.IsNullOrWhiteSpace(oidcBearerToken))
        {
            throw new ArgumentException("OsapClient requires either hmacSecret or oidcBearerToken (shared API keys are forbidden).");
        }
        _baseUrl = baseUrl.TrimEnd('/');
        _tenantId = tenantId;
        _agentKey = agentKey;
        _hmacSecret = hmacSecret;
        _oidcBearerToken = oidcBearerToken;
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            // Never auto-follow redirects (SSRF / credential-leak defense)
            _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                Timeout = TimeSpan.FromSeconds(30),
            };
            _ownsHttp = true;
        }
    }

    public static Dictionary<string, string> SignRequestHeaders(string agentKey, string secret, byte[] rawBody)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
        var prefix = Encoding.UTF8.GetBytes($"{ts}.");
        var material = new byte[prefix.Length + rawBody.Length];
        Buffer.BlockCopy(prefix, 0, material, 0, prefix.Length);
        Buffer.BlockCopy(rawBody, 0, material, prefix.Length, rawBody.Length);
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var sig = Convert.ToHexString(hmac.ComputeHash(material)).ToLowerInvariant();
        return new Dictionary<string, string>
        {
            ["X-OSAP-Agent"] = agentKey,
            ["X-OSAP-Timestamp"] = ts,
            ["X-OSAP-Nonce"] = nonce,
            ["X-OSAP-Signature"] = $"sha256={sig}",
        };
    }

    public Task<JsonDocument> AcquireLeaseAsync(
        string resourceKey,
        string proposedAction,
        string caseReference = "",
        int leaseSeconds = 90,
        CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            agent_key = _agentKey,
            resource_key = resourceKey,
            proposed_action = proposedAction,
            case_reference = caseReference,
            lease_seconds = leaseSeconds,
        };
        return SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/leases/acquire", payload, cancellationToken);
    }

    public Task<JsonDocument> ReleaseLeaseAsync(string lockId, bool promoteQueued = false, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/leases/{Uri.EscapeDataString(lockId)}/release", new { agent_key = _agentKey, promote_queued = promoteQueued }, cancellationToken);

    public Task<JsonDocument> SubmitFindingAsync(
        string caseReference,
        string summary,
        double confidence = 0.8,
        IEnumerable<string>? observations = null,
        string vendor = "",
        string targetResource = "",
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(caseReference) && string.IsNullOrWhiteSpace(targetResource))
        {
            throw new ArgumentException("SubmitFindingAsync requires caseReference or targetResource.");
        }
        var payload = new Dictionary<string, object?>
        {
            ["agent_key"] = _agentKey,
            ["vendor"] = vendor,
            ["summary"] = summary,
            ["confidence"] = confidence,
            ["observations"] = (observations ?? Array.Empty<string>()).ToArray(),
            ["trust"] = "untrusted_external_agent_output",
        };
        if (!string.IsNullOrWhiteSpace(caseReference))
        {
            payload["case_reference"] = caseReference;
        }
        if (!string.IsNullOrWhiteSpace(targetResource))
        {
            payload["target_resource"] = targetResource;
        }
        return SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/findings", payload, cancellationToken);
    }

    public Task<JsonDocument> ProposeActionAsync(OsapActionProposal proposal, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/actions/propose", proposal, cancellationToken);

    /// <summary>May this agent make its approved change now? (OSAP v1.1)</summary>
    public Task<JsonDocument> GetPermitStatusAsync(string permitId, int waitSeconds = 0, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Get, $"/osap/v1/{_tenantId}/permits/{Uri.EscapeDataString(permitId)}{(waitSeconds > 0 ? $"?wait={Math.Min(20, waitSeconds)}" : "")}", null, cancellationToken);

    /// <summary>End the permit. The access closes at once. Call it also when the change was not made. (OSAP v1.1)</summary>
    public Task<JsonDocument> ReportDoneAsync(string permitId, string note = "", CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/permits/{Uri.EscapeDataString(permitId)}/done", new { note }, cancellationToken);

    /// <summary>True only while the agent's own permit is open. Check it right before the change. (OSAP v1.1)</summary>
    public static bool MayChangeNow(JsonElement status, DateTimeOffset? now = null)
        => status.TryGetProperty("may_change_now", out var may) && may.ValueKind == JsonValueKind.True
            && status.TryGetProperty("state", out var state) && state.ValueKind == JsonValueKind.String && state.GetString() == "open"
            && status.TryGetProperty("until", out var until) && until.ValueKind == JsonValueKind.String && until.TryGetDateTimeOffset(out var end)
            && (now ?? DateTimeOffset.UtcNow) < end;

    public Task<JsonDocument> HandoffCapsuleAsync(object capsule, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Post, $"/osap/v1/{_tenantId}/capsules/handoff", capsule, cancellationToken);

    public Task<JsonDocument> GetTrustReceiptAsync(string caseReference, CancellationToken cancellationToken = default)
        => SendJsonAsync(HttpMethod.Get, $"/osap/v1/{_tenantId}/receipts/{Uri.EscapeDataString(caseReference)}", null, cancellationToken);

    private async Task<JsonDocument> SendJsonAsync(HttpMethod method, string path, object? payload, CancellationToken cancellationToken)
    {
        if (IsContained && method != HttpMethod.Get)
        {
            throw new OsapContainedException(403, "Agent already halted by OSAP kill-switch.");
        }
        var raw = payload is not null ? JsonSerializer.SerializeToUtf8Bytes(payload) : Array.Empty<byte>();
        using var req = new HttpRequestMessage(method, $"{_baseUrl}{path}");
        if (method != HttpMethod.Get)
        {
            req.Content = new ByteArrayContent(raw);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        }
        if (!string.IsNullOrWhiteSpace(_hmacSecret))
        {
            foreach (var kv in SignRequestHeaders(_agentKey, _hmacSecret, raw))
            {
                req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
        }
        else if (!string.IsNullOrWhiteSpace(_oidcBearerToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _oidcBearerToken);
            req.Headers.TryAddWithoutValidation("X-OSAP-Agent", _agentKey);
        }

        using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var code = (int)resp.StatusCode;
            if (text.Contains("CONTAINED", StringComparison.OrdinalIgnoreCase) || text.Contains("EXTERNAL_AGENT_BLOCKED", StringComparison.OrdinalIgnoreCase))
            {
                IsContained = true;
                throw new OsapContainedException(code, text);
            }
            if (text.Contains("STALE_FENCE", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapStaleFenceException(code, text);
            }
            if (text.Contains("LOCK_CONFLICT", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapLockConflictException(code, text);
            }
            if (text.Contains("RAW_SHELL_FORBIDDEN", StringComparison.OrdinalIgnoreCase))
            {
                throw new OsapRawShellForbiddenException(code, text);
            }
            throw new OsapException(code, "OSAP_ERROR", text);
        }
        return JsonDocument.Parse(string.IsNullOrWhiteSpace(text) ? "{}" : text);
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
