using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SupportAgentProtocol.Sdk;

public sealed class OsapManifest
{
    [JsonPropertyName("osap_version")]
    public string OsapVersion { get; init; } = "1.0";

    [JsonPropertyName("agent_id")]
    public required string AgentId { get; init; }

    [JsonPropertyName("agent_name")]
    public required string AgentName { get; init; }

    [JsonPropertyName("vendor")]
    public required string Vendor { get; init; }

    [JsonPropertyName("provider")]
    public required string Provider { get; init; }

    [JsonPropertyName("agent_version")]
    public required string AgentVersion { get; init; }

    [JsonPropertyName("endpoint")]
    public required string Endpoint { get; init; }

    [JsonPropertyName("auth_mode")]
    public string AuthMode { get; init; } = "entra_federated";

    [JsonPropertyName("write_posture")]
    public string WritePosture { get; init; } = "zero_direct_write";

    [JsonPropertyName("data_residency")]
    public string DataResidency { get; init; } = "global";

    [JsonPropertyName("conformance_level")]
    public int ConformanceLevel { get; init; } = 2;

    [JsonPropertyName("allowed_resources")]
    public IReadOnlyList<string> AllowedResources { get; init; } = Array.Empty<string>();

    [JsonPropertyName("capabilities")]
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();

    [JsonPropertyName("supports_kill_switch")]
    public bool SupportsKillSwitch { get; init; } = true;

    [JsonPropertyName("supports_continuity_capsule")]
    public bool SupportsContinuityCapsule { get; init; }

    [JsonPropertyName("manifest_fingerprint")]
    public required string ManifestFingerprint { get; init; }

    private static readonly JsonSerializerOptions CanonicalOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    /// <summary>
    /// Computes the normative OSAP v1.0 Section 3.1 canonical SHA-256 fingerprint.
    /// Produces byte-for-byte identical output to python-sdk and typescript-sdk.
    /// </summary>
    public static string ComputeFingerprint(
        string provider,
        string endpoint,
        string agentName,
        string agentVersion,
        string authMode,
        IEnumerable<string>? capabilities)
    {
        var sortedCaps = (capabilities ?? Array.Empty<string>())
            .Select(c => (c ?? string.Empty).Trim())
            .Where(c => c.Length > 0)
            .OrderBy(c => c, StringComparer.Ordinal)
            .ToArray();

        // Keys emitted in exact alphabetical order matching Python json.dumps(sort_keys=True, separators=(",",":"))
        var canonicalObj = new Dictionary<string, object>
        {
            ["agent_name"] = (agentName ?? string.Empty).Trim(),
            ["agent_version"] = (agentVersion ?? string.Empty).Trim(),
            ["auth_mode"] = (authMode ?? string.Empty).Trim().ToLowerInvariant(),
            ["capabilities"] = sortedCaps,
            ["endpoint"] = (endpoint ?? string.Empty).Trim().TrimEnd('/').ToLowerInvariant(),
            ["provider"] = (provider ?? string.Empty).Trim().ToLowerInvariant(),
        };

        var canonicalJson = JsonSerializer.Serialize(canonicalObj, CanonicalOptions);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static object? CanonicalizeValue(object? value) => value switch
    {
        IDictionary<string, object?> dict => dict
            .OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .ToDictionary(kv => kv.Key, kv => CanonicalizeValue(kv.Value)),
        System.Collections.IDictionary nonGeneric => nonGeneric.Keys.Cast<object>()
            .Select(k => k.ToString() ?? string.Empty)
            .OrderBy(k => k, StringComparer.Ordinal)
            .ToDictionary(k => k, k => CanonicalizeValue(nonGeneric[k])),
        IEnumerable<object?> seq when value is not string => seq.Select(CanonicalizeValue).ToArray(),
        _ => value,
    };

    /// <summary>
    /// Computes the normative OSAP v1.0 Section 3.4 canonical SHA-256 of proposal arguments.
    /// Produces byte-for-byte identical output to python-sdk and typescript-sdk.
    /// </summary>
    public static string ComputeArgumentsSha256(IDictionary<string, object?>? arguments)
    {
        var canonicalObj = CanonicalizeValue(arguments ?? new Dictionary<string, object?>());
        var canonicalJson = JsonSerializer.Serialize(canonicalObj, CanonicalOptions);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static OsapManifest Create(
        string agentId,
        string agentName,
        string vendor,
        string provider,
        string agentVersion,
        string endpoint,
        string authMode = "entra_federated",
        string writePosture = "zero_direct_write",
        string dataResidency = "global",
        int conformanceLevel = 2,
        IEnumerable<string>? allowedResources = null,
        IEnumerable<string>? capabilities = null,
        bool supportsKillSwitch = true,
        bool supportsContinuityCapsule = false)
    {
        var cleanEndpoint = endpoint.Trim().TrimEnd('/');
        var capList = (capabilities ?? Array.Empty<string>()).ToArray();
        return new OsapManifest
        {
            AgentId = agentId,
            AgentName = agentName,
            Vendor = vendor,
            Provider = provider,
            AgentVersion = agentVersion,
            Endpoint = cleanEndpoint,
            AuthMode = authMode,
            WritePosture = writePosture,
            DataResidency = dataResidency,
            ConformanceLevel = conformanceLevel,
            AllowedResources = (allowedResources ?? Array.Empty<string>()).ToArray(),
            Capabilities = capList,
            SupportsKillSwitch = supportsKillSwitch,
            SupportsContinuityCapsule = supportsContinuityCapsule,
            ManifestFingerprint = ComputeFingerprint(provider, cleanEndpoint, agentName, agentVersion, authMode, capList),
        };
    }
}
