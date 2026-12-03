using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace SupportAgentProtocol.Sdk;

public sealed class OsapActionProposal
{
    [JsonPropertyName("agent_key")]
    public required string AgentKey { get; init; }

    [JsonPropertyName("capability")]
    public required string Capability { get; init; }

    [JsonPropertyName("target_resource")]
    public required string TargetResource { get; init; }

    [JsonPropertyName("arguments")]
    public Dictionary<string, object?> Arguments { get; init; } = new();

    [JsonPropertyName("rationale")]
    public required string Rationale { get; init; }

    [JsonPropertyName("rollback_plan")]
    public required string RollbackPlan { get; init; }

    [JsonPropertyName("case_reference")]
    public string CaseReference { get; init; } = string.Empty;

    [JsonPropertyName("stop_conditions")]
    public List<string> StopConditions { get; init; } = new();

    [JsonPropertyName("idempotency_key")]
    public string IdempotencyKey { get; init; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
}

public class OsapException : Exception
{
    public int StatusCode { get; }
    public string ErrorCode { get; }

    public OsapException(int statusCode, string errorCode, string message)
        : base($"HTTP {statusCode} {errorCode}: {message}")
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
    }
}

public sealed class OsapContainedException(int statusCode, string message)
    : OsapException(statusCode, "CONTAINED", message);

public sealed class OsapStaleFenceException(int statusCode, string message)
    : OsapException(statusCode, "STALE_FENCE", message);

public sealed class OsapLockConflictException(int statusCode, string message)
    : OsapException(statusCode, "LOCK_CONFLICT", message);

public sealed class OsapRawShellForbiddenException(int statusCode, string message)
    : OsapException(statusCode, "RAW_SHELL_FORBIDDEN", message);
