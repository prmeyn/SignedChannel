using System.Diagnostics.CodeAnalysis;

namespace SignedChannel;

/// <summary>
/// One complete set of algorithms a session uses, named by a single id. The browser names its suite
/// inside the signed handshake, so it cannot be swapped in transit, and every part of it is pinned:
/// a client cannot pair a strong signature with a weak key.
/// </summary>
/// <param name="Id">Wire name of the suite.</param>
/// <param name="SigningCurve">JWK <c>crv</c> the verifying key must have.</param>
/// <param name="SignatureHashAlgorithm">Hash every signature must use.</param>
/// <param name="EncryptionAlgorithm">JWK <c>alg</c> the encryption key must have; it wraps the per-message AES key.</param>
public sealed record ChannelSuite(string Id, string SigningCurve, string SignatureHashAlgorithm, string EncryptionAlgorithm);

/// <summary>
/// The suites this version of the protocol knows. Hosts can switch suites off
/// (<see cref="SignedChannelOptions.AllowedSuites"/>) but not add one: a suite is part of the
/// protocol, and the browser client hard-codes the same definitions.
/// </summary>
public static class ChannelSuites
{
    /// <summary>
    /// <c>"sc2"</c>: ECDSA P-384 with SHA-512 signatures; server→browser data in a PublicKeyUtils
    /// <c>HybridEnvelope</c> (AES-256-GCM, its key wrapped with RSA-OAEP-256 to a key of at least
    /// 2048 bits). The only suite since 10.10.0, when the suite field was introduced.
    /// </summary>
    public static readonly ChannelSuite Sc2 = new("sc2", "P-384", ChannelCrypto.SignatureHashAlgorithm, "RSA-OAEP-256");

    /// <summary>Every known suite, by id.</summary>
    public static IReadOnlyDictionary<string, ChannelSuite> All { get; } =
        new Dictionary<string, ChannelSuite>(StringComparer.Ordinal) { [Sc2.Id] = Sc2 };

    /// <summary>Looks up a suite by its exact wire id.</summary>
    public static bool TryGet(string? id, [NotNullWhen(true)] out ChannelSuite? suite)
    {
        suite = null;
        return id is not null && All.TryGetValue(id, out suite);
    }
}
