using System.Security.Cryptography;
using System.Text;
using PublicKeyUtils.CryptoKeys;

namespace SignedChannel.Tests;

/// <summary>
/// The channel's crypto policy: SHA-512 signatures only, weak encryption keys refused at the
/// handshake, and secret hashes compared in constant time.
/// </summary>
public sealed class CryptoPolicyTests
{
    [Theory]
    [InlineData("SHA-256")]
    [InlineData("SHA-384")]
    [InlineData("SHA-1")]
    public async Task A_handshake_signed_with_another_hash_is_refused(string hash)
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId()) { HashAlgorithm = hash };

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("HashAlgorithm must be SHA-512", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_action_signed_with_another_hash_is_refused()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = await host.OpenSessionAsync();
        Assert.Equal(202, (await tab.SendAsync(ChannelNames.Register)).Status);

        tab.HashAlgorithm = "SHA-384";
        var (status, _) = await tab.SendAsync(ChannelNames.KeepAlive);

        Assert.NotEqual(202, status);
        Assert.InRange(status, 400, 499);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("EC")]
    public async Task A_handshake_with_an_encryption_key_that_is_not_RSA_is_refused(string? kty)
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId()) { EncryptionKeyType = kty };

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("kty", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_handshake_with_a_1024_bit_encryption_key_is_refused()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId(), rsaKeySize: 1024);

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("modulus", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_handshake_with_a_3072_bit_encryption_key_is_accepted()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId(), rsaKeySize: 3072);

        await tab.RegisterSessionAsync();

        Assert.False(string.IsNullOrEmpty(tab.SessionId));
    }

    [Theory]
    [InlineData("SHA-512", true)]
    [InlineData("SHA-384", false)]
    [InlineData("SHA-256", false)]
    [InlineData("sha-512", false)]
    [InlineData("", false)]
    public void VerifySignature_accepts_only_SHA_512(string hash, bool expected)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var q = ecdsa.ExportParameters(false).Q;
        var key = ChannelCrypto.Serialize(new SignVerifyPublicKey
        {
            Kty = "EC",
            Crv = "P-384",
            X = Base64Url(q.X!),
            Y = Base64Url(q.Y!),
            KeyOps = ["verify"]
        });
        var hashName = hash.ToUpperInvariant() switch
        {
            "SHA-384" => HashAlgorithmName.SHA384,
            "SHA-256" => HashAlgorithmName.SHA256,
            _ => HashAlgorithmName.SHA512
        };
        const string message = "bWVzc2FnZQ==";
        var signature = Convert.ToBase64String(ecdsa.SignData(Encoding.UTF8.GetBytes(message), hashName));

        Assert.Equal(expected, ChannelCrypto.VerifySignature(key, hash, message, signature));
    }

    [Theory]
    [InlineData("abc", "abc", true)]
    [InlineData("abc", "abd", false)]
    [InlineData("abc", "abcd", false)]
    [InlineData("", "", true)]
    [InlineData(null, "abc", false)]
    [InlineData("abc", null, false)]
    [InlineData(null, null, false)]
    public void HashesEqual_matches_ordinal_equality_and_treats_null_as_mismatch(string? expected, string? actual, bool result) =>
        Assert.Equal(result, ChannelCrypto.HashesEqual(expected, actual));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
