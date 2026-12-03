using System.Net.Http.Json;
using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace SignedChannel.Tests;

/// <summary>
/// The suite: named inside the signed handshake, pinning every algorithm, stored on the session,
/// and switchable off by the host. And what it selects for server→browser data: hybrid envelopes.
/// </summary>
public sealed class SuiteTests
{
    [Fact]
    public async Task A_handshake_without_a_suite_is_refused()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId()) { Suite = null };

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("Suite is missing", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("sc1")]
    [InlineData("sc3")]
    [InlineData("SC2")]
    public async Task A_handshake_with_an_unknown_suite_is_refused(string suite)
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId()) { Suite = suite };

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("not a known suite", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-521")]
    public async Task The_suite_pins_the_signing_curve(string curve)
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId(), signingCurve: curve);

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("requires a P-384 verifying key", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("RSA-OAEP")]
    [InlineData("RSA-OAEP-512")]
    public async Task The_suite_pins_the_encryption_algorithm(string algorithm)
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId()) { EncryptionAlgorithm = algorithm };

        using var response = await tab.SendRegistrationAsync();

        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("requires an RSA-OAEP-256 encryption key", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_session_records_its_suite()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = await host.OpenSessionAsync();

        var session = await host.Services.GetRequiredService<IChannelSessionStore>().GetByIdAsync(tab.SessionId);

        Assert.Equal("sc2", session!.Suite);
    }

    [Fact]
    public async Task Switching_a_suite_off_ends_its_sessions_with_a_401_and_refuses_new_ones()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = await host.OpenSessionAsync();
        Assert.Equal(202, (await tab.SendAsync(ChannelNames.Register)).Status);

        // What a host restart with the suite removed from AllowedSuites amounts to.
        host.Services.GetRequiredService<IOptions<SignedChannelOptions>>().Value.AllowedSuites = ["no-longer-sc2"];

        Assert.Equal(401, (await tab.SendAsync(ChannelNames.KeepAlive)).Status);
        using var response = await new TestBrowser(host, TestBrowser.NewConnectionId()).SendRegistrationAsync();
        Assert.Equal(400, (int)response.StatusCode);
        Assert.Contains("not allowed by this server", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_session_stored_without_a_suite_is_answered_401()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = await host.OpenSessionAsync();
        var store = host.Services.GetRequiredService<IChannelSessionStore>();
        var session = await store.GetByIdAsync(tab.SessionId);
        // The test store overwrites by id, as a replace in a real one would.
        await store.CreateAsync(new ChannelSessionRecord
        {
            Id = session!.Id,
            WebBrowserId = session.WebBrowserId,
            CookieIdHash = session.CookieIdHash,
            StartDateTimeOffset = session.StartDateTimeOffset,
            VerifyingPublicKeyBase64 = session.VerifyingPublicKeyBase64,
            EncryptionPublicKeyBase64 = session.EncryptionPublicKeyBase64,
            PreferredLanguageIsoCode = session.PreferredLanguageIsoCode,
            ApiVersion = session.ApiVersion,
            ConnectionIds = session.ConnectionIds,
            Suite = null // as written before 10.10.0
        });

        Assert.Equal(401, (await tab.SendAsync(ChannelNames.KeepAlive)).Status);
    }

    [Fact]
    public async Task The_handshake_answer_and_pushes_are_hybrid_envelopes()
    {
        await using var host = await TestChannelHost.StartAsync();
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId());

        using var response = await tab.SendRegistrationAsync();
        var body = await response.Content.ReadFromJsonAsync<SessionPublicKeysRegistrationResponse>(TestContext.Current.CancellationToken);
        AssertIsEnvelope(Convert.FromBase64String(body!.EncryptedSessionIdAsBase64));

        // A second tab: the same keys cannot register twice (409).
        var other = await host.OpenSessionAsync();
        await other.SendAsync(ChannelNames.Register);
        var challenge = other.TakePush($"connection:{other.ConnectionId}", ChannelNames.ConnectionChallengePush);
        AssertIsEnvelope(Convert.FromBase64String(challenge.EncryptedPayloadAsBase64));
    }

    [Fact]
    public void Options_cannot_add_an_unknown_suite_or_allow_none()
    {
        var unknown = ValidOptions();
        unknown.AllowedSuites = ["sc2", "my-own-suite"];
        Assert.Contains("not a known suite", Assert.Throws<InvalidOperationException>(unknown.Validate).Message);

        var none = ValidOptions();
        none.AllowedSuites = [];
        Assert.Contains("at least one suite", Assert.Throws<InvalidOperationException>(none.Validate).Message);

        ValidOptions().Validate(); // the default, every known suite, is fine
    }

    [Fact]
    public void Sc2_is_the_only_suite_and_pins_SHA_512()
    {
        Assert.Equal(["sc2"], ChannelSuites.All.Keys);
        Assert.Equal(new ChannelSuite("sc2", "P-384", "SHA-512", "RSA-OAEP-256"), ChannelSuites.Sc2);
        Assert.Equal(["sc2"], new SignedChannelOptions().AllowedSuites);
    }

    private static SignedChannelOptions ValidOptions() => new()
    {
        ActionAssembly = Assembly.GetExecutingAssembly(),
        RootNamespace = "SignedChannel.Tests.Host"
    };

    // Version 1 of PublicKeyUtils' HybridEnvelope with a 2048-bit key: 0x01, length 256, then
    // wrapped key, 12-byte nonce, ciphertext and 16-byte tag.
    private static void AssertIsEnvelope(byte[] bytes)
    {
        Assert.Equal(1, bytes[0]);
        Assert.Equal(256, (bytes[1] << 8) | bytes[2]);
        Assert.True(bytes.Length > 3 + 256 + 12 + 16);
    }
}
