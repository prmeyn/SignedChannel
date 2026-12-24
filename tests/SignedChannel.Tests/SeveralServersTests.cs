using System.Security.Claims;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace SignedChannel.Tests;

/// <summary>Things that only go wrong with several servers, or with two requests at the same moment.</summary>
public sealed class SeveralServersTests
{
    /// <summary>Another server over the same storage and backplane.</summary>
    private static Task<TestChannelHost> SecondServerAsync(TestChannelHost first) => TestChannelHost.StartAsync(services =>
    {
        services.AddSingleton<IChannelSessionStore>(first.Sessions);
        services.AddSingleton<IHubContext<PresenceHub>>(first.Hub);
        services.AddSingleton(first.Services.GetRequiredService<IChannelTokenStore>());
        services.AddSingleton(first.Services.GetRequiredService<IChannelInstructionStore>());
    });

    private static PresenceHub Hub(TestChannelHost host, string connectionId) => new(
        host.Services.GetRequiredService<IChannelSessionStore>(), host.Services.GetRequiredService<ConnectionRegistry>(),
        host.Services, NullLogger<PresenceHub>.Instance)
    { Context = new CallerContext(connectionId) };

    [Fact]
    public async Task A_tab_whose_requests_reach_another_server_than_its_socket_still_connects()
    {
        await using var first = await TestChannelHost.StartAsync();
        await using var second = await SecondServerAsync(first);
        var tab = await first.OpenSessionAsync();
        await tab.SendAsync("Dev.SignIn", new { userId = "user-1" });

        var registered = await tab.RequestsReach(second).ConnectAsync();

        Assert.True(registered.GetProperty("isSignedIn").GetBoolean());
        Assert.Contains(tab.ConnectionId, first.Sessions.Sessions[tab.SessionId].ConnectionIds);
        Assert.Contains(tab.ConnectionId, first.Hub.GroupMembers[tab.SessionId].Keys);
    }

    /// <summary>The tab closes on one server just before another server records it: the first has to look again.</summary>
    [Fact]
    public async Task A_connection_recorded_after_it_closed_on_another_server_is_removed()
    {
        await using var first = await TestChannelHost.StartAsync();
        await using var second = await SecondServerAsync(first);
        first.Services.GetRequiredService<ConnectionRegistry>().LateRegistrationWindow = TimeSpan.FromMilliseconds(300);
        var tab = await first.OpenSessionAsync();
        var closing = tab.OpenAnotherTab();

        await Hub(first, closing.ConnectionId).OnDisconnectedAsync(null);
        await closing.RequestsReach(second).SendAsync(ChannelNames.Register);
        Assert.Contains(closing.ConnectionId, first.Sessions.Sessions[tab.SessionId].ConnectionIds);

        for (var i = 0; i < 50 && first.Sessions.Sessions[tab.SessionId].ConnectionIds.Contains(closing.ConnectionId); i++)
        {
            await Task.Delay(100, TestContext.Current.CancellationToken);
        }
        Assert.Equal([tab.ConnectionId], first.Sessions.Sessions[tab.SessionId].ConnectionIds);
    }

    [Fact]
    public async Task Two_identical_handshakes_together_give_one_session_and_one_conflict()
    {
        var store = new RacingSessionStore();
        await using var host = await TestChannelHost.StartAsync(s => s.AddSingleton<IChannelSessionStore>(store));
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId());

        var responses = await Task.WhenAll(tab.SendRegistrationAsync(), tab.SendRegistrationAsync());

        Assert.Equal([201, 409], responses.Select(r => (int)r.StatusCode).Order());
    }

    [Fact]
    public async Task A_failure_to_store_the_session_is_not_reported_as_a_conflict()
    {
        var store = new RacingSessionStore { Broken = true };
        await using var host = await TestChannelHost.StartAsync(s => s.AddSingleton<IChannelSessionStore>(store));
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId());

        await Assert.ThrowsAsync<InvalidOperationException>(() => tab.SendRegistrationAsync());
    }

    [Fact]
    public async Task A_sign_out_landing_during_a_sign_in_wins_and_is_reported()
    {
        var store = new RacingSessionStore();
        await using var host = await TestChannelHost.StartAsync(s => s.AddSingleton<IChannelSessionStore>(store));
        var tab = new TestBrowser(host, TestBrowser.NewConnectionId());
        await tab.RegisterSessionAsync();
        store.BeforeSetUserId = () => store.Inner.SetLogoutAsync(tab.SessionId);

        var signedIn = await host.Services.GetRequiredService<ChannelSessionService>().SignInAsync(tab.SessionId, "user-1");

        Assert.False(signedIn);
        tab.TakePush($"group:{tab.SessionId}", ChannelNames.SignedOutPush);
        Assert.DoesNotContain(host.Hub.Sent, p => p.Message.ActionName == ChannelNames.SignedInPush);
    }

    /// <summary>As a database behaves: an id is stored once, and two callers can both look before either writes.</summary>
    private sealed class RacingSessionStore : IChannelSessionStore
    {
        public InMemorySessionStore Inner { get; } = new();
        public bool Broken { get; init; }
        public Func<Task>? BeforeSetUserId { get; set; }

        public Task<ChannelSessionRecord?> GetByIdAsync(string sessionId) => Inner.GetByIdAsync(sessionId);

        public async Task CreateAsync(ChannelSessionRecord record)
        {
            await Task.Delay(200);
            if (Broken || !Inner.Sessions.TryAdd(record.Id, record))
            {
                throw new InvalidOperationException("Not stored.");
            }
        }

        public async Task SetUserIdAsync(string sessionId, string userId)
        {
            await (BeforeSetUserId?.Invoke() ?? Task.CompletedTask);
            await Inner.SetUserIdAsync(sessionId, userId);
        }

        public Task AddConnectionIdAsync(string sessionId, string connectionId) => Inner.AddConnectionIdAsync(sessionId, connectionId);
        public Task<ChannelSessionRecord?> RemoveConnectionIdAsync(string connectionId) => Inner.RemoveConnectionIdAsync(connectionId);
        public Task PruneConnectionIdsAsync(string sessionId, IReadOnlyCollection<string> dead) => Inner.PruneConnectionIdsAsync(sessionId, dead);
        public Task SetLogoutAsync(string sessionId) => Inner.SetLogoutAsync(sessionId);
        public Task TouchActivityAsync(string sessionId, DateTimeOffset now) => Inner.TouchActivityAsync(sessionId, now);
    }

    private sealed class CallerContext(string connectionId) : HubCallerContext
    {
        public override string ConnectionId => connectionId;
        public override string? UserIdentifier => null;
        public override ClaimsPrincipal? User => null;
        public override IDictionary<object, object?> Items { get; } = new Dictionary<object, object?>();
        public override IFeatureCollection Features { get; } = new FeatureCollection();
        public override CancellationToken ConnectionAborted => CancellationToken.None;
        public override void Abort() { }
    }
}
