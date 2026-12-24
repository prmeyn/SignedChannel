using System.Collections.Concurrent;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace SignedChannel;

/// <summary>
/// The set of SignalR connections that are live right now, in this process.
/// <para>
/// The session store also records connection ids, but those go stale two ways that no amount of
/// care at the call site can fix: a registration can land after its socket has already gone (fast
/// navigation, where the disconnect's removal runs before the addition), and a process restart
/// orphans every recorded id, because no disconnect event will ever arrive for them. Liveness is
/// therefore something to check here and heal in the store, not something the store can be trusted
/// for on its own.
/// </para>
/// </summary>
public sealed class ConnectionRegistry
{
    private readonly ConcurrentDictionary<string, byte> _live = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _closed = new();

    /// <summary>How long after a connection closed a registration for it can still arrive.</summary>
    internal TimeSpan LateRegistrationWindow { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Records a connection as live.</summary>
    public void Add(string connectionId) => _live.TryAdd(connectionId, 0);

    /// <summary>Records a connection as gone.</summary>
    public void Remove(string connectionId)
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var (id, closedAt) in _closed)
        {
            if (now - closedAt > LateRegistrationWindow)
            {
                _closed.TryRemove(id, out _);
            }
        }
        // Marked closed before it stops being live, so nobody sees it as neither.
        _closed[connectionId] = now;
        _live.TryRemove(connectionId, out _);
    }

    /// <summary>
    /// Whether this connection is live in this process. False says nothing about a connection held by
    /// another server.
    /// </summary>
    public bool IsLive(string connectionId) => _live.ContainsKey(connectionId);

    /// <summary>
    /// Whether this process saw the connection close, a moment ago. Unlike "not live here", that is
    /// proof it is gone: with several servers a request can reach one that does not hold the socket.
    /// </summary>
    internal bool ClosedHere(string connectionId) => _closed.ContainsKey(connectionId);
}

/// <summary>
/// The channel's SignalR hub. Server-to-client push only: the browser never invokes anything here,
/// it posts signed requests over HTTP, so nothing reaches the application without passing the
/// signature check.
/// <para>
/// The connection lifecycle is the substance of this class. A closed tab has to be reflected
/// immediately, because anything showing "open in N places" is only truthful if disconnects are
/// recorded as they happen.
/// </para>
/// </summary>
public class PresenceHub : Hub
{
    private readonly IChannelSessionStore _sessions;
    private readonly ConnectionRegistry _registry;
    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<PresenceHub> _logger;

    /// <summary>Creates the hub.</summary>
    public PresenceHub(
        IChannelSessionStore sessions,
        ConnectionRegistry registry,
        IServiceProvider serviceProvider,
        ILogger<PresenceHub> logger)
    {
        _sessions = sessions;
        _registry = registry;
        _serviceProvider = serviceProvider;
        _logger = logger;
    }

    /// <summary>
    /// Accepted for clients that call it on connect. The hub carries no browser-to-server
    /// semantics, so there is deliberately nothing to do.
    /// </summary>
    public Task JoinPage(string page) => Task.CompletedTask;

    /// <inheritdoc />
    public override async Task OnConnectedAsync()
    {
        _registry.Add(Context.ConnectionId);

        var observer = _serviceProvider.GetService<IPresenceObserver>();
        if (observer is not null)
        {
            await observer.OnConnectedAsync(Context.ConnectionId);
        }

        // When a live tab count disagrees with what someone can see on screen, this pair of log
        // lines is what settles which of the two is wrong.
        _logger.LogInformation("Presence connect {ConnectionId}", Context.ConnectionId);
        await base.OnConnectedAsync();
    }

    /// <inheritdoc />
    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        _registry.Remove(Context.ConnectionId);

        var observer = _serviceProvider.GetService<IPresenceObserver>();
        if (observer is not null)
        {
            await observer.OnDisconnectedAsync(Context.ConnectionId);
        }

        var session = await _sessions.RemoveConnectionIdAsync(Context.ConnectionId);

        _logger.LogInformation("Presence disconnect {ConnectionId} (session {SessionId}){Reason}",
            Context.ConnectionId, session?.Id ?? "none",
            exception is null ? string.Empty : $" after {exception.GetType().Name}");

        if (session is null)
        {
            // Nothing held it yet. If its registration is still on its way to another server, that
            // server cannot know the socket is gone and will record it, so look once more.
            _ = RemoveIfRegisteredLateAsync(Context.ConnectionId);
        }

        if (!string.IsNullOrEmpty(session?.UserId))
        {
            var notifier = _serviceProvider.GetService<IConnectionChangeNotifier>();
            if (notifier is not null)
            {
                // Detached: a notification channel being slow or down must not hold up a
                // disconnect, and there is nothing here that could act on a failure anyway.
                _ = notifier.OnSessionConnectionChangedAsync(session.UserId, session.Id);
            }
        }

        await base.OnDisconnectedAsync(exception);
    }

    /// <summary>Detached: uses only the store and logger, which outlive the hub instance.</summary>
    private async Task RemoveIfRegisteredLateAsync(string connectionId)
    {
        try
        {
            await Task.Delay(_registry.LateRegistrationWindow);
            if (await _sessions.RemoveConnectionIdAsync(connectionId) is { } session)
            {
                _logger.LogInformation("Presence removed {ConnectionId}, registered on session {SessionId} after it closed", connectionId, session.Id);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not check for a late registration of {ConnectionId}", connectionId);
        }
    }
}

/// <summary>
/// Notified as raw connections come and go, before any session is known.
/// <para>
/// Optional, and distinct from <see cref="IConnectionChangeNotifier"/>: this fires for every
/// connection including anonymous ones, which is what makes it the right place for a durable
/// connection record — the registry cannot survive a restart, a stored row can.
/// </para>
/// </summary>
public interface IPresenceObserver
{
    /// <summary>A connection opened.</summary>
    Task OnConnectedAsync(string connectionId);

    /// <summary>
    /// A connection registered with a session (<see cref="ChannelNames.Register"/>). The first tab
    /// of a session arrives with the session's own registration; every later tab joins an existing
    /// session through here, so this is where a connection row learns which session it counts for.
    /// </summary>
    Task OnConnectionBoundAsync(string connectionId, string sessionId, string webBrowserId);

    /// <summary>
    /// A connection closed — or turned out to be gone already when it registered, the race where
    /// the socket's disconnect ran before its registration.
    /// </summary>
    Task OnDisconnectedAsync(string connectionId);
}
