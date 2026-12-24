namespace SignedChannel.MongoDb;

/// <summary>
/// Creates a collection's indexes on first use without making callers wait for it. One attempt
/// runs at a time, for everyone, and a failed one is tried again after a while: callers that each
/// tried in turn queued up behind one another for as long as the database was away.
/// </summary>
internal sealed class BackgroundIndexes(Func<Task> create, Action<Exception> onFailure)
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(1);

    private readonly Lock _gate = new();
    private Task _attempt = Task.CompletedTask;
    private volatile bool _ready;
    private long _nextAttemptAt = Environment.TickCount64;

    /// <summary>Starts an attempt if one is due, and returns the latest. It never faults.</summary>
    internal Task Ensure()
    {
        if (_ready)
        {
            return Task.CompletedTask;
        }

        lock (_gate)
        {
            if (!_ready && _attempt.IsCompleted && Environment.TickCount64 >= _nextAttemptAt)
            {
                _attempt = Task.Run(AttemptAsync);
            }
            return _attempt;
        }
    }

    private async Task AttemptAsync()
    {
        try
        {
            await create();
            _ready = true;
        }
        catch (Exception exception)
        {
            lock (_gate)
            {
                _nextAttemptAt = Environment.TickCount64 + (long)RetryAfter.TotalMilliseconds;
            }
            onFailure(exception);
        }
    }
}
