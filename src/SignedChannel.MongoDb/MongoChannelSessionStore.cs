using Microsoft.Extensions.Logging;
using MongoDB.Bson;
using MongoDB.Driver;
using MongoDbService;

namespace SignedChannel.MongoDb;

/// <summary>
/// MongoDB-backed session storage.
/// <para>
/// Generic in the record type, and every member is virtual, so an application that needs extra
/// per-session state can derive a record from <see cref="ChannelSessionRecord"/>, derive a store
/// from this, and keep everything in one document — rather than maintaining a parallel collection
/// keyed by session id and keeping the two in step.
/// </para>
/// </summary>
/// <typeparam name="TRecord">
/// The stored record. Use <see cref="ChannelSessionRecord"/> unless the application has its own.
/// </typeparam>
public class MongoChannelSessionStore<TRecord> : IChannelSessionStore
    where TRecord : ChannelSessionRecord
{
    /// <summary>The underlying collection, for queries a derived store adds.</summary>
    protected IMongoCollection<TRecord> Sessions { get; }

    /// <summary>
    /// The same collection seen as the base record.
    /// <para>
    /// Registration happens inside the channel, which knows nothing of any derived record, so the
    /// record it hands to <see cref="CreateAsync"/> is always a base instance and cannot be
    /// inserted through a collection typed to a derived one. Writing it through this handle is
    /// well-defined instead: the derived fields are simply absent from the new document, which is
    /// exactly right — they describe state the session has not reached yet — and they read back as
    /// their defaults.
    /// </para>
    /// </summary>
    private readonly IMongoCollection<ChannelSessionRecord> _sessionsAsBase;

    /// <summary>Creates the store over the configured Mongo connection.</summary>
    /// <param name="mongoService">The application's Mongo connection.</param>
    /// <param name="collectionName">Collection to store sessions in.</param>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName = DefaultCollectionName)
        : this(mongoService, collectionName, sessionRetention: null)
    {
    }

    /// <summary>
    /// Creates the store, and has MongoDB delete each session <paramref name="sessionRetention"/> after
    /// it started. Without it sessions are kept until the application deletes them.
    /// </summary>
    /// <param name="mongoService">The application's Mongo connection.</param>
    /// <param name="collectionName">Collection to store sessions in.</param>
    /// <param name="sessionRetention">
    /// Counted from the start of the session, so it must be longer than a session can last
    /// (<see cref="SessionExpiryOptions.AbsoluteSeconds"/>). Null leaves any expiry the collection has.
    /// </param>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName, TimeSpan? sessionRetention)
        : this(mongoService, collectionName, sessionRetention, logger: null)
    {
    }

    /// <summary>As the other constructors, and logs when an index cannot be created.</summary>
    /// <param name="mongoService">The application's Mongo connection.</param>
    /// <param name="collectionName">Collection to store sessions in.</param>
    /// <param name="sessionRetention">How long after its start MongoDB deletes a session; null keeps it.</param>
    /// <param name="logger">Where to report it. Without one nothing says that an index is missing.</param>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName, TimeSpan? sessionRetention, ILogger? logger)
    {
        ArgumentNullException.ThrowIfNull(mongoService);
        Sessions = mongoService.Database.GetCollection<TRecord>(collectionName);
        _sessionsAsBase = mongoService.Database.GetCollection<ChannelSessionRecord>(collectionName);

        if (sessionRetention is { } retention)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(retention, TimeSpan.Zero, nameof(sessionRetention));
        }

        _indexes = new BackgroundIndexes(
            () => CreateIndexesAsync(sessionRetention),
            exception => logger?.LogWarning(exception, "Unable to ensure the indexes on {Collection}; until they exist its queries read the whole collection, and a session retention is not applied.", collectionName));
        _ = _indexes.Ensure();
    }

    private readonly BackgroundIndexes _indexes;

    /// <summary>Completes when the current attempt to create the indexes has ended.</summary>
    internal Task IndexesSettled => _indexes.Ensure();

    private async Task CreateIndexesAsync(TimeSpan? sessionRetention)
    {
        var refused = new List<Exception>();

        // A browser's sessions share one cookie secret; signing out the browser finds them by it.
        await TryAsync(() => Sessions.Indexes.CreateOneAsync(new CreateIndexModel<TRecord>(
            Builders<TRecord>.IndexKeys.Ascending(session => session.CookieIdHash).Ascending(session => session.UserId))));

        // Every closing tab looks its session up by connection id.
        await TryAsync(() => Sessions.Indexes.CreateOneAsync(new CreateIndexModel<TRecord>(
            Builders<TRecord>.IndexKeys.Ascending(session => session.ConnectionIds))));

        if (sessionRetention is { } retention)
        {
            await TryAsync(() => EnsureRetentionAsync(retention));
        }

        if (refused.Count > 0)
        {
            throw new AggregateException(refused);
        }

        // An index the server refuses must not cost the others. Anything else - it cannot be reached -
        // would only repeat.
        async Task TryAsync(Func<Task> create)
        {
            try
            {
                await create();
            }
            catch (MongoCommandException exception)
            {
                refused.Add(exception);
            }
        }
    }

    // A DateTimeOffset is stored as a document, and a TTL index needs the BSON date inside it.
    private const string StartedAtField = $"{nameof(ChannelSessionRecord.StartDateTimeOffset)}.DateTime";
    private const int IndexOptionsConflict = 85;
    private const int IndexKeySpecsConflict = 86;

    private async Task EnsureRetentionAsync(TimeSpan retention)
    {
        try
        {
            await Sessions.Indexes.CreateOneAsync(new CreateIndexModel<TRecord>(
                Builders<TRecord>.IndexKeys.Ascending(StartedAtField),
                new CreateIndexOptions { ExpireAfter = retention }));
        }
        catch (MongoCommandException exception) when (exception.Code is IndexOptionsConflict or IndexKeySpecsConflict)
        {
            // The index exists with another retention, which MongoDB only changes this way.
            await Sessions.Database.RunCommandAsync<BsonDocument>(new BsonDocument
            {
                { "collMod", Sessions.CollectionNamespace.CollectionName },
                { "index", new BsonDocument
                    {
                        { "keyPattern", new BsonDocument(StartedAtField, 1) },
                        { "expireAfterSeconds", (long)retention.TotalSeconds }
                    }
                }
            });
        }
    }

    /// <summary>Collection sessions are stored in unless another name is given.</summary>
    public const string DefaultCollectionName = "webBrowserSessions";

    private const int MaximumConnectionIds = 50;

    /// <inheritdoc />
    public virtual async Task<ChannelSessionRecord?> GetByIdAsync(string sessionId) =>
        await Sessions.Find(session => session.Id == sessionId).FirstOrDefaultAsync();

    /// <inheritdoc />
    public virtual Task CreateAsync(ChannelSessionRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        _ = _indexes.Ensure();

        // Written through the base-typed handle rather than cast: see _sessionsAsBase. A derived
        // instance still serializes as its own type when one is passed.
        return record is TRecord typedRecord
            ? Sessions.InsertOneAsync(typedRecord)
            : _sessionsAsBase.InsertOneAsync(record);
    }

    /// <inheritdoc />
    public virtual Task AddConnectionIdAsync(string sessionId, string connectionId)
    {
        // Added only if absent, and only the newest are kept: connections of a server that crashed are
        // never reported closed, and the id comes from the browser.
        var filter = Builders<TRecord>.Filter;
        return Sessions.UpdateOneAsync(
            filter.Eq(session => session.Id, sessionId) & filter.Not(filter.AnyEq(session => session.ConnectionIds, connectionId)),
            Builders<TRecord>.Update.PushEach(session => session.ConnectionIds, [connectionId], slice: -MaximumConnectionIds));
    }

    /// <inheritdoc />
    public virtual async Task<ChannelSessionRecord?> RemoveConnectionIdAsync(string connectionId)
    {
        // One round trip, returning the pre-update image: the caller needs the user id that was on
        // the session in order to react to the disconnect, and the update does not change it.
        return await Sessions.FindOneAndUpdateAsync<TRecord?>(
            Builders<TRecord>.Filter.AnyEq(session => session.ConnectionIds, connectionId),
            Builders<TRecord>.Update.Pull(session => session.ConnectionIds, connectionId),
            new FindOneAndUpdateOptions<TRecord, TRecord?>
            {
                ReturnDocument = ReturnDocument.Before
            });
    }

    /// <inheritdoc />
    public virtual Task PruneConnectionIdsAsync(string sessionId, IReadOnlyCollection<string> deadConnectionIds)
    {
        var update = Builders<TRecord>.Update.PullAll(session => session.ConnectionIds, deadConnectionIds);
        return Sessions.UpdateOneAsync(session => session.Id == sessionId, update);
    }

    /// <inheritdoc />
    public virtual Task SetUserIdAsync(string sessionId, string userId)
    {
        // Also starts the idle clock. Only a session that was never signed out: a signed-out one is
        // ended for good, and the filter (rather than only the caller's check) is what keeps a
        // sign-out that lands between that check and this write from being undone.
        var update = Builders<TRecord>.Update
            .Set(session => session.UserId, userId)
            .Set(session => session.LastActivityDateTimeOffset, DateTimeOffset.UtcNow);
        return Sessions.UpdateOneAsync(session => session.Id == sessionId && session.LogoutDateTimeOffset == null, update);
    }

    /// <inheritdoc />
    public virtual async Task<IReadOnlyList<string>> GetSignedInSessionIdsOfBrowserAsync(string sessionId)
    {
        var session = await GetByIdAsync(sessionId);
        if (session?.UserId is null || string.IsNullOrEmpty(session.CookieIdHash))
        {
            return [];
        }
        var cookieIdHash = session.CookieIdHash;
        var userId = session.UserId;
        return await Sessions
            .Find(s => s.CookieIdHash == cookieIdHash && s.UserId == userId && s.LogoutDateTimeOffset == null)
            .Project(s => s.Id)
            .ToListAsync();
    }

    /// <inheritdoc />
    public virtual Task SetLogoutAsync(string sessionId) => SetLogoutAsync(sessionId, DateTimeOffset.UtcNow);

    /// <inheritdoc />
    public virtual Task SetLogoutAsync(string sessionId, DateTimeOffset loggedOutAt)
    {
        // Only a session not yet signed out: the first stamp is when it ended, and signing out an
        // ended session again (before 10.5) moved its end to the later call.
        var update = Builders<TRecord>.Update.Set(session => session.LogoutDateTimeOffset, loggedOutAt);
        return Sessions.UpdateOneAsync(session => session.Id == sessionId && session.LogoutDateTimeOffset == null, update);
    }

    /// <inheritdoc />
    public virtual Task TouchActivityAsync(string sessionId, DateTimeOffset now)
    {
        var update = Builders<TRecord>.Update.Set(session => session.LastActivityDateTimeOffset, now);
        return Sessions.UpdateOneAsync(session => session.Id == sessionId, update);
    }
}

/// <summary>
/// MongoDB session storage for applications that need no extra per-session state.
/// </summary>
public class MongoChannelSessionStore : MongoChannelSessionStore<ChannelSessionRecord>
{
    /// <summary>Creates the store over the configured Mongo connection.</summary>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName = DefaultCollectionName)
        : base(mongoService, collectionName)
    {
    }

    /// <inheritdoc cref="MongoChannelSessionStore{TRecord}(MongoService, string, TimeSpan?)"/>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName, TimeSpan? sessionRetention)
        : base(mongoService, collectionName, sessionRetention)
    {
    }

    /// <inheritdoc cref="MongoChannelSessionStore{TRecord}(MongoService, string, TimeSpan?, ILogger?)"/>
    public MongoChannelSessionStore(MongoService mongoService, string collectionName, TimeSpan? sessionRetention, ILogger? logger)
        : base(mongoService, collectionName, sessionRetention, logger)
    {
    }
}
