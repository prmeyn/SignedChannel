using Microsoft.Extensions.Logging;
using MongoDB.Bson.Serialization.Attributes;
using MongoDB.Driver;
using MongoDbService;

namespace SignedChannel.MongoDb;

/// <summary>
/// MongoDB-backed instruction storage, shared by every instance — the browser's download may land
/// on a different instance from the push. Documents go with a TTL index, so an instruction nobody
/// collected does not linger.
/// </summary>
public sealed class MongoChannelInstructionStore : IChannelInstructionStore
{
    /// <summary>Collection instructions are stored in unless another name is given.</summary>
    public const string DefaultCollectionName = "channelInstructions";

    private sealed class InstructionDocument
    {
        [BsonId]
        public required string Id { get; init; }

        public required string SessionId { get; init; }

        public required string Name { get; init; }

        public string? Payload { get; init; }

        public required string TokenHash { get; init; }

        /// <summary>UTC; the TTL index removes the document shortly after.</summary>
        public required DateTime ExpireAt { get; init; }
    }

    private readonly IMongoCollection<InstructionDocument> _instructions;
    private readonly BackgroundIndexes _indexes;

    /// <summary>Creates the store over the configured Mongo connection.</summary>
    public MongoChannelInstructionStore(MongoService mongoService, string collectionName = DefaultCollectionName)
        : this(mongoService, collectionName, logger: null)
    {
    }

    /// <summary>As the other constructor, and logs when the expiry index cannot be created.</summary>
    public MongoChannelInstructionStore(MongoService mongoService, string collectionName, ILogger? logger)
    {
        ArgumentNullException.ThrowIfNull(mongoService);
        _instructions = mongoService.Database.GetCollection<InstructionDocument>(collectionName);
        // It only cleans up: expiry is checked whenever a document is used.
        _indexes = new BackgroundIndexes(
            () => _instructions.Indexes.CreateOneAsync(new CreateIndexModel<InstructionDocument>(
                Builders<InstructionDocument>.IndexKeys.Ascending(document => document.ExpireAt),
                new CreateIndexOptions { ExpireAfter = TimeSpan.Zero })),
            exception => logger?.LogWarning(exception, "Unable to ensure the expiry index on {Collection}; until it exists expired instructions are not being deleted. They are still refused.", collectionName));
        _ = _indexes.Ensure();
    }

    /// <summary>Completes when the current attempt to create the index has ended.</summary>
    internal Task IndexesSettled => _indexes.Ensure();

    /// <inheritdoc />
    public async Task<string> StoreAsync(string sessionId, ChannelInstruction instruction, TimeSpan validity)
    {
        ArgumentNullException.ThrowIfNull(instruction);
        _ = _indexes.Ensure();

        var (messageId, token) = ChannelInstructionPointer.Create();
        await _instructions.InsertOneAsync(new InstructionDocument
        {
            Id = messageId,
            SessionId = sessionId,
            Name = instruction.Name,
            Payload = instruction.Payload,
            TokenHash = ChannelInstructionPointer.HashToken(token),
            ExpireAt = DateTime.UtcNow.Add(validity)
        });
        return ChannelInstructionPointer.Format(messageId, token);
    }

    /// <inheritdoc />
    public async Task<ChannelInstruction?> DownloadAsync(string sessionId, string pointer)
    {
        if (!ChannelInstructionPointer.TryParse(pointer, out var messageId, out var token))
        {
            return null;
        }

        // Read, not deleted: every tab of the session was pushed the same pointer, and each must be
        // able to collect it. The TTL index removes it once it expires.
        var document = await _instructions.Find(d => d.Id == messageId && d.SessionId == sessionId).FirstOrDefaultAsync();
        if (document is null || document.ExpireAt < DateTime.UtcNow ||
            !ChannelCrypto.HashesEqual(document.TokenHash, ChannelInstructionPointer.HashToken(token)))
        {
            return null;
        }

        return new ChannelInstruction(document.Name, document.Payload);
    }
}
