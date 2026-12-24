using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using MongoDB.Bson;
using MongoDB.Driver;
using MongoDbService;

namespace SignedChannel.MongoDb.Tests;

/// <summary>
/// The stores against a real server: localhost:27017, or MONGODB_CONNECTION_STRING. They fail
/// without one rather than skip. Each test has a database of its own, dropped afterwards.
/// </summary>
public sealed class MongoStoreTests : IAsyncLifetime
{
    private readonly string _databaseName = "SignedChannelTestDb_" + Guid.NewGuid().ToString("N");
    private readonly List<ServiceProvider> _servers = [];
    /// <summary>Servers whose stores cannot be built, so clean-up must not ask for them.</summary>
    private readonly List<ServiceProvider> _refused = [];

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        foreach (var server in _servers)
        {
            var mongo = server.GetRequiredService<MongoService>();
            await mongo.ConnectionRecorded;
            // Index creation still running would bring the database back after the drop.
            if (!_refused.Contains(server))
            {
                await SettledAsync(server);
            }
            await mongo.MongoClient.DropDatabaseAsync(_databaseName);
            await server.DisposeAsync();
        }
    }

    private static async Task SettledAsync(IServiceProvider server)
    {
        await ((server.GetService<IChannelSessionStore>() as MongoChannelSessionStore)?.IndexesSettled ?? Task.CompletedTask);
        await ((server.GetService<IChannelTokenStore>() as MongoChannelTokenStore)?.IndexesSettled ?? Task.CompletedTask);
        await ((server.GetService<IChannelInstructionStore>() as MongoChannelInstructionStore)?.IndexesSettled ?? Task.CompletedTask);
    }

    private ServiceProvider NewServer(Action<IServiceCollection>? register = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["MongoDbSettings:ConnectionString"] = Environment.GetEnvironmentVariable("MONGODB_CONNECTION_STRING") ?? "mongodb://localhost:27017",
            ["MongoDbSettings:DatabaseName"] = _databaseName
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddMongoDbServices();
        (register ?? (s => s.AddSignedChannelMongoDb()))(services);
        var server = services.BuildServiceProvider();
        _servers.Add(server);
        return server;
    }

    private IChannelSessionStore NewStore(Action<IServiceCollection>? register = null) => NewServer(register).GetRequiredService<IChannelSessionStore>();

    private IMongoCollection<BsonDocument> Raw(string collection = "webBrowserSessions") =>
        _servers[0].GetRequiredService<MongoService>().Database.GetCollection<BsonDocument>(collection);

    private static ChannelSessionRecord NewSession(string? id = null, string cookie = "cookie", params string[] connections) => new()
    {
        Id = id ?? Guid.NewGuid().ToString("N"),
        WebBrowserId = "browser",
        CookieIdHash = cookie,
        StartDateTimeOffset = DateTimeOffset.UtcNow,
        VerifyingPublicKeyBase64 = "v",
        EncryptionPublicKeyBase64 = "e",
        PreferredLanguageIsoCode = "en",
        ApiVersion = "1",
        ConnectionIds = [.. connections]
    };

    [Fact]
    public async Task A_disconnect_uses_an_index_rather_than_reading_every_session()
    {
        var store = NewStore();
        await store.CreateAsync(NewSession(connections: "c1"));
        await SettledAsync(_servers[0]);

        var plan = await _servers[0].GetRequiredService<MongoService>().Database.RunCommandAsync<BsonDocument>(new BsonDocument
        {
            { "explain", new BsonDocument { { "find", "webBrowserSessions" }, { "filter", new BsonDocument("ConnectionIds", "c1") } } },
            { "verbosity", "queryPlanner" }
        }, cancellationToken: Cancel);

        var winning = plan["queryPlanner"]["winningPlan"].ToJson();
        Assert.Contains("IXSCAN", winning);
        Assert.DoesNotContain("COLLSCAN", winning);
    }

    [Fact]
    public async Task One_refused_index_does_not_cost_the_others()
    {
        var database = NewServer(_ => { }).GetRequiredService<MongoService>().Database;
        // The first index's own name, on another field, so MongoDB refuses that one.
        await database.GetCollection<BsonDocument>("webBrowserSessions").Indexes.CreateOneAsync(
            new CreateIndexModel<BsonDocument>(new BsonDocument("Other", 1), new CreateIndexOptions { Name = "CookieIdHash_1_UserId_1" }), cancellationToken: Cancel);

        NewStore(s => s.AddSignedChannelMongoDb(TimeSpan.FromDays(7)));

        Assert.Equal(7 * 86400, await ExpireAfterSeconds("webBrowserSessions", "StartDateTimeOffset.DateTime"));
        var keys = await (await Raw().Indexes.ListAsync(Cancel)).ToListAsync(Cancel);
        Assert.Contains(keys, index => index["key"].AsBsonDocument.Contains("ConnectionIds"));
    }

    [Fact]
    public async Task Connections_are_added_once_and_removed_from_the_session_that_held_them()
    {
        var store = NewStore();
        var session = NewSession(connections: "c1");
        await store.CreateAsync(session);

        await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => store.AddConnectionIdAsync(session.Id, "c2")));
        Assert.Equal(["c1", "c2"], (await store.GetByIdAsync(session.Id))!.ConnectionIds);

        Assert.Equal(session.Id, (await store.RemoveConnectionIdAsync("c1"))?.Id);
        Assert.Null(await store.RemoveConnectionIdAsync("c1"));
        Assert.Equal(["c2"], (await store.GetByIdAsync(session.Id))!.ConnectionIds);
    }

    /// <summary>Connections of a server that crashed are never reported closed, so something has to bound them.</summary>
    [Fact]
    public async Task A_session_keeps_only_its_newest_connections()
    {
        var store = NewStore();
        var session = NewSession();
        await store.CreateAsync(session);

        for (var i = 0; i < 60; i++)
        {
            await store.AddConnectionIdAsync(session.Id, $"c{i}");
        }

        Assert.Equal(Enumerable.Range(10, 50).Select(i => $"c{i}"), (await store.GetByIdAsync(session.Id))!.ConnectionIds);
    }

    [Fact]
    public async Task A_signed_out_session_cannot_be_signed_in_and_keeps_its_first_stamp()
    {
        var store = NewStore();
        var session = NewSession();
        await store.CreateAsync(session);
        var first = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

        await store.SetLogoutAsync(session.Id, first);
        await store.SetLogoutAsync(session.Id);
        await store.SetUserIdAsync(session.Id, "user-1");

        var stored = (await store.GetByIdAsync(session.Id))!;
        Assert.Equal(first, stored.LogoutDateTimeOffset);
        Assert.Null(stored.UserId);
    }

    [Fact]
    public async Task Browser_wide_sign_out_finds_only_the_same_person_in_the_same_browser()
    {
        var store = NewStore();
        var (mine, mineToo, otherPerson, otherBrowser, ended) = (NewSession("a"), NewSession("b"), NewSession("c"), NewSession("d", "other"), NewSession("e"));
        foreach (var session in new[] { mine, mineToo, otherPerson, otherBrowser, ended })
        {
            await store.CreateAsync(session);
            await store.SetUserIdAsync(session.Id, session == otherPerson ? "user-2" : "user-1");
        }
        await store.SetLogoutAsync(ended.Id);

        Assert.Equal(["a", "b"], (await store.GetSignedInSessionIdsOfBrowserAsync("a")).Order());
    }

    [Fact]
    public async Task A_session_id_is_never_stored_twice()
    {
        var store = NewStore();
        await store.CreateAsync(NewSession("same"));

        await Assert.ThrowsAnyAsync<MongoException>(() => store.CreateAsync(NewSession("same")));
        Assert.Equal(1, await Raw().CountDocumentsAsync(new BsonDocument(), cancellationToken: Cancel));
    }

    [Fact]
    public async Task A_token_works_once_even_when_two_servers_are_asked_together()
    {
        var first = NewServer().GetRequiredService<IChannelTokenStore>();
        var second = NewServer().GetRequiredService<IChannelTokenStore>();
        for (var i = 0; i < 20; i++)
        {
            var token = await first.GenerateAsync("id", TimeSpan.FromMinutes(1));

            var results = await Task.WhenAll(first.ConsumeAndValidateAsync("id", token), second.ConsumeAndValidateAsync("id", token));

            Assert.Single(results, valid => valid);
        }
        var late = await first.GenerateAsync("id", TimeSpan.FromSeconds(-1));
        Assert.False(await second.ConsumeAndValidateAsync("id", late));
    }

    [Fact]
    public async Task An_instruction_is_collected_on_another_server_by_its_own_session_only()
    {
        var pushing = NewServer().GetRequiredService<IChannelInstructionStore>();
        var downloading = NewServer().GetRequiredService<IChannelInstructionStore>();

        var pointer = await pushing.StoreAsync("session", new ChannelInstruction("Orders.Shipped", "{}"), TimeSpan.FromMinutes(1));

        Assert.Equal(new ChannelInstruction("Orders.Shipped", "{}"), await downloading.DownloadAsync("session", pointer));
        Assert.Equal("Orders.Shipped", (await downloading.DownloadAsync("session", pointer))?.Name);
        Assert.Null(await downloading.DownloadAsync("another", pointer));
        Assert.Null(await downloading.DownloadAsync("session", pointer + "x"));
    }

    [Theory]
    [InlineData("channelTokens")]
    [InlineData("channelInstructions")]
    public async Task Short_lived_documents_expire_on_a_real_date(string collection)
    {
        var server = NewServer();
        await server.GetRequiredService<IChannelTokenStore>().GenerateAsync("id", TimeSpan.FromMinutes(1));
        await server.GetRequiredService<IChannelInstructionStore>().StoreAsync("session", new ChannelInstruction("n", null), TimeSpan.FromMinutes(1));

        Assert.Equal(0, await ExpireAfterSeconds(collection, "ExpireAt"));
        Assert.Equal(BsonType.DateTime, (await Raw(collection).Find(new BsonDocument()).SingleAsync(Cancel))["ExpireAt"].BsonType);
    }

    [Fact]
    public async Task Sessions_are_kept_unless_a_retention_is_set_and_it_can_be_changed()
    {
        const string started = "StartDateTimeOffset.DateTime";
        await NewStore().CreateAsync(NewSession("s"));
        Assert.Null(await ExpireAfterSeconds("webBrowserSessions", started));

        NewStore(s => s.AddSignedChannelMongoDb(TimeSpan.FromDays(7)));
        Assert.Equal(7 * 86400, await ExpireAfterSeconds("webBrowserSessions", started));

        NewStore(s => s.AddSignedChannelMongoDb(TimeSpan.FromDays(30)));
        Assert.Equal(30 * 86400, await ExpireAfterSeconds("webBrowserSessions", started));

        // Not setting it leaves what is there; and what it expires on is a real date.
        NewStore();
        Assert.Equal(30 * 86400, await ExpireAfterSeconds("webBrowserSessions", started));
        Assert.Equal(BsonType.DateTime, (await Raw().Find(new BsonDocument()).SingleAsync(Cancel))["StartDateTimeOffset"]["DateTime"].BsonType);
    }

    [Fact]
    public void A_retention_shorter_than_a_session_is_refused()
    {
        var services = NewServer(s => s.AddSignedChannelMongoDb(TimeSpan.FromHours(8)));

        Assert.Throws<InvalidOperationException>(() => services.GetRequiredService<IChannelSessionStore>());
        _refused.Add(services);
    }

    /// <summary>
    /// The indexes make things fast and clean up; nothing depends on one to be right. A database user
    /// who may not create them, for one, used to stop the application from using the stores at all.
    /// </summary>
    [Fact]
    public async Task The_stores_work_when_their_indexes_cannot_be_created()
    {
        foreach (var collection in new[] { "webBrowserSessions", "channelTokens", "channelInstructions" })
        {
            // 64 indexes is MongoDB's limit, so one more is refused.
            var server = NewServer(_ => { });
            await server.GetRequiredService<MongoService>().Database.GetCollection<BsonDocument>(collection).Indexes.CreateManyAsync(
                Enumerable.Range(0, 63).Select(i => new CreateIndexModel<BsonDocument>(new BsonDocument($"Filler{i}", 1))), Cancel);
        }
        var stores = NewServer();

        var session = NewSession(connections: "c1");
        await stores.GetRequiredService<IChannelSessionStore>().CreateAsync(session);
        Assert.Equal(session.Id, (await stores.GetRequiredService<IChannelSessionStore>().RemoveConnectionIdAsync("c1"))?.Id);
        var tokens = stores.GetRequiredService<IChannelTokenStore>();
        Assert.True(await tokens.ConsumeAndValidateAsync("id", await tokens.GenerateAsync("id", TimeSpan.FromMinutes(1))));
        Assert.False(await tokens.ConsumeAndValidateAsync("id", await tokens.GenerateAsync("id", TimeSpan.FromSeconds(-1))));
        var instructions = stores.GetRequiredService<IChannelInstructionStore>();
        Assert.NotNull(await instructions.DownloadAsync("s", await instructions.StoreAsync("s", new ChannelInstruction("n", null), TimeSpan.FromMinutes(1))));
        Assert.Null(await instructions.DownloadAsync("s", await instructions.StoreAsync("s", new ChannelInstruction("n", null), TimeSpan.FromSeconds(-1))));
    }

    private async Task<double?> ExpireAfterSeconds(string collection, string field)
    {
        await SettledAsync(_servers[^1]);
        var indexes = await (await Raw(collection).Indexes.ListAsync(Cancel)).ToListAsync(Cancel);
        var index = indexes.SingleOrDefault(i => i["key"].AsBsonDocument.Contains(field));
        return index is not null && index.TryGetValue("expireAfterSeconds", out var seconds) ? seconds.ToDouble() : null;
    }
}
