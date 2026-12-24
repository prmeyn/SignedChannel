using System.Diagnostics;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using MongoDbService;

namespace SignedChannel.MongoDb.Tests;

/// <summary>What callers see while the database is down.</summary>
public sealed class DatabaseTroubleTests
{
    private const int TimeoutInMilliseconds = 1000;

    /// <summary>
    /// The stores created their indexes while being constructed. The container builds a singleton
    /// under a lock and tries again after a failure, so requests took turns, each waiting out the
    /// driver's timeout (30 seconds by default).
    /// </summary>
    [Fact]
    public async Task Callers_during_an_outage_each_wait_one_timeout_not_everyone_elses()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["MongoDbSettings:ConnectionString"] = $"mongodb://127.0.0.1:1/?serverSelectionTimeoutMS={TimeoutInMilliseconds}&connectTimeoutMS={TimeoutInMilliseconds}",
            ["MongoDbSettings:DatabaseName"] = "Unreachable"
        }).Build());
        services.AddMongoDbServices();
        services.AddSignedChannelMongoDb(TimeSpan.FromDays(1));
        await using var server = services.BuildServiceProvider();
        var elapsed = Stopwatch.StartNew();

        await Task.WhenAll(Enumerable.Range(0, 30).Select(i => Task.Run(() => Assert.ThrowsAnyAsync<Exception>(() => (i % 3) switch
        {
            0 => server.GetRequiredService<IChannelSessionStore>().GetByIdAsync("session"),
            1 => server.GetRequiredService<IChannelTokenStore>().GenerateAsync("id", TimeSpan.FromMinutes(1)),
            _ => (Task)server.GetRequiredService<IChannelInstructionStore>().StoreAsync("session", new ChannelInstruction("n", null), TimeSpan.FromMinutes(1))
        }))));

        Assert.InRange(elapsed.ElapsedMilliseconds, 0, 3 * TimeoutInMilliseconds);
    }
}
