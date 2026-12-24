# SignedChannel

A session-bound **signed channel** between a browser and an ASP.NET Core server:

- **Browser → server** is signed HTTP. Every request carries a signature made with a key pair
  generated per session, so a request cannot be forged or replayed.
- **Server → browser** is SignalR push, on a presence-tracked connection — so the server knows
  when a tab goes away, and can send your application's own events to the tabs that are there.
- **Business logic is actions, not controllers.** You write classes implementing
  `ISecureWebBrowserAction<TRequest, TResponse>`; they are resolved by wire name through a
  namespace convention. No route table, no per-endpoint auth plumbing.

| Package | Registry | What it is |
| --- | --- | --- |
| `SignedChannel` | NuGet | The server half: handshake, dispatcher, presence hub, push, sign-in/out |
| `SignedChannel.MongoDb` | NuGet | MongoDB storage for sessions, instructions and tokens |
| `signed-channel-client` | npm | The browser half, framework-agnostic |

All three version in lockstep from one git tag, so the client and server halves of the protocol
cannot drift apart.

## Getting started

**Server** (`Program.cs`):

```csharp
builder.Services.BindSignedChannelConfiguration(builder.Configuration);
builder.Services.AddSignedChannel(options =>
{
    options.ActionAssembly  = typeof(Program).Assembly;   // where your actions live
    options.RootNamespace   = "MyApp";
    options.DevActionPrefix = "MyApp.Dev.";               // keep the trailing dot
});
builder.Services.AddSignalR();
builder.Services.AddSignedChannelMongoDb();   // sessions, instructions and tokens on MongoDB

app.MapSignedChannelHub();   // both must come before any SPA fallback route
app.MapSignedChannel();
```

`ActionAssembly` and `RootNamespace` have no sensible default and are validated at startup.
Without `AddSignedChannelMongoDb` you must register your own `IChannelSessionStore`; the
instruction and token stores then default to in-memory, which is fine for one instance and wrong
for more than one.

**Browser:**

```ts
import { ChannelCore, CryptoCore, SessionApi, SessionStore, SignalRChannelConnection } from 'signed-channel-client';
import * as signalR from '@microsoft/signalr';   // or the global from signalr.min.js

const crypto = new CryptoCore();
const store = new SessionStore();
const connection = new SignalRChannelConnection({ signalR });
const channel = new ChannelCore(connection, new SessionApi(crypto, store), store, crypto);
channel.onSignedOut = () => location.assign('/sign-in');
channel.start('en');
```

On start the channel registers a session, proves it owns the connection (an encrypted challenge
only that session's key can read) and joins the session's group. All of that is built in; wire
names under `Channel.` belong to the package, and an application action that would answer one
fails startup.

## Browser → server: actions

An action is a class in the right place. The wire name `"Orders.Ship"` resolves to
`MyApp.Orders.Actions.WebApp.Ship.ShipAction`:

```csharp
namespace MyApp.Orders.Actions.WebApp.Ship;

public sealed record ShipRequest : MessageWebBrowserRequestBase
{
    [JsonPropertyName("orderId")] public required string OrderId { get; init; }
}

public sealed class ShipAction : ISecureWebBrowserAction<ShipRequest, MessageWebBrowserResponseBase>
{
    private readonly OrderService _orders;

    // Constructor dependencies are injected — no DI registration needed.
    public ShipAction(OrderService orders) => _orders = orders;

    public WebBrowserActionsValidationResult ValidateFromWebBrowser(string sessionId, string? userId, string? latestDeviceId, ShipRequest? request) =>
        new() { IsValid = !string.IsNullOrWhiteSpace(request?.OrderId) };

    public Task<bool> HasAccess(HttpRequest httpRequest, string sessionId, string? userId, string? latestDeviceId, ShipRequest? request) =>
        Task.FromResult(userId is not null);   // signed in

    public async Task<MessageWebBrowserResponseBase> ProcessMessageFromWebBrowserAsync(
        HttpRequest httpRequest, string sessionId, string signalRConnectionId, string? userId, string? latestDeviceId,
        ShipRequest? request, string jobId, CancellationToken cancellationToken)
    {
        await _orders.ShipAsync(request!.OrderId);
        return new MessageWebBrowserResponseBase();
    }
}
```

```ts
const response = await channel.send('Orders.Ship', { orderId: 'o-42' });
```

`send` signs the request and adds the page context (`currentUrl`, `referrerUrl`). A rejected
request (validation, access, unknown action) resolves to an empty object rather than throwing, so
optional-chain the result.

## Server → browser: custom events

Your application's events are called **instructions**: a name you choose and an optional payload
(usually JSON). There is nothing to declare or register on either side — push a name from the
server, listen for the same name in the browser.

### 1. Push from the server

Inject `ChannelPushService` and call `PushInstructionAsync` with the session to tell. Inside an
action, the session and the calling tab's connection are parameters:

```csharp
public sealed class ShipAction : ISecureWebBrowserAction<ShipRequest, MessageWebBrowserResponseBase>
{
    private readonly OrderService _orders;
    private readonly ChannelPushService _push;

    public ShipAction(OrderService orders, ChannelPushService push)
    {
        _orders = orders;
        _push = push;
    }

    // ValidateFromWebBrowser and HasAccess as above.

    public async Task<MessageWebBrowserResponseBase> ProcessMessageFromWebBrowserAsync(
        HttpRequest httpRequest, string sessionId, string signalRConnectionId, string? userId, string? latestDeviceId,
        ShipRequest? request, string jobId, CancellationToken cancellationToken)
    {
        var order = await _orders.ShipAsync(request!.OrderId);

        await _push.PushInstructionAsync(
            sessionId,
            "Orders.Shipped",                                    // your event name
            JsonSerializer.Serialize(new { order.Id, order.TrackingNumber }),
            validity: TimeSpan.FromMinutes(1),                   // how long the tabs have to collect it
            exceptConnectionId: signalRConnectionId);            // optional: skip the tab that asked

        return new MessageWebBrowserResponseBase();
    }
}
```

Anywhere else — a background job, a webhook, another user's action — works the same way, as long
as you know the session id:

```csharp
public sealed class CourierWebhook(ChannelPushService push, MySessionIndex sessions)
{
    public async Task OnDeliveredAsync(string userId, string orderId)
    {
        foreach (var sessionId in await sessions.LiveSessionsOfAsync(userId))
        {
            await push.PushInstructionAsync(sessionId, "Orders.Delivered",
                JsonSerializer.Serialize(new { orderId }), TimeSpan.FromMinutes(5));
        }
    }
}
```

The channel does not keep a user → sessions index: who should hear about what is your
application's business. The natural place to record it is where you sign a session in (below),
since that is the moment you know both ids.

### 2. Listen in the browser

```ts
const unsubscribe = channel.on('Orders.Shipped', (payload) => {
  const { id, trackingNumber } = JSON.parse(payload!);
  showToast(`Order ${id} shipped — ${trackingNumber}`);
});

// When the page or component goes away:
unsubscribe();
```

The handler receives the payload exactly as the server passed it — a string, or null when there
was none. Any number of handlers may listen to one name; a name nobody listens to is ignored.
In Angular, call `on` in a service or component and pass the returned function to
`DestroyRef.onDestroy`.

### How delivery works, and its limits

- The instruction is stored on the server and only a short pointer is pushed over SignalR,
  encrypted to the session's key. (Pushes have no size limit since 10.10.0, but a pointer keeps
  the instruction out of SignalR and lets only the addressed session collect it.)
  The browser then downloads the instruction over the signed channel. Only the session it was
  addressed to can collect it.
- **It reaches the tabs that are connected and verified at that moment.** Nothing is queued for
  tabs that open later, and an instruction nobody collected is discarded when `validity` runs
  out. For state that must not be missed, have the page re-read it (with an action) when it loads,
  and treat instructions as "something changed, look again".
- Delivery is best-effort, like any push: keep payloads small and idempotent to apply, and do not
  rely on ordering between different instructions.
- Names starting with `Channel.` are reserved for the protocol.

## Signing a session in and out

The channel never decides who someone is. Authenticate however you like — passkeys, OIDC, a
magic link — then tell it, through `ChannelSessionService`:

```csharp
await channelSessions.SignInAsync(sessionId, yourOwnUserId);
await mySessionIndex.AddAsync(yourOwnUserId, sessionId);   // if you push to users later
```

That pushes `Channel.SignedIn` to every tab of the session, where `channel.onSignedIn` fires and
`channel.isSignedIn` becomes true. It returns `false`, and signs nothing in, when the session is
gone or was signed out.

**Signing out covers the browser.** Each tab is its own session, but a person signs out of a
browser, not a tab: `channel.signOut()` (the built-in `Channel.SignOut`) and the server's
`SignOutBrowserAsync(sessionId)` end **every** signed-in session of that person in that browser,
and each of their tabs ends in `channel.onSignedOut`. Someone else signed in elsewhere in the same
browser is left alone. `SignOutAsync(sessionId)` still ends a single session.

A browser's sessions share one secret: the HttpOnly `session_secret` cookie every signed-in request
is checked against, so a signing key stolen by script is useless outside that browser. Registration
reuses the cookie the browser already has, a failed check refuses the request without deleting it,
and sign-out leaves it in place for the browser's other sessions.

**Sign-out is final.** A signed-out session is ended for good: every request on it except
`Channel.SignOut` gets `401 {"code":"session_ended"}`, and the client answers by dropping its keys
and calling `onSignedOut`, so the browser's next sign-in happens on a **new** session. This covers
the tab that missed the `Channel.SignedOut` push (asleep, or reconnecting): it can no longer sign
the old session in again, which would revive keys that were signed out and run two sign-ins — or
two people — through one session id.

The user id is opaque: echoed to actions, used to decide whether a request counts as signed in,
never interpreted. That is what lets a confidential OIDC client hand over the `sub` from its own
callback and get an authenticated channel out of it.

Signed-in sessions expire after inactivity and at an absolute limit (`SessionExpiry` section of
configuration). Every signed-in response carries the expiry, mirrored on the client as
`channel.sessionExpiresAtUtc` / `onExpiryChange`; `channel.keepAlive()` extends it.

## Optional hooks

Register any of these and the channel calls them; leave them out and it does not.

| Interface | Called for |
| --- | --- |
| `IChannelSessionObserver` | a session registering — per-browser bookkeeping |
| `IChannelActivityRecorder` | a completed action — your audit trail |
| `ISessionDeviceResolver` | the device behind a signed-in session |
| `IPresenceObserver` | connections opening, binding to a session, and closing |
| `IConnectionChangeNotifier` | a signed-in session gaining or losing a tab |
| `IChannelSignOutObserver` | a browser signing out — your own cookies, a companion device |
| `IChannelJobRegistry` | each action as a cancellable job — its token outlives the request, for work that reports `percentageComplete` below 100 |
| `IChannelRateLimiter` | each registration (`browser:{webBrowserId}`) and action (`session:{sessionId}`) — refuse with 429 |

## Running several servers

- **Shared storage:** `AddSignedChannelMongoDb()`, or shared stores of your own.
- **A SignalR backplane** (Redis, for example), so a push reaches the server holding the browser's socket.
- **Sticky sessions,** so all of a browser's requests reach one server. SignalR itself needs this to open
  a connection, unless every client uses WebSockets with `skipNegotiation`. A signed request may reach any server.

A server that crashes never reports its connections closed, so their ids stay on their sessions
(`ConnectionIds`; the MongoDB store keeps the newest 50). If you count them, record which server holds
each connection (`IPresenceObserver`) and call `PruneConnectionIdsAsync` when one stops responding.

## How long sessions are kept

Sessions stay in MongoDB until you delete them. To have MongoDB do it, pass how long after its start a
session goes. That must be longer than a session can last (`SessionExpiry:AbsoluteSeconds`, 8 hours by default):

```csharp
builder.Services.AddSignedChannelMongoDb(sessionRetention: TimeSpan.FromDays(30));
```

A store derived from `MongoChannelSessionStore<TRecord>` passes it to the base constructor. Calling the
registration without a retention later leaves an expiry that is already on the collection; drop the
`StartDateTimeOffset.DateTime` index to stop it.

## Versioning

The major version follows the .NET version it targets (10.x is .NET 10), so it is **not** a
breaking-change signal: a minor release can change the API, and the release notes say so. Both
halves always release together under one version; pin the pair exactly (`10.2.1`, not `^10.2.0`)
and read the release notes before moving.

**10.11.2** — MongoDbService 10.3.7. No other change.

**10.11.1** — the MongoDB stores create their indexes in the background. No protocol or API break.
- **While the database is down,** a request waits out one timeout. The stores used to create their indexes
  while being constructed, so requests queued for that, one full timeout each.
- **If an index cannot be created,** the stores still work, and a warning is logged and it is tried again
  after a minute. It used to stop them from being constructed at all.
- A store you construct or derive yourself: pass an `ILogger` to the new constructor to get that warning.

**10.11.0** — storage and several-server fixes. No protocol change.
- **A tab is no longer dropped when its request reaches another server than its socket.** That server took
  a socket it did not hold for a closed one. A connection registered after it closed on another server is
  removed about 30 seconds later.
- **`SignInAsync` returns false** when the session is signed out while signing in. It used to return true
  and announce a sign-in that had not happened.
- **Two identical handshakes sent together** answer `201` and `409`, not `201` and `500`.
- **MongoDB:** an index for looking up a closing connection, created at first use; a session keeps its
  newest 50 connections; optional `sessionRetention` (off by default).

**10.10.0** — **protocol change: update the npm client and the NuGet packages together**; a 10.9
browser cannot register with a 10.10 server, nor the other way round. Built on PublicKeyUtils 10.3.0.
- **Suites.** The browser names its suite of algorithms inside the signed registration blob
  (`EncryptionPublicKeyWithTimestampRequest.Suite`), so it cannot be downgraded in transit. The only
  suite is `"sc2"` (`ChannelSuites.Sc2`): ECDSA P-384 + SHA-512 signatures, RSA-OAEP-256 (2048+ bits)
  to wrap per-message AES-256-GCM keys. The handshake refuses a missing or unknown suite, a verifying key
  on another curve and an encryption key with another `alg`. The session stores its suite
  (`ChannelSessionRecord.Suite`); a session without one (written before 10.10) gets `401`, and the
  browser registers again.
- **`SignedChannelOptions.AllowedSuites`** (default: every known suite) lets a host switch a suite off
  without waiting for a release. It can only narrow the list: an unknown id or an empty list fails
  startup. Sessions on a switched-off suite get `401` and re-register on an allowed one.
- **Hybrid encryption for everything sent to the browser.** The handshake answer and every push are a
  PublicKeyUtils `HybridEnvelope` (AES-256-GCM, its key RSA-OAEP-wrapped), so pushes are no longer limited
  to 190 bytes. The client unwraps each AES key straight into a non-extractable `CryptoKey`; its RSA
  private key now has the `unwrapKey` usage only. `CryptoCore.decryptMessage` takes an envelope.
- Validator constructors take `IOptions<SignedChannelOptions>` (both are registered for you).

**10.9.0** — crypto hardening, built on PublicKeyUtils 10.2.0. The browser client already does all
of this, so it is unaffected; other clients that speak the protocol (a companion app, a worker) may not be:
- **SHA-512 signatures only.** The handshake answers `400` ("HashAlgorithm must be SHA-512") and the
  dispatcher refuses any action signed with another hash. `ChannelCrypto.VerifySignature` enforces it too;
  the value is `ChannelCrypto.SignatureHashAlgorithm`.
- **Weak encryption keys are refused at the handshake:** the JWK must have `kty` `"RSA"`, a 2048–16384
  bit modulus and exponent 65537. WebCrypto's `exportKey("jwk")` always includes `kty`; a hand-built JWK
  must add it.
- Token, instruction-pointer and cookie hashes are compared in constant time (new
  `ChannelCrypto.HashesEqual`), in the in-memory stores and in `SignedChannel.MongoDb`.

**10.8.0** — two optional dispatcher hooks, both inert unless registered. `IChannelJobRegistry`: the
action receives the registry's cancellation token instead of the request's, the response's `jobId` is
stamped, and a response below 100 percent complete is handed to `OnStillRunningAsync` and left
registered for the action to release; anything else is unregistered. `IChannelRateLimiter`: asked
after validation on registration and on every action; a refusal is `429 Too Many Requests`. No wire
changes for hosts that register neither. Update the npm client and the NuGet packages together.

**10.7.0** — the browser client reports `navigator.maxTouchPoints` at registration, and
`SessionRegisteredContext.MaxTouchPoints` hands it to the host: 0 on a Mac, 5 on an iPad, whose Safari
sends a Mac user-agent word for word. Optional on the wire (older clients omit it) and in the context.
Update the npm client and the NuGet packages together.

**10.6.0** — `SessionRegisteredContext.UserAgentClientHint`: the browser's `Sec-CH-UA` client hint,
alongside `UserAgent`. It names browsers whose user-agent is Chrome's word for word, such as Brave;
Firefox and Safari do not send it. A new optional last parameter, so existing code compiles.

**10.5.0** — an expired session is stamped with **when it expired**, not when something noticed.
Expiry is computed rather than written, so an abandoned session used to get the time of its next
request, or of a browser-wide sign-out hours later — which made it look as if it had lasted until then.
- `SignOutBrowserAsync` (and so `Channel.SignOut`) no longer signs out sessions that have already
  expired: they are stamped with their expiry, without a `SignedOut` push, and not counted.
- The dispatcher's `session_expired` path stamps the expiry.
- `IChannelSessionStore` gained `SetLogoutAsync(sessionId, loggedOutAt)`, with a default that stamps
  the current time, so custom stores compile and behave as before until they override it.
- **The first stamp wins:** `SetLogoutAsync` no longer overwrites an existing sign-out time
  (`MongoChannelSessionStore` used to, so signing out an ended session moved its end). If you implement
  the store yourself, filter on `LogoutDateTimeOffset == null` too.
- `ChannelSessionService`'s constructor also takes `SessionExpiryPolicy` (already registered).

**10.4.0** —
- **One `session_secret` per browser**, shared by its sessions. Each registration used to replace the
  browser's cookie, so opening a tab broke every other signed-in tab's next request — and the failed
  check deleted the cookie, taking the new tab down too.
- **Sign-out covers the browser:** `Channel.SignOut` and the new `ChannelSessionService.SignOutBrowserAsync`
  end all signed-in sessions of that person in that browser. `IChannelSessionStore` gained
  `GetSignedInSessionIdsOfBrowserAsync`, with a default that returns the session alone, so custom stores
  compile and keep signing out one session until they override it.
- **Back/forward cache:** the browser client closes its connection on every page hide, including a
  page frozen into the cache (Chrome kept those connections, and so the server's tab counts, alive
  for 10 minutes), and reconnects on restore. New `ChannelCore.onConnectionVerified`, fired for every
  verified connection.

**10.3.0** — a signed-out session is ended for good (see *Signing a session in and out*).
`ChannelSessionService.SignInAsync` now returns `Task<bool>`. If you implement `IChannelSessionStore`
yourself, `SetUserIdAsync` must no longer clear `LogoutDateTimeOffset` — the opposite of what it
had to do before.

The code is extracted from a production implementation (uSignIn) rather than written fresh.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
