/*
 * Copyright (c) 2026-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of NTSServer <https://github.com/OpenChargingCloud/NTSServer>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Collections.Concurrent;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

#endregion

namespace cloud.charging.open.NTSServer.SecureShell
{

    /// <summary>
    /// The dedicated SSH listener of the time server: serves ONLY
    /// <c>ntske/1@open.charging.cloud</c> (and, where enabled,
    /// <c>ntp@open.charging.cloud</c>) on <c>ntsServer.listen</c> and
    /// <c>ntsServer.ssh.port</c>, with its own Ed25519 host key beside
    /// <c>ntske-tls.pem</c>, and completely separate from the node's
    /// administrative SSH server (no shell, no exec, no SFTP, no forwarding,
    /// no passwords).
    /// </summary>
    /// <remarks>
    /// Behaves identically to NTS-KE over TLS:
    /// <list type="bullet">
    ///   <item>Listens on <c>ntsServer.listen</c> (default <c>0.0.0.0</c>, independent of <c>--any</c> and the web interface / admin SSH).</item>
    ///   <item>Runs regardless of <c>--no-ssh</c> on the node's administrative SSH server.</item>
    ///   <item>Only listens while <see cref="TimeServerHost"/> is serving synchronized time.</item>
    ///   <item>Enforces <c>ntsServer.access</c> (IP/CIDR allow and deny lists) before sending the SSH version or host key.</item>
    ///   <item>Accepts systemd-handed sockets (<c>ListenStream=</c>) just like NTS-KE over TLS.</item>
    /// </list>
    /// </remarks>
    public sealed class NTSSSHServer : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The dedicated Ed25519 host key file kept in the owner-only
        /// <c>ntsServer/</c> directory beside <c>ntske-tls.pem</c>,
        /// <c>masterKeys.json</c> and <c>signingKeys.json</c>.
        /// </summary>
        public const String HostKeyFileName = "ssh_host_ed25519_key";

        private readonly ISshHostKey                        hostKey;
        private readonly NTSClientSSHSignIns                clients;
        private readonly HTTPExtAPI                         extAPI;
        private readonly Func<IUser, Boolean>               accountMayRunNTSKE;
        private readonly SshSubsystemHandler                serveNTSKE;
        private readonly SshSubsystemHandler                serveNTP;
        private readonly Func<Boolean>                      isNTSKEEnabled;
        private readonly Func<Boolean>                      isNTPEnabled;
        private readonly Func<TimeSpan>                     recheckEvery;
        private readonly TimeProvider                       clock;
        private readonly EventLog                           log;

        private readonly ConcurrentDictionary<String, Func<String?>>      sessionRechecks   = new ();
        private readonly ConcurrentDictionary<String, Boolean>            signedInAsClient  = new ();
        private readonly ConcurrentDictionary<String, String>             signInKeys        = new ();
        private readonly ConcurrentDictionary<User_Id, DateTimeOffset>    clashesWarned     = new ();

        private volatile NTPAccessList                      accessList  = NTPAccessList.Everyone;
        private          SshServer?                         server;
        private          Int64                              lastSessionId;

        #endregion

        #region Properties

        /// <summary>
        /// Where this listener's Ed25519 host key is kept on disk.
        /// </summary>
        public String   HostKeyPath  { get; }

        /// <summary>
        /// The host key's algorithm and SHA-256 fingerprint ("ssh-ed25519 SHA256:...").
        /// </summary>
        public String   HostKey      { get; }

        /// <summary>
        /// Whether this listener is currently bound and accepting connections.
        /// </summary>
        public Boolean  IsListening
            => server is not null;

        /// <summary>
        /// How many SSH connections are currently open to the time service.
        /// </summary>
        public Int32    Connections
            => server?.ConnectionCount ?? 0;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create the dedicated SSH listener of the time server, loading or
        /// creating its Ed25519 host key in <paramref name="Directory"/>.
        /// </summary>
        public NTSSSHServer(String                Directory,
                            NTSClientSSHSignIns   Clients,
                            HTTPExtAPI            ExtAPI,
                            Func<IUser, Boolean>  AccountMayRunNTSKE,
                            SshSubsystemHandler   ServeNTSKE,
                            SshSubsystemHandler   ServeNTP,
                            Func<Boolean>         IsNTSKEEnabled,
                            Func<Boolean>         IsNTPEnabled,
                            Func<TimeSpan>        RecheckEvery,
                            TimeProvider          Clock,
                            EventLog              Log)
        {

            this.HostKeyPath         = Path.Combine(Directory, HostKeyFileName);
            this.clients             = Clients;
            this.extAPI              = ExtAPI;
            this.accountMayRunNTSKE  = AccountMayRunNTSKE;
            this.serveNTSKE          = ServeNTSKE;
            this.serveNTP            = ServeNTP;
            this.isNTSKEEnabled      = IsNTSKEEnabled;
            this.isNTPEnabled        = IsNTPEnabled;
            this.recheckEvery        = RecheckEvery;
            this.clock               = Clock;
            this.log                 = Log;

            this.hostKey             = LoadOrCreateHostKey(HostKeyPath, Log);
            this.HostKey             = $"{hostKey.AlgorithmNames[0]} {SshFingerprint.Sha256(hostKey.PublicKeyBlob)}";

        }

        #endregion


        #region StartAsync(Listen, Port, AccessList, HandedOver = null) / StopAsync()

        /// <summary>
        /// Bind the dedicated time-service SSH listener on <paramref name="Listen"/>:<paramref name="Port"/>
        /// (or accept on a socket systemd handed over).
        /// </summary>
        public async Task StartAsync(IPAddress      Listen,
                                     IPPort         Port,
                                     NTPAccessList  AccessList,
                                     Socket?        HandedOver = null)
        {

            await StopAsync();

            this.accessList = AccessList;

            var authenticator = new Authenticator(this);

            var made = new SshServer(new SshServerOptions {
                                         HostKeys             = [ hostKey ],
                                         Authenticator        = authenticator,
                                         AuthorizeConnection  = AuthorizeConnection,
                                         AuthorizeSession     = AuthorizeSession,
                                         ShellHandler         = null,
                                         ExecHandler          = null,
                                         SftpFileSystem       = null,
                                         SftpSessions         = null,
                                         Subsystems           = SubsystemFor,
                                         AuditSink            = new DelegateAuditSink(Audited),
                                         RequireStrictKex     = true,
                                         ShutdownGracePeriod  = TimeSpan.FromSeconds(3)
                                     });

            try
            {
                if (HandedOver is not null)
                    await made.StartAsync(HandedOver);
                else
                    await made.StartAsync(new IPSocket(Listen, Port));
            }
            catch
            {
                await made.DisposeAsync();
                throw;
            }

            this.server = made;

        }

        /// <summary>
        /// Stop accepting connections on the dedicated time-service SSH listener
        /// and end all open sessions.
        /// </summary>
        public async Task StopAsync()
        {

            var running = Interlocked.Exchange(ref server, null);

            if (running is not null)
                await running.DisposeAsync();

            sessionRechecks.Clear();
            signedInAsClient.Clear();
            signInKeys.Clear();

        }

        /// <summary>
        /// Update the IP/CIDR access list in effect for new connections.
        /// </summary>
        public void UpdateAccess(NTPAccessList AccessList)
            => this.accessList = AccessList;

        /// <summary>
        /// Immediately re-check every open time-service SSH session against
        /// the current client list, account keys and subsystem toggles, ending
        /// any session that is no longer permitted.
        /// </summary>
        public Int32 RecheckSessions()
        {

            var ended = 0;

            foreach (var recheck in sessionRechecks.Values.ToArray())
                if (recheck() is not null)
                    ended++;

            return ended;

        }

        public ValueTask DisposeAsync()
            => new (StopAsync());

        #endregion


        #region (private) Connection & Session Policy

        private String? AuthorizeConnection(IPSocket? Peer,
                                            IPSocket? Local)
        {

            if (accessList.Allows(Peer?.IPAddress.ToDotNet()))
                return null;

            return "denied by ntsServer.access";

        }

        private ValueTask<String?> AuthorizeSession(SshSessionInfo    Session,
                                                    CancellationToken CancellationToken)
        {

            var (isClient, clash) = ClassifyLogin(Session.Username);

            if (clash is not null)
                return ValueTask.FromResult<String?>(clash);

            signedInAsClient[Session.ConnectionId] = isClient;

            return ValueTask.FromResult<String?>(null);

        }

        private (Boolean IsClient, String? Clash) ClassifyLogin(User_Id Login)
        {

            var isClient  = clients.Knows(Login);
            var isAccount = extAPI.TryGetUser(Login, out var user) && user is not null;

            if (isClient && isAccount)
                return (false, $"'{Login}' is both an account and an NTS client, and is let in as neither until one of them is renamed");

            return (isClient, null);

        }

        private void WarnOfClash(User_Id Username, String Clash)
        {

            var now = clock.GetUtcNow();

            if (clashesWarned.TryGetValue(Username, out var warned) && now - warned < TimeSpan.FromMinutes(1))
                return;

            clashesWarned[Username] = now;
            log.Warning($"{Clash[..1].ToUpperInvariant()}{Clash[1..]}.", "ntsserver", "ssh", "auth", "security");

        }

        private IReadOnlySet<String> PermittedSubsystems()
        {

            var set = new HashSet<String>(StringComparer.Ordinal);

            if (isNTSKEEnabled())
                set.Add(NTSKE_SSH.SubsystemName);

            if (isNTPEnabled())
                set.Add(NTPOverSSH.SubsystemName);

            return set;

        }

        private SshSessionRestrictions Confine(SshSessionRestrictions Base)

            => Base.And(new SshSessionRestrictions(
                            AllowPty:             false,
                            AllowPortForwarding:  false,
                            PermittedSubsystems:  PermittedSubsystems()
                        ));

        private String? WhySessionMayNotGoOn(SshSessionInfo  Session,
                                             String          SubsystemName)
        {

            if (SubsystemName == NTSKE_SSH.SubsystemName && !isNTSKEEnabled())
                return "NTS-KE over SSH was switched off";

            if (SubsystemName == NTPOverSSH.SubsystemName && !isNTPEnabled())
                return "NTP over SSH was switched off";

            var (nowIsClient, clash) = ClassifyLogin(Session.Username);

            if (clash is not null)
                return clash;

            var wasClient = signedInAsClient.TryGetValue(Session.ConnectionId, out var remembered)
                                ? remembered
                                : nowIsClient;

            if (wasClient)
            {

                if (!nowIsClient)
                    return $"there is no NTS client '{Session.Username}' any more";

                return clients.WhyNoLongerIn(Session);

            }

            if (nowIsClient)
                return $"'{Session.Username}' is an NTS client now, and no account";

            if (!extAPI.TryGetUser(Session.Username, out var user) || user is null)
                return $"there is no account '{Session.Username}' any more";

            if (user.IsDisabled)
                return $"the account '{user.Id}' was switched off";

            if (!accountMayRunNTSKE(user))
                return $"the account '{user.Id}' may no longer run '{NTSServerAccess.KeyExchange}'";

            if (Session.PublicKeyBlob is not Byte[] key ||
                extAPI.FindSSHKey(user.Id, key, clock.GetUtcNow()) is null)
            {
                return $"the key {Session.PublicKeyFingerprint} is no longer one '{user.Id}' signs in with";
            }

            return null;

        }

        private ValueTask<SshSubsystemHandler?> SubsystemFor(SshSessionInfo     Session,
                                                             String             Name,
                                                             CancellationToken  CancellationToken)
        {

            SshSubsystemHandler? inner = Name switch {
                                             NTSKE_SSH.SubsystemName  when isNTSKEEnabled() => serveNTSKE,
                                             NTPOverSSH.SubsystemName when isNTPEnabled()   => serveNTP,
                                             _                                              => null
                                         };

            if (inner is null)
                return ValueTask.FromResult<SshSubsystemHandler?>(null);

            if (WhySessionMayNotGoOn(Session, Name) is String why)
                throw new InvalidOperationException(why);

            return ValueTask.FromResult<SshSubsystemHandler?>((context, token) => ServeSubsystemAsync(Name, inner, context, token));

        }

        private async ValueTask ServeSubsystemAsync(String               SubsystemName,
                                                    SshSubsystemHandler  Handler,
                                                    SshSubsystemContext  Context,
                                                    CancellationToken    CancellationToken)
        {

            var session    = Context.Session;
            var sessionId  = $"{session.ConnectionId}/{Interlocked.Increment(ref lastSessionId)}";
            using var cts  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            String? ended  = null;

            String? Recheck()
            {

                if (Volatile.Read(ref ended) is String already)
                    return already;

                if (WhySessionMayNotGoOn(session, SubsystemName) is not String why)
                    return null;

                if (Interlocked.CompareExchange(ref ended, why, null) is null)
                    cts.Cancel();

                return Volatile.Read(ref ended);

            }

            sessionRechecks[sessionId] = Recheck;

            var interval = recheckEvery();
            if (interval <= TimeSpan.Zero)
                interval = TimeSpan.FromSeconds(5);

            using var watch = clock.CreateTimer(_ => Recheck(), null, interval, interval);

            try
            {
                await Handler(Context, cts.Token);
            }
            catch (OperationCanceledException) when (ended is not null && !CancellationToken.IsCancellationRequested)
            {
                log.Notice($"'{session.Username}' was ended on '{SubsystemName}': {ended}.", "ntsserver", "ssh", "auth", "security");
            }
            finally
            {
                await watch.DisposeAsync();
                sessionRechecks.TryRemove(sessionId, out _);
            }

        }

        private void Audited(SshAuditEvent Event)
        {

            var from = Event.PeerEndpoint is not null ? $" from {Event.PeerEndpoint}" : "";

            switch (Event)
            {

                case AuthMethodSucceededEvent succeeded:
                    if (succeeded.Identity is not null && Event.ConnectionId is not null)
                        signInKeys[Event.ConnectionId] = succeeded.Identity;
                    break;

                case AuthenticationSucceededEvent signedIn:
                    signInKeys.TryRemove(Event.ConnectionId ?? "", out var key);
                    log.Debug($"'{signedIn.Username}' signed in to NTS-SSH{from}" +
                              (key is not null ? $" with {key}." : "."),
                              "ntsserver", "ssh", "auth");
                    break;

                case AuthenticationFailedEvent gaveUp:
                    log.Warning($"Somebody{from} failed to sign in to NTS-SSH as '{gaveUp.Username}' ({gaveUp.FailedAttempts} attempt(s)), and was disconnected.",
                                "ntsserver", "ssh", "auth", "security");
                    break;

                case PolicyDeniedEvent denied:
                    log.Info($"Refused on NTS-SSH{from}: {denied.PolicyType}{(denied.Target.Length > 0 ? $" '{denied.Target}'" : "")} - {denied.Reason}.",
                             "ntsserver", "ssh", "security");
                    break;

                case ConnectionClosedEvent:
                    if (Event.ConnectionId is not null)
                    {
                        signInKeys.TryRemove(Event.ConnectionId, out _);
                        signedInAsClient.TryRemove(Event.ConnectionId, out _);
                    }
                    break;

            }

        }

        #endregion

        #region (private) Authenticator

        private sealed class Authenticator(NTSSSHServer Owner) : ISshUserAuthenticator
        {

            public IReadOnlyList<String> OfferedMethods
                => [ "publickey" ];

            public async ValueTask<Boolean> AuthorizePublicKeyAsync(SshPublicKeyAuthRequest  Request,
                                                                    CancellationToken        CancellationToken = default)
            {

                if (!Owner.isNTSKEEnabled() && !Owner.isNTPEnabled())
                    return false;

                var (isClient, clash) = Owner.ClassifyLogin(Request.Username);

                if (clash is not null)
                {
                    Owner.WarnOfClash(Request.Username, clash);
                    return false;
                }

                if (isClient)
                    return await Owner.clients.AuthorizePublicKeyAsync(Request, CancellationToken);

                if (!Owner.extAPI.TryGetUser(Request.Username, out var user) ||
                    user is null                                             ||
                    user.IsDisabled                                          ||
                    !Owner.accountMayRunNTSKE(user))
                {
                    return false;
                }

                return Owner.extAPI.FindSSHKey(user.Id, Request.PublicKeyBlob, Owner.clock.GetUtcNow()) is not null;

            }

            public async ValueTask<SshSessionRestrictions> GetRestrictionsAsync(SshPublicKeyAuthRequest  Request,
                                                                                CancellationToken        CancellationToken = default)
            {

                var (isClient, clash) = Owner.ClassifyLogin(Request.Username);

                if (clash is not null)
                    return new SshSessionRestrictions(AllowPty: false, AllowPortForwarding: false, PermittedSubsystems: new HashSet<String>());

                if (isClient)
                    return Owner.Confine(await Owner.clients.GetRestrictionsAsync(Request, CancellationToken));

                var keyRestrictions = Owner.extAPI.FindSSHKey(Request.Username, Request.PublicKeyBlob, Owner.clock.GetUtcNow())?.Key.Restrictions
                                          ?? SshSessionRestrictions.None;

                return Owner.Confine(keyRestrictions);

            }

            public ValueTask<Boolean> AuthorizePasswordAsync(User_Id            Username,
                                                             String             Password,
                                                             CancellationToken  CancellationToken = default)
                => ValueTask.FromResult(false);

            public ValueTask<SshSessionRestrictions> GetRestrictionsAsync(User_Id            Username,
                                                                          String             Method,
                                                                          CancellationToken  CancellationToken = default)
                => ValueTask.FromResult(Owner.Confine(SshSessionRestrictions.None));

        }

        #endregion

        #region (private static) LoadOrCreateHostKey(Path, Log)

        private static ISshHostKey LoadOrCreateHostKey(String    FilePath,
                                                       EventLog  Log)
        {

            var directory = Path.GetDirectoryName(FilePath)!;
            OwnerOnly.Directory(directory, complaint => Log.Warning(complaint, "ntsserver", "ssh", "security"));

            if (File.Exists(FilePath))
            {
                try
                {
                    return SshKeyGenerator.LoadPrivateKey(File.ReadAllText(FilePath)).Key;
                }
                catch (Exception problem)
                {
                    throw new InvalidOperationException(
                              $"The NTS-SSH host key in '{FilePath}' could not be read: {problem.Message} " +
                              "Repair it, or remove it for a new one - which every NTS client pinning it will take for another server.",
                              problem
                          );
                }
            }

            var key = SshHostKey.GenerateEd25519();

            SshKeyGenerator.WriteKeyPairAsync(key, FilePath, Comment: $"ntske@{Environment.MachineName}").GetAwaiter().GetResult();

            Log.Metrological(LogLevel.Notice,
                             $"A host key was made for NTS-KE/NTP over SSH: {key.AlgorithmNames[0]} {SshFingerprint.Sha256(key.PublicKeyBlob)}, " +
                             $"kept in '{FilePath}'.",
                             "ntsserver", "ssh", "security");

            return key;

        }

        #endregion

    }

}
