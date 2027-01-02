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
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Urdr;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Logging;

using cloud.charging.open.NTSServer.SecureShell;

using NornNTSServer = org.GraphDefined.Vanaheimr.Norn.NTS.NTSServer;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// The Norn NTS server that answers: NTS-KE over TLS 1.3 on its TCP port,
    /// NTP and NTP+NTS (NTPv4 and, where enabled, NTPv5) on its UDP port,
    /// NTP over TLS on its optional TCP port, and NTS-KE and NTP over SSH
    /// handed to it by the node's SSH server - and the one place that makes it,
    /// starts it and makes it anew.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The description of the clock - stratum, reference, root delay and
    /// dispersion, leap indicator - and the TLS identity are handed to the
    /// running server, which answers by them from its next response and its
    /// next key exchange on. A Norn server takes its ports and the rest of its
    /// settings only when it is made, though: where one of them changes, the
    /// server is made anew - the old one shut down and a new one bound. Its
    /// clients go on with the cookies they hold, as every server made reads
    /// the master keys the one before it wrote.
    /// </para>
    /// <para>
    /// Nothing unsynchronized is ever handed out. Where the time is not
    /// synchronized - upstream mode before its first usable round, and after
    /// the holdover - no server runs at all: a client finds nobody on the
    /// ports and asks somebody else, which is what RFC 5905's leap indicator 3
    /// would have told it to do anyway, without the client having had to make
    /// a key exchange for it first.
    /// </para>
    /// </remarks>
    public sealed class TimeServerHost : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The UDP port of NTP, as a sentence says it.
        /// </summary>
        public static readonly NodePort  NTPPort         = new ("The NTP server");

        /// <summary>
        /// The TCP port of NTS-KE, as a sentence says it.
        /// </summary>
        public static readonly NodePort  NTSKEPort       = new ("NTS-KE over TLS");

        /// <summary>
        /// The TCP port of NTP over TLS (BSI TR-03109-5 § 7), as a sentence says it.
        /// </summary>
        public static readonly NodePort  NTPOverTLSPort  = new ("NTP over TLS");

        /// <summary>
        /// The TCP port of NTS-KE (and NTP) over SSH, as a sentence says it.
        /// </summary>
        public static readonly NodePort  NTSSSHPort      = new ("NTS-KE over SSH");

        /// <summary>
        /// The TCP port of the co-located RFC 3161 Time Stamp Authority, as a sentence says it.
        /// </summary>
        public static readonly NodePort  TSAPort         = new ("Time Stamp Authority (RFC 3161)");

        /// <summary>
        /// The media type used when serving the public TSA signing certificate chain in PEM.
        /// </summary>
        public static readonly HTTPContentType  PEMContentType  = HTTPContentType.TryParse("application/x-pem-file", out var pemContentType)
                                                                      ? pemContentType
                                                                      : HTTPContentType.Text.PLAIN;

        /// <summary>
        /// The file the master keys of the cookies are kept in, beside the TLS identity.
        /// </summary>
        public const           String    MasterKeysFileName  = "masterKeys.json";

        private readonly SemaphoreSlim            gate          = new (1, 1);
        private readonly DNSClient                dnsClient;
        private readonly EventLog                 log;
        private readonly String?                  tsaDirectory;
        private volatile NornNTSServer?           server;
        private          NTSSSHServer?            sshServer;
        private volatile TSAHTTPServer?           tsaServer;
        private          TSASigningIdentity?      tsaIdentity;
        private volatile X509Certificate2?        tsaTLSCertificate;
        private          NTSServerMetrics         earlier       = new (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        private          CancellationTokenSource? retry;
        private          Int64                    tsaRequestsReceived;
        private          Int64                    tsaTokensGranted;
        private          Int64                    tsaRequestsRejected;
        private          Int64                    tsaTimeNotAvailable;
        private          Int64                    tsaRequestsDenied;
        private          Int64                    tsaErrors;

        private readonly ConcurrentDictionary<String, NTSClientActivity>  sshActivity  = new (StringComparer.Ordinal);

        #endregion

        #region Properties

        /// <summary>
        /// What is listened on.
        /// </summary>
        public TimeServerSettings  Settings      { get; private set; }

        /// <summary>
        /// The clock handed out.
        /// </summary>
        public ServedClock         Clock         { get; }

        /// <summary>
        /// What the clock is described as, or null while nothing runs.
        /// </summary>
        public ClockDescription?   Description   { get; private set; }

        /// <summary>
        /// The certificate NTS-KE over TLS and NTP over TLS show.
        /// </summary>
        public NTSKETLSIdentity    Identity      { get; private set; }

        /// <summary>
        /// The NTP server the key exchange names to its clients, or null for none.
        /// </summary>
        public URL?                AdvertisedNTP { get; private set; }

        /// <summary>
        /// Where the master keys of the cookies are kept, or null for in memory only.
        /// </summary>
        public String?             MasterKeysFile { get; }

        /// <summary>
        /// Judges client certificates presented on NTP-over-TLS connections when
        /// <see cref="NTPOverTLSSettings.ClientCertificates"/> is switched on.
        /// </summary>
        public RemoteTLSClientCertificateValidationHandler<NornNTSServer>?  ClientCertificateValidator  { get; set; }

        /// <summary>
        /// The sockets somebody else bound for a port - systemd, for a .socket
        /// unit: UDP for NTP, TCP for NTS-KE -, which every server made answers
        /// on instead of binding that port itself; none by default.
        /// </summary>
        /// <remarks>
        /// Asked each time a server is made, with the ports it is made for: the
        /// sockets outlive every server, as a .socket unit's outlive the
        /// process, and a port changed meanwhile has none, unless the unit
        /// holds that one as well.
        /// </remarks>
        public Func<IPPort, SocketType, IReadOnlyList<Socket>>  HandedOverSockets  { get; set; } = (port, socketType) => [];

        /// <summary>
        /// Whether a server runs and answers.
        /// </summary>
        public Boolean             IsServing
            => server is not null;

        /// <summary>
        /// Whether the dedicated NTS-KE / NTP over SSH listener is currently
        /// bound and accepting connections.
        /// </summary>
        public Boolean             IsServingNTSSSH
            => sshServer?.IsListening == true;

        /// <summary>
        /// Whether the co-located RFC 3161 Time Stamp Authority HTTP/HTTPS
        /// endpoint is currently listening and answering.
        /// </summary>
        public Boolean             IsServingTSA
            => tsaServer is not null;

        /// <summary>
        /// The signing identity the co-located RFC 3161 TSA signs tokens with,
        /// or null when TSA has not been enabled yet.
        /// </summary>
        public TSASigningIdentity? TSAIdentity
            => tsaIdentity;

        public Int64               TSARequestsReceived => Interlocked.Read(ref tsaRequestsReceived);
        public Int64               TSATokensGranted    => Interlocked.Read(ref tsaTokensGranted);
        public Int64               TSARequestsRejected => Interlocked.Read(ref tsaRequestsRejected);
        public Int64               TSATimeNotAvailable => Interlocked.Read(ref tsaTimeNotAvailable);
        public Int64               TSARequestsDenied   => Interlocked.Read(ref tsaRequestsDenied);
        public Int64               TSAErrors           => Interlocked.Read(ref tsaErrors);

        /// <summary>
        /// The dedicated NTS-KE / NTP over SSH host key ("ssh-ed25519 SHA256:..."),
        /// or null when no SSH listener was attached.
        /// </summary>
        public String?             NTSSSHHostKey
            => sshServer?.HostKey;

        /// <summary>
        /// Attach the dedicated time-service SSH listener managed alongside
        /// Norn's NTP and NTS-KE listeners. Set once before <see cref="StartAsync"/>.
        /// </summary>
        public NTSSSHServer?       SSHServer
        {
            get => sshServer;
            set => sshServer = value;
        }

        /// <summary>
        /// When it was last made.
        /// </summary>
        public DateTimeOffset?     ServingSince  { get; private set; }

        /// <summary>
        /// How often it was made.
        /// </summary>
        public Int32               Generations   { get; private set; }

        /// <summary>
        /// What it has answered since this program started - over every server
        /// made since, not only the one running now.
        /// </summary>
        public NTSServerMetrics    Metrics
            => server?.Metrics is NTSServerMetrics now
                   ? Add(earlier, now)
                   : earlier;

        /// <summary>
        /// The key id the cookies are sealed with now, or null while nothing runs.
        /// </summary>
        public UInt64?             CurrentMasterKeyId
            => server?.CurrentMasterKeyId;

        /// <summary>
        /// The master keys of the cookies, oldest first - their ids and when
        /// they are valid, never their values -, or none while nothing runs.
        /// </summary>
        public IReadOnlyList<MasterKeyInfo>  MasterKeys
            => server?.MasterKeys ?? [];

        /// <summary>
        /// The keys the responses are signed with, where a client asks for a
        /// signed response - kept whether a server runs or not, and handed to
        /// every server made.
        /// </summary>
        public SigningKeys                   SigningKeys   { get; }

        /// <summary>
        /// What each login made of NTS-KE over SSH since this program started,
        /// by its name - over every server made since, not only the one running
        /// now.
        /// </summary>
        public IReadOnlyDictionary<String, NTSClientActivity>  SSHActivity
            => sshActivity;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What answers, before it does.
        /// </summary>
        /// <param name="Settings">What is listened on.</param>
        /// <param name="Clock">The clock handed out.</param>
        /// <param name="Identity">The certificate NTS-KE over TLS shows.</param>
        /// <param name="DNSClient">The node's DNS client.</param>
        /// <param name="Log">Where what happens is written.</param>
        /// <param name="MasterKeysFile">Where the master keys of the cookies are kept, in a directory that is the owner's alone; null for in memory only.</param>
        /// <param name="SigningKeysFile">Where the keys the responses are signed with are kept, in that directory as well; null for in memory only.</param>
        /// <param name="ClientCertificateValidator">Judges client certificates presented on NTP over TLS when mTLS is enabled.</param>
        public TimeServerHost(TimeServerSettings                                           Settings,
                              ServedClock                                                  Clock,
                              NTSKETLSIdentity                                             Identity,
                              DNSClient                                                    DNSClient,
                              EventLog                                                     Log,
                              String?                                                      MasterKeysFile              = null,
                              String?                                                      SigningKeysFile             = null,
                              RemoteTLSClientCertificateValidationHandler<NornNTSServer>?  ClientCertificateValidator  = null,
                              String?                                                      TSADirectory                = null)
        {

            this.Settings                    = Settings;
            this.Clock                       = Clock;
            this.Identity                    = Identity;
            this.dnsClient                   = DNSClient;
            this.log                         = Log;
            this.tsaDirectory                = TSADirectory ?? (MasterKeysFile is not null ? Path.GetDirectoryName(MasterKeysFile) : null);
            this.AdvertisedNTP               = AdvertisedNTPOf(Settings);
            this.MasterKeysFile              = MasterKeysFile;
            this.SigningKeys                 = SigningKeys.Load(SigningKeysFile, Clock, complaint => Log.Error(complaint, "ntsserver", "keys"));
            this.ClientCertificateValidator  = ClientCertificateValidator;

            if (Settings.TSA.IsEnabled)
                EnsureTSAIdentity();

        }

        #endregion


        #region (static) AdvertisedNTPOf(Settings)

        /// <summary>
        /// The NTP server a key exchange names: "ntpServer" where it is given,
        /// the hostname with the NTP port where that port is not 123 - since a
        /// client that is told no port asks 123 - and nothing otherwise.
        /// </summary>
        public static URL? AdvertisedNTPOf(TimeServerSettings Settings)
        {

            String? host = null;
            IPPort? port = null;

            if (Settings.NTPServer is not null &&
                TimeServerSettings.TrySplitHostAndPort(Settings.NTPServer, out var givenHost, out var givenPort))
            {
                host = givenHost;
                port = givenPort ?? Settings.NTPPort;
            }

            else if (Settings.NTPPort != TimeServerSettings.DefaultNTPPort && Settings.Hostname is not null)
            {
                host = Settings.Hostname;
                port = Settings.NTPPort;
            }

            if (host is null)
                return null;

            var urlHost = host.Contains(':') ? $"[{host}]" : host;

            return URL.Parse($"udp://{urlHost}:{(port ?? Settings.NTPPort).ToUInt16()}");

        }

        #endregion

        #region ProbePorts()

        /// <summary>
        /// Whether every configured port can be had now: bound and let go of at
        /// once, so that a start that cannot have them ends there and says why -
        /// and not a minute later, when upstream mode first has a time to hand out.
        /// </summary>
        /// <exception cref="PortUnavailableException">Where one cannot be had.</exception>
        public void ProbePorts()
        {

            var address = ListenAddress();

            // A port held by sockets somebody else bound is had already.
            if (HandedOverSockets(Settings.NTPPort, SocketType.Dgram).Count == 0)
                Probe(address, SocketType.Dgram, ProtocolType.Udp, Settings.NTPPort, NTPPort);

            if (Settings.NTSKEOverTLS &&
                HandedOverSockets(Settings.NTSKEPort, SocketType.Stream).Count == 0)
            {
                Probe(address, SocketType.Stream, ProtocolType.Tcp, Settings.NTSKEPort, NTSKEPort);
            }

            if (Settings.NTPOverTLS.Port is IPPort ntpOverTLSPort &&
                HandedOverSockets(ntpOverTLSPort, SocketType.Stream).Count == 0)
            {
                Probe(address, SocketType.Stream, ProtocolType.Tcp, ntpOverTLSPort, NTPOverTLSPort);
            }

            if ((Settings.SSHEnabled || Settings.SSHNTP) &&
                HandedOverSockets(Settings.SSHPort, SocketType.Stream).Count == 0)
            {
                Probe(address, SocketType.Stream, ProtocolType.Tcp, Settings.SSHPort, NTSSSHPort);
            }

            if (Settings.TSA.Port is IPPort tsaPort &&
                HandedOverSockets(tsaPort, SocketType.Stream).Count == 0)
            {
                Probe(address, SocketType.Stream, ProtocolType.Tcp, tsaPort, TSAPort);
            }

        }

        private static void Probe(System.Net.IPAddress  Address,
                                  SocketType            SocketType,
                                  ProtocolType          ProtocolType,
                                  IPPort                Port,
                                  NodePort              Whose)
        {

            using var socket = new Socket(Address.AddressFamily, SocketType, ProtocolType);

            if (Address.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = true;

            try
            {

                socket.Bind(new IPEndPoint(Address, Port.ToUInt16()));

                if (SocketType == SocketType.Stream)
                    socket.Listen(1);

            }
            catch (SocketException problem)
            {
                throw new PortUnavailableException(Port, problem, Whose);
            }

        }

        private System.Net.IPAddress ListenAddress()

            => Settings.Listen is IPvXAddress
                   ? System.Net.IPAddress.IPv6Any
                   : Settings.Listen.ToDotNet();

        #endregion


        #region StartAsync(Description)

        /// <summary>
        /// Answer, describing the clock as given - or, where a server answers
        /// already, describe the clock as given from its next response on.
        /// </summary>
        public async Task StartAsync(ClockDescription Description)
        {

            await gate.WaitAsync();

            try
            {

                if (server is NornNTSServer running)
                {

                    this.Description = Description;

                    running.Redescribe(Stratum:              Description.Stratum,
                                       ReferenceIdentifier:  Description.ReferenceId,
                                       RootDelay:            Description.RootDelay,
                                       RootDispersion:       Description.RootDispersion,
                                       LeapIndicator:        Description.LeapIndicator);

                    return;

                }

                StopRetrying();

                await ShutdownCurrent();

                this.Description = Description;

                await StartOrRetry();

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region ReconfigureAsync(Settings)

        /// <summary>
        /// Listen as the given settings say from now on - another address, other
        /// ports, other protocols, another NTP server named in the key exchange,
        /// rate limiting or access lists changed - by a server made anew where
        /// one is wanted.
        /// </summary>
        /// <remarks>
        /// Where the new ports cannot be had, everything stays as it was, the
        /// server that answered among it: a change that would leave nobody
        /// answering is refused rather than made. Where no server is wanted now -
        /// upstream mode before its first time - the ports are only tried.
        /// </remarks>
        /// <param name="Settings">What is listened on from now on.</param>
        /// <returns>Null where it took; why not otherwise.</returns>
        public async Task<String?> ReconfigureAsync(TimeServerSettings Settings)
        {

            await gate.WaitAsync();

            try
            {

                var before = this.Settings;

                StopRetrying();
                await ShutdownCurrent();

                this.Settings       = Settings;
                this.AdvertisedNTP  = AdvertisedNTPOf(Settings);

                String? problem     = null;

                if (Description is not null)
                    problem = await TryStart();

                else
                {
                    try
                    {
                        ProbePorts();
                    }
                    catch (PortUnavailableException unavailable)
                    {
                        problem = unavailable.Message;
                    }
                }

                if (problem is null)
                    return null;

                this.Settings       = before;
                this.AdvertisedNTP  = AdvertisedNTPOf(before);

                if (Description is not null)
                    await StartOrRetry();

                return problem;

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region ReconfigureSSHAsync(Updated) / RecheckNTSSSHSessions()

        /// <summary>
        /// Apply a change to <c>ntsServer.ssh</c> (enabled, ntp, port) to the
        /// dedicated time-service SSH listener without disturbing UDP NTP or
        /// NTS-KE over TLS. Rolls back and returns the reason when a newly
        /// requested TCP port cannot be bound.
        /// </summary>
        public async Task<String?> ReconfigureSSHAsync(TimeServerSettings Updated)
        {

            await gate.WaitAsync();

            try
            {

                var before       = this.Settings;
                var wantsBefore  = before.SSHEnabled  || before.SSHNTP;
                var wantsAfter   = Updated.SSHEnabled || Updated.SSHNTP;

                this.Settings    = Updated;

                if (sshServer is null)
                    return null;

                // Nothing is serving yet (upstream before sync): only verify the new port if wanted.
                if (server is null)
                {

                    if (wantsAfter && (!wantsBefore || Updated.SSHPort != before.SSHPort))
                    {
                        try
                        {
                            if (HandedOverSockets(Updated.SSHPort, SocketType.Stream).Count == 0)
                                Probe(ListenAddress(), SocketType.Stream, ProtocolType.Tcp, Updated.SSHPort, NTSSSHPort);
                        }
                        catch (PortUnavailableException unavailable)
                        {
                            this.Settings = before;
                            return unavailable.Message;
                        }
                    }

                    return null;

                }

                if (!wantsAfter)
                {
                    await sshServer.StopAsync();
                    return null;
                }

                // Already listening on the same port: keep the socket open and recheck active sessions.
                if (wantsBefore && sshServer.IsListening && Updated.SSHPort == before.SSHPort)
                {
                    sshServer.RecheckSessions();
                    return null;
                }

                // Starting or moving to a different port: rebind with rollback on failure.
                await sshServer.StopAsync();

                try
                {
                    var handedOver = HandedOverSockets(Updated.SSHPort, SocketType.Stream).FirstOrDefault();
                    await sshServer.StartAsync(Updated.Listen, Updated.SSHPort, Updated.Access.ToAccessList(), handedOver);
                    return null;
                }
                catch (Exception e)
                {

                    this.Settings = before;

                    if (wantsBefore)
                    {
                        try
                        {
                            var previousHandedOver = HandedOverSockets(before.SSHPort, SocketType.Stream).FirstOrDefault();
                            await sshServer.StartAsync(before.Listen, before.SSHPort, before.Access.ToAccessList(), previousHandedOver);
                        }
                        catch
                        { }
                    }

                    return e is SocketException socketProblem
                               ? $"{socketProblem.Message} ({socketProblem.SocketErrorCode}) on TCP port {Updated.SSHPort}."
                               : e.Message;

                }

            }
            finally
            {
                gate.Release();
            }

        }

        /// <summary>
        /// Immediately re-check every open session on the dedicated time-service
        /// SSH listener.
        /// </summary>
        public Int32 RecheckNTSSSHSessions()
            => sshServer?.RecheckSessions() ?? 0;

        #endregion

        #region RenewIdentityAsync(Identity)

        /// <summary>
        /// Show another certificate from now on: the server that runs shows it
        /// (with its intermediate chain) from the next handshake on, and is not
        /// made anew for it - a handshake under way ends under the certificate
        /// it began with.
        /// </summary>
        /// <exception cref="ArgumentException">A key that is not the certificate's: the certificate before is still shown.</exception>
        public async Task RenewIdentityAsync(NTSKETLSIdentity Identity)
        {

            await gate.WaitAsync();

            try
            {

                if (Identity.SameChainAs(this.Identity))
                    return;

                server?.RenewTLSIdentity(Identity.Certificate,
                                         Identity.PrivateKey,
                                         Identity.Subject,
                                         Identity.Chain);

                this.Identity = Identity;

                if (Settings.TSA.TLS && tsaServer is not null)
                {
                    try
                    {
                        var previous = tsaTLSCertificate;
                        tsaTLSCertificate = Identity.ToX509Certificate2();
                        previous?.Dispose();
                    }
                    catch (Exception e)
                    {
                        log.Warning($"The TLS identity of the TSA endpoint could not be refreshed: {e.Message}", "ntsserver", "tsa", "tls");
                    }
                }

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region StopAsync(Why = null)

        /// <summary>
        /// Answer nobody any more.
        /// </summary>
        /// <param name="Why">Why, for the log; nothing is said without it.</param>
        public async Task StopAsync(String? Why = null)
        {

            await gate.WaitAsync();

            try
            {

                StopRetrying();

                var wasServing = server is not null;

                await ShutdownCurrent();

                Description = null;

                if (wasServing && Why is not null)
                    log.Warning($"NTS-KE and NTP are no longer answered: {Why}", "ntsserver");

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region MarkSynchronized(At)

        /// <summary>
        /// When the clock was last checked and found right, which every answer
        /// says as its reference timestamp.
        /// </summary>
        public void MarkSynchronized(DateTimeOffset At)
        {

            if (server is NornNTSServer current)
                current.ClockLastSynchronized = At;

        }

        #endregion


        #region RotateMasterKey(ForgetTheOthers = false)

        /// <summary>
        /// Seal the cookies with a new master key from now on: the earlier keys
        /// still open theirs until their grace period is over - or, with
        /// <paramref name="ForgetTheOthers"/>, never again, for a key that may
        /// have been read. Kept in the key file, so that the next server made
        /// takes the new key up. Null while nothing runs.
        /// </summary>
        public MasterKeyInfo? RotateMasterKey(Boolean ForgetTheOthers = false)

            => server?.RotateMasterKey(ForgetTheOthers);

        #endregion

        #region NewSigningKeyAsync(AtOnce = false)

        /// <summary>
        /// A new key to sign the responses with: beginning a day from now, its
        /// public key handed out in the key exchange until then - or, with
        /// <paramref name="AtOnce"/>, signing from now on. Kept in the key file,
        /// and handed to the server running now. Null where the key file could
        /// not be read.
        /// </summary>
        public async Task<KeyPair?> NewSigningKeyAsync(Boolean AtOnce = false)
        {

            await gate.WaitAsync();

            try
            {

                if (SigningKeys.New(AtOnce) is not KeyPair made)
                    return null;

                server?.AddKeyPair(made);

                return made;

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region RetireSigningKeyAsync(Id)

        /// <summary>
        /// Let the signing key of the given id sign nothing from now on, and its
        /// public key no longer be handed out. Null where there is no such key
        /// or it is retired already.
        /// </summary>
        public async Task<KeyPair?> RetireSigningKeyAsync(UInt16 Id)
        {

            await gate.WaitAsync();

            try
            {

                if (SigningKeys.Retire(Id) is not KeyPair retired)
                    return null;

                if (server is NornNTSServer current)
                {
                    current.RemoveKeyPair(Id);
                    current.AddKeyPair(retired);
                }

                return retired;

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region ServeSSHSubsystemAsync / ServeNTPOverSSHAsync

        /// <summary>
        /// One key exchange over SSH, answered by the server running now - or
        /// by nobody, where none runs: the channel is closed without an
        /// answer, as the TCP port of NTS-KE has nobody listening then.
        /// </summary>
        public ValueTask ServeSSHSubsystemAsync(SshSubsystemContext  Context,
                                                CancellationToken    CancellationToken)

            => server is NornNTSServer current
                   ? current.ServeSSHSubsystemAsync(Context, CancellationToken)
                   : ValueTask.CompletedTask;

        /// <summary>
        /// One NTP-over-SSH channel (subsystem "ntp@open.charging.cloud"),
        /// answered by the server running now - or ended at once where none runs.
        /// </summary>
        public ValueTask ServeNTPOverSSHAsync(SshSubsystemContext  Context,
                                              CancellationToken    CancellationToken)

            => server is NornNTSServer current
                   ? current.ServeNTPOverSSHAsync(Context, CancellationToken)
                   : ValueTask.CompletedTask;

        #endregion


        #region (private) StartOrRetry()

        /// <summary>
        /// Make a server and start it - and, where its ports cannot be had at
        /// the moment, try again every ten seconds until they can or this is
        /// stopped. At a start the ports were had a moment ago (see
        /// <see cref="ProbePorts"/>); what takes one away later is somebody
        /// else, and they may let go of it again.
        /// </summary>
        private async Task StartOrRetry()
        {

            if (await TryStart() is not String problem)
                return;

            log.Error($"NTS-KE and NTP could not be answered: {problem} Trying again every 10 seconds.", "ntsserver");

            retry = new CancellationTokenSource();
            var token = retry.Token;

            _ = Task.Run(async () => {

                while (!token.IsCancellationRequested)
                {

                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(10), token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    await gate.WaitAsync();

                    try
                    {

                        if (token.IsCancellationRequested || server is not null || Description is null)
                            return;

                        if (await TryStart() is null)
                            return;

                    }
                    finally
                    {
                        gate.Release();
                    }

                }

            }, token);

        }

        #endregion

        #region (private) TryStart()

        /// <summary>
        /// Make a server and start it: null where it answers, why not otherwise.
        /// </summary>
        private async Task<String?> TryStart()
        {

            if (Description is null)
                return "the clock is not described";

            var description        = Description;
            var ntpSockets         = HandedOverSockets(Settings.NTPPort, SocketType.Dgram);
            var ntskeSockets       = Settings.NTSKEOverTLS
                                         ? HandedOverSockets(Settings.NTSKEPort, SocketType.Stream)
                                         : [];
            var ntpOverTLSSockets  = Settings.NTPOverTLS.Port is IPPort configuredTLSPort
                                         ? HandedOverSockets(configuredTLSPort, SocketType.Stream)
                                         : [];

            var made = new NornNTSServer(
                           Description:                           I18NString.Create("The NTS server of this node"),
                           NTSKEOverTLS:                          Settings.NTSKEOverTLS,
                           NTSKEPort:                             Settings.NTSKEPort,
                           NTSPort:                               Settings.NTPPort,
                           PlainNTP:                              Settings.PlainNTP,
                           NTPv5:                                 Settings.NTPv5Support,
                           InterleavedMode:                       Settings.InterleavedMode,
                           ExternalURLs:                          AdvertisedNTP is URL advertised ? [ advertised ] : null,
                           DNSClient:                             dnsClient,
                           ListenIPAddress:                       Settings.Listen,
                           EnableDualStack:                       true,

                           // Kept in a file, so that the cookies the clients hold
                           // outlive a restart of this program - and the server
                           // made anew for other ports, address or settings.
                           // Every server made reads the keys the one before it
                           // wrote.
                           MasterKeysFilePath:                    MasterKeysFile,

                           // Kept here, as Norn keeps them only while one server
                           // runs: a client that learnt a public key from a key
                           // exchange goes on checking its responses by it.
                           KeyPairs:                              SigningKeys.All,
                           PublicKeyLeadTime:                     SigningKeys.LeadTime,

                           TLSCertificate:                        Identity.Certificate,
                           TLSPrivateKey:                         Identity.PrivateKey,
                           TLSServerSubjectName:                  Identity.Subject,
                           TLSCertificateChain:                   Identity.Chain,
                           Stratum:                               description.Stratum,
                           ReferenceIdentifier:                   description.ReferenceId,
                           RootDelay:                             description.RootDelay,
                           RootDispersion:                        description.RootDispersion,
                           LeapIndicator:                         description.LeapIndicator,
                           RateLimiter:                           Settings.RateLimit
                                                                      ? Settings.RateLimiter.ToRateLimiter(Clock)
                                                                      : null,
                           AccessList:                            Settings.Access.ToAccessList(),
                           NTPOverTLSPort:                        Settings.NTPOverTLS.Port,
                           NTPOverTLSIdleTimeout:                 Settings.NTPOverTLS.EffectiveIdleTimeout,
                           NTPOverTLSClientCertificateValidator:  Settings.NTPOverTLS is { Port: not null, ClientCertificates: true }
                                                                      ? ClientCertificateValidator
                                                                      : null,
                           TimeProvider:                          Clock,

                           // Answered on and never closed by the server: the
                           // next one made answers on them again.
                           InheritedNTPSockets:                   ntpSockets,
                           InheritedNTSKESockets:                 ntskeSockets,
                           InheritedNTPOverTLSSockets:            ntpOverTLSSockets
                       );

            made.OnSSHKeyExchange += Remember;

            try
            {
                await made.Start();
            }
            catch (Exception e)
            {

                made.OnSSHKeyExchange -= Remember;

                try { await made.ShutdownAsync(); } catch { }

                return e is SocketException socketProblem
                           ? $"{socketProblem.Message} ({socketProblem.SocketErrorCode}) on UDP port {Settings.NTPPort}" +
                             (Settings.NTSKEOverTLS ? $", TCP port {Settings.NTSKEPort}" : "") +
                             (Settings.NTPOverTLS.Port is IPPort tlsPort ? $" or TCP port {tlsPort}" : "") + "."
                           : e.Message;

            }

            server = made;

            Socket? ntsSSHSocket = null;

            if (sshServer is not null && (Settings.SSHEnabled || Settings.SSHNTP))
            {
                try
                {
                    ntsSSHSocket = HandedOverSockets(Settings.SSHPort, SocketType.Stream).FirstOrDefault();
                    await sshServer.StartAsync(Settings.Listen, Settings.SSHPort, Settings.Access.ToAccessList(), ntsSSHSocket);
                }
                catch (Exception e)
                {

                    server = null;
                    made.OnSSHKeyExchange -= Remember;
                    try { await made.ShutdownAsync(); } catch { }

                    return e is SocketException socketProblem
                               ? $"{socketProblem.Message} ({socketProblem.SocketErrorCode}) on TCP port {Settings.SSHPort} (NTS-KE over SSH)."
                               : e.Message;

                }
            }

            if (Settings.TSA.Port is IPPort tsaPort)
            {
                try
                {
                    await StartTSAListenerAsync(tsaPort);
                }
                catch (Exception e)
                {

                    if (sshServer is not null)
                    {
                        try { await sshServer.StopAsync(); } catch { }
                    }

                    server = null;
                    made.OnSSHKeyExchange -= Remember;
                    try { await made.ShutdownAsync(); } catch { }

                    return e is SocketException socketProblem
                               ? $"{socketProblem.Message} ({socketProblem.SocketErrorCode}) on TCP port {tsaPort} (Time Stamp Authority)."
                               : e.Message;

                }
            }

            ServingSince  = Clock.GetUtcNow();
            Generations++;

            var ntskeSaid = Settings.NTSKEOverTLS
                                ? $"NTS-KE is answered on TCP port {Settings.NTSKEPort} (TLS 1.3, {Identity.Subject}, SHA-256 {Identity.Fingerprint}), "
                                : "NTS-KE over TLS is switched off, ";

            var ntpProtocols = (Settings.PlainNTP ? "NTP" : "NTP+NTS alone") +
                               (Settings.PlainNTP ? " and NTP+NTS" : "") +
                               (Settings.NTPv5    ? " (NTPv4 and NTPv5 draft)" : "");

            var tlsNTPSaid = Settings.NTPOverTLS.Port is IPPort ntpTLSPort
                                 ? $", NTP over TLS on TCP port {ntpTLSPort}{(Settings.NTPOverTLS.ClientCertificates ? " (client certificates required)" : "")}"
                                 : "";

            var sshNTSSaid = sshServer is not null && (Settings.SSHEnabled || Settings.SSHNTP)
                                 ? $", {(Settings.SSHEnabled && Settings.SSHNTP ? "NTS-KE and NTP" : Settings.SSHEnabled ? "NTS-KE" : "NTP")} over SSH on TCP port {Settings.SSHPort} ({sshServer.HostKey})"
                                 : "";

            var tsaSaid    = Settings.TSA.Port is IPPort startedTSAPort
                                 ? $", RFC 3161 TSA on {(Settings.TSA.TLS ? "https" : "http")}://{TimeServerSettings.TextOf(Settings.Listen)}:{startedTSAPort}{Settings.TSA.EffectivePath} ({tsaIdentity?.Subject}, SHA-256 {tsaIdentity?.Fingerprint})"
                                 : "";

            var whereSaid = Settings.NTSKEOverTLS
                                ? ntpSockets.Count > 0 && ntskeSockets.Count > 0
                                      ? "on the sockets systemd handed over"
                                      : ntpSockets.Count > 0 || ntskeSockets.Count > 0
                                            ? $"on the sockets systemd handed over for {(ntpSockets.Count > 0 ? "NTP" : "NTS-KE")} and on {TimeServerSettings.TextOf(Settings.Listen)} for the other"
                                            : $"on {TimeServerSettings.TextOf(Settings.Listen)}"
                                : ntpSockets.Count > 0
                                      ? "on the sockets systemd handed over"
                                      : $"on {TimeServerSettings.TextOf(Settings.Listen)}";

            log.Notice($"{ntskeSaid}{ntpProtocols} on UDP port {Settings.NTPPort}{tlsNTPSaid}{sshNTSSaid}{tsaSaid}, {whereSaid}" +
                       (AdvertisedNTP is not null ? $"; the key exchange names {AdvertisedNTP} as the NTP server" : "") +
                       $". The clock is described as {description}.",
                       "ntsserver");

            return null;

        }

        #endregion

        #region (private) Remember(Exchange)

        /// <summary>
        /// A key exchange over SSH, for the status of its login and for the log.
        /// </summary>
        private void Remember(NTSKEOverSSHExchange Exchange)
        {

            var name = Exchange.Session.Username;

            sshActivity.AddOrUpdate(name.ToString(),
                                    _        => NTSClientActivity.None.With(Exchange),
                                    (_, was) => was.With(Exchange));

            if (Exchange.Succeeded)
                log.Info  ($"NTS-KE over SSH: '{name}' from {Exchange.Session.Peer?.ToString() ?? "a tunnel"} got {Exchange.Cookies} cookie(s), " +
                           $"its keys from {NTSClientActivity.TextOf(Exchange.Method)}" +
                           (Exchange.AEADAlgorithm is AEADAlgorithms algorithm ? $", for {algorithm}" : "") + ".",
                           "ntsserver", "ssh");

            else
                log.Notice($"NTS-KE over SSH: '{name}' from {Exchange.Session.Peer?.ToString() ?? "a tunnel"} got no cookies: {NTSClientActivity.WhyOf(Exchange).TrimEnd('.')}.",
                           "ntsserver", "ssh");

        }

        #endregion

        #region (private) ShutdownCurrent()

        private async Task ShutdownCurrent()
        {

            await StopTSAListenerAsync();

            if (sshServer is not null)
            {
                try
                {
                    await sshServer.StopAsync();
                }
                catch (Exception e)
                {
                    log.Warning($"The NTS-SSH server did not shut down cleanly: {e.Message}", "ntsserver", "ssh");
                }
            }

            if (server is not NornNTSServer current)
                return;

            server  = null;
            earlier = Add(earlier, current.Metrics);

            current.OnSSHKeyExchange -= Remember;

            try
            {
                await current.ShutdownAsync();
            }
            catch (Exception e)
            {
                log.Warning($"The NTS server did not shut down cleanly: {e.Message}", "ntsserver");
            }

        }

        #endregion

        #region (private) StopRetrying()

        private void StopRetrying()
        {
            retry?.Cancel();
            retry?.Dispose();
            retry = null;
        }

        #endregion

        #region (private static) Add(A, B)

        private static NTSServerMetrics Add(NTSServerMetrics A, NTSServerMetrics B)

            => new (
                   NTPRequestsReceived:              A.NTPRequestsReceived              + B.NTPRequestsReceived,
                   NTPRequestsRejected:              A.NTPRequestsRejected              + B.NTPRequestsRejected,
                   NTPRequestsRateLimited:           A.NTPRequestsRateLimited           + B.NTPRequestsRateLimited,
                   NTPKissesOfDeathSent:             A.NTPKissesOfDeathSent             + B.NTPKissesOfDeathSent,
                   NTPRequestsInvalid:               A.NTPRequestsInvalid               + B.NTPRequestsInvalid,
                   NTPResponsesSent:                 A.NTPResponsesSent                 + B.NTPResponsesSent,
                   NTPSignedResponsesSent:           A.NTPSignedResponsesSent           + B.NTPSignedResponsesSent,
                   NTPRequestFailures:               A.NTPRequestFailures               + B.NTPRequestFailures,
                   NTSKEConnectionsAccepted:         A.NTSKEConnectionsAccepted         + B.NTSKEConnectionsAccepted,
                   NTSKEConnectionsRejected:         A.NTSKEConnectionsRejected         + B.NTSKEConnectionsRejected,
                   NTSKEHandshakeFailures:           A.NTSKEHandshakeFailures           + B.NTSKEHandshakeFailures,
                   NTSKERequestsInvalid:             A.NTSKERequestsInvalid             + B.NTSKERequestsInvalid,
                   NTSKEResponsesSent:               A.NTSKEResponsesSent               + B.NTSKEResponsesSent,
                   NTPRequestsDenied:                A.NTPRequestsDenied                + B.NTPRequestsDenied,
                   NTSKEConnectionsDenied:           A.NTSKEConnectionsDenied           + B.NTSKEConnectionsDenied,
                   NTPPlainRequestsIgnored:          A.NTPPlainRequestsIgnored          + B.NTPPlainRequestsIgnored,
                   NTPv5RequestsReceived:            A.NTPv5RequestsReceived            + B.NTPv5RequestsReceived,
                   NTPv5ResponsesSent:               A.NTPv5ResponsesSent               + B.NTPv5ResponsesSent,
                   NTPv5AuthenticatedResponsesSent:  A.NTPv5AuthenticatedResponsesSent  + B.NTPv5AuthenticatedResponsesSent,
                   NTPv5InterleavedResponsesSent:    A.NTPv5InterleavedResponsesSent    + B.NTPv5InterleavedResponsesSent,
                   NTPv5AuthenticationNAKsSent:      A.NTPv5AuthenticationNAKsSent      + B.NTPv5AuthenticationNAKsSent,
                   NTPOverTLSConnectionsAccepted:    A.NTPOverTLSConnectionsAccepted    + B.NTPOverTLSConnectionsAccepted,
                   NTPOverTLSConnectionsDenied:      A.NTPOverTLSConnectionsDenied      + B.NTPOverTLSConnectionsDenied,
                   NTPOverTLSConnectionsRejected:    A.NTPOverTLSConnectionsRejected    + B.NTPOverTLSConnectionsRejected,
                   NTPOverTLSHandshakeFailures:      A.NTPOverTLSHandshakeFailures      + B.NTPOverTLSHandshakeFailures,
                   NTPOverTLSRequestsReceived:       A.NTPOverTLSRequestsReceived       + B.NTPOverTLSRequestsReceived,
                   NTPOverTLSRequestsInvalid:        A.NTPOverTLSRequestsInvalid        + B.NTPOverTLSRequestsInvalid,
                   NTPOverTLSResponsesSent:          A.NTPOverTLSResponsesSent          + B.NTPOverTLSResponsesSent,
                   NTPOverSSHChannelsOpened:         A.NTPOverSSHChannelsOpened         + B.NTPOverSSHChannelsOpened,
                   NTPOverSSHChannelsRejected:       A.NTPOverSSHChannelsRejected       + B.NTPOverSSHChannelsRejected,
                   NTPOverSSHRequestsReceived:       A.NTPOverSSHRequestsReceived       + B.NTPOverSSHRequestsReceived,
                   NTPOverSSHProtocolErrors:         A.NTPOverSSHProtocolErrors         + B.NTPOverSSHProtocolErrors
               );

        #endregion


        #region MetricsJSON()

        public JObject MetricsJSON()
        {

            var metrics = Metrics;

            return new JObject(
                       new JProperty("ntpRequestsReceived",              metrics.NTPRequestsReceived),
                       new JProperty("ntpResponsesSent",                 metrics.NTPResponsesSent),
                       new JProperty("ntpSignedResponsesSent",           metrics.NTPSignedResponsesSent),
                       new JProperty("ntpPlainRequestsIgnored",          metrics.NTPPlainRequestsIgnored),
                       new JProperty("ntpRequestsDenied",                metrics.NTPRequestsDenied),
                       new JProperty("ntpRequestsInvalid",               metrics.NTPRequestsInvalid),
                       new JProperty("ntpRequestsRejected",              metrics.NTPRequestsRejected),
                       new JProperty("ntpRequestsRateLimited",           metrics.NTPRequestsRateLimited),
                       new JProperty("ntpKissesOfDeathSent",             metrics.NTPKissesOfDeathSent),
                       new JProperty("ntpRequestFailures",               metrics.NTPRequestFailures),
                       new JProperty("ntsKEConnectionsAccepted",         metrics.NTSKEConnectionsAccepted),
                       new JProperty("ntsKEConnectionsDenied",           metrics.NTSKEConnectionsDenied),
                       new JProperty("ntsKEConnectionsRejected",         metrics.NTSKEConnectionsRejected),
                       new JProperty("ntsKEHandshakeFailures",           metrics.NTSKEHandshakeFailures),
                       new JProperty("ntsKERequestsInvalid",             metrics.NTSKERequestsInvalid),
                       new JProperty("ntsKEResponsesSent",               metrics.NTSKEResponsesSent),
                       new JProperty("ntpv5RequestsReceived",            metrics.NTPv5RequestsReceived),
                       new JProperty("ntpv5ResponsesSent",               metrics.NTPv5ResponsesSent),
                       new JProperty("ntpv5AuthenticatedResponsesSent",  metrics.NTPv5AuthenticatedResponsesSent),
                       new JProperty("ntpv5InterleavedResponsesSent",    metrics.NTPv5InterleavedResponsesSent),
                       new JProperty("ntpv5AuthenticationNAKsSent",      metrics.NTPv5AuthenticationNAKsSent),
                       new JProperty("ntpOverTLSConnectionsAccepted",    metrics.NTPOverTLSConnectionsAccepted),
                       new JProperty("ntpOverTLSConnectionsDenied",      metrics.NTPOverTLSConnectionsDenied),
                       new JProperty("ntpOverTLSConnectionsRejected",    metrics.NTPOverTLSConnectionsRejected),
                       new JProperty("ntpOverTLSHandshakeFailures",      metrics.NTPOverTLSHandshakeFailures),
                       new JProperty("ntpOverTLSRequestsReceived",       metrics.NTPOverTLSRequestsReceived),
                       new JProperty("ntpOverTLSRequestsInvalid",        metrics.NTPOverTLSRequestsInvalid),
                       new JProperty("ntpOverTLSResponsesSent",          metrics.NTPOverTLSResponsesSent),
                       new JProperty("ntpOverSSHChannelsOpened",         metrics.NTPOverSSHChannelsOpened),
                       new JProperty("ntpOverSSHChannelsRejected",       metrics.NTPOverSSHChannelsRejected),
                       new JProperty("ntpOverSSHRequestsReceived",       metrics.NTPOverSSHRequestsReceived),
                       new JProperty("ntpOverSSHProtocolErrors",         metrics.NTPOverSSHProtocolErrors),
                       new JProperty("tsaRequestsReceived",              TSARequestsReceived),
                       new JProperty("tsaTokensGranted",                 TSATokensGranted),
                       new JProperty("tsaRequestsRejected",              TSARequestsRejected),
                       new JProperty("tsaTimeNotAvailable",              TSATimeNotAvailable),
                       new JProperty("tsaRequestsDenied",                TSARequestsDenied),
                       new JProperty("tsaErrors",                        TSAErrors)
                   );

        }

        #endregion

        #region ReplaceTSAIdentityAsync(Next, Persist) / RegenerateTSAIdentityAsync()

        /// <summary>
        /// Replace the co-located RFC 3161 TSA signing identity (leaf certificate,
        /// private key, and any intermediate CA chain), persisting it to
        /// <c>tsa-signing.pfx</c> when <paramref name="Persist"/> is true and
        /// restarting only the TSA HTTP listener if it is currently serving.
        /// </summary>
        public async Task<TSASigningIdentity> ReplaceTSAIdentityAsync(TSASigningIdentity  Next,
                                                                      Boolean             Persist = true)
        {

            ArgumentNullException.ThrowIfNull(Next);

            await gate.WaitAsync();

            try
            {

                TSASigningIdentity installed = Next;

                if (Persist && tsaDirectory is not null)
                {
                    var savedPath = Next.SaveToPkcs12(tsaDirectory, warning => log.Warning(warning, "ntsserver", "tsa"));
                    installed = Next.WithSource($"kept in '{savedPath}'");
                    Next.Dispose();
                }

                var previous   = tsaIdentity;
                var wasServing = tsaServer is not null && Settings.TSA.Port.HasValue;

                if (wasServing)
                    await StopTSAListenerAsync();

                tsaIdentity = installed;

                if (wasServing && Settings.TSA.Port is IPPort tsaPort)
                    await StartTSAListenerAsync(tsaPort);

                previous?.Dispose();

                return installed;

            }
            finally
            {
                gate.Release();
            }

        }

        /// <summary>
        /// Generate a fresh self-signed ECDSA P-256 TSA signing certificate,
        /// persisting it to <c>tsa-signing.pfx</c> and restarting only the TSA
        /// HTTP listener if it is currently serving.
        /// </summary>
        public async Task<TSASigningIdentity> RegenerateTSAIdentityAsync()
        {

            await gate.WaitAsync();

            try
            {

                var created = TSASigningIdentity.CreateSelfSigned(
                                  tsaDirectory,
                                  Settings.Hostname,
                                  Clock,
                                  warning => log.Warning(warning, "ntsserver", "tsa"));

                var previous   = tsaIdentity;
                var wasServing = tsaServer is not null && Settings.TSA.Port.HasValue;

                if (wasServing)
                    await StopTSAListenerAsync();

                tsaIdentity = created;

                if (wasServing && Settings.TSA.Port is IPPort tsaPort)
                    await StartTSAListenerAsync(tsaPort);

                previous?.Dispose();

                return created;

            }
            finally
            {
                gate.Release();
            }

        }

        #endregion

        #region (private) TSA helpers

        private async Task StartTSAListenerAsync(IPPort TSAPort)
        {

            var signingIdentity = EnsureTSAIdentity();
            var accessList      = Settings.Access.ToAccessList();

            if (Settings.TSA.TLS && tsaTLSCertificate is null)
                tsaTLSCertificate = Identity.ToX509Certificate2();

            Func<HTTPRequest, Boolean>? accessCheck = accessList.IsEveryone
                                                          ? null
                                                          : request => accessList.Allows(request.RemoteSocket.IPAddress.ToDotNet());

            var authority = new TimeStampAuthority(
                                cert:                       signingIdentity.Info,
                                key:                        signingIdentity.PrivateKey,
                                policyOid:                  Settings.TSA.EffectivePolicy,
                                acceptedPolicyOids:         Settings.TSA.EffectiveAcceptedPolicies,
                                ordering:                   Settings.TSA.Ordering,
                                timeProvider:               Clock,
                                isTimeAvailable:            () => server is not null && Description is not null,
                                accuracyProvider:           ComputeTSAAccuracy,
                                acceptedHashAlgorithmOids:  Settings.TSA.AcceptedHashAlgorithmOids(),
                                certificateChain:           signingIdentity.Chain
                            );

            var tsaPathText = Settings.TSA.EffectivePath;
            var madeTSA     = new TSAHTTPServer(
                                  Authority:                  authority,
                                  IPAddress:                  Settings.Listen,
                                  TCPPort:                    TSAPort,
                                  Path:                       HTTPPath.Parse(tsaPathText),
                                  ServerCertificateSelector:  Settings.TSA.TLS
                                                                  ? (_, _) => tsaTLSCertificate!
                                                                  : null,
                                  MaxRequestBytes:            Settings.TSA.EffectiveMaxRequestBytes,
                                  DNSClient:                  dnsClient,
                                  AutoStart:                  false,
                                  AccessCheck:                accessCheck,
                                  OnAccessDenied:             _ => Interlocked.Increment(ref tsaRequestsDenied),
                                  OnProcessed:                RecordTSAResponse,
                                  OnError:                    ex => {
                                                                  Interlocked.Increment(ref tsaErrors);
                                                                  log.Warning($"RFC 3161 TSA request failed: {ex.Message}", "ntsserver", "tsa");
                                                              }
                              );

            // Serve the public TSA signing certificate chain (never the private key)
            // at <tsaPath>/certificate.pem under the exact same access list so clients
            // and tools such as 'openssl ts -verify' can fetch the trust anchor directly.
            var certPathText = tsaPathText.TrimEnd('/') + "/certificate.pem";
            var pemBytes     = System.Text.Encoding.UTF8.GetBytes(signingIdentity.CertificatePEM);

            madeTSA.HTTPServer.AddMethodCallback(
                HTTPHostname.Any,
                HTTPMethod.GET,
                HTTPPath.Parse(certPathText),
                HTTPDelegate: request => {

                    if (accessCheck is not null && !accessCheck(request))
                    {
                        Interlocked.Increment(ref tsaRequestsDenied);
                        return Task.FromResult(
                            new HTTPResponse.Builder(request) {
                                HTTPStatusCode  = HTTPStatusCode.Forbidden,
                                ContentType     = HTTPContentType.Text.PLAIN,
                                Content         = "Access denied.".ToUTF8Bytes(),
                                Connection      = ConnectionType.Close
                            }.AsImmutable
                        );
                    }

                    return Task.FromResult(
                        new HTTPResponse.Builder(request) {
                            HTTPStatusCode  = HTTPStatusCode.OK,
                            ContentType     = PEMContentType,
                            Content         = pemBytes,
                            CacheControl    = "no-store"
                        }.Set("Content-Disposition", "attachment; filename=\"tsa-signing.pem\"").AsImmutable
                    );

                }
            );

            await madeTSA.Start();
            tsaServer = madeTSA;

        }

        private async Task StopTSAListenerAsync()
        {
            if (tsaServer is TSAHTTPServer currentTSA)
            {
                tsaServer = null;
                try
                {
                    await currentTSA.DisposeAsync();
                }
                catch (Exception e)
                {
                    log.Warning($"The RFC 3161 TSA server did not shut down cleanly: {e.Message}", "ntsserver", "tsa");
                }
            }
        }

        private TSASigningIdentity EnsureTSAIdentity()
            => tsaIdentity ??= TSASigningIdentity.LoadOrCreate(
                                   tsaDirectory,
                                   Settings.Hostname,
                                   Clock,
                                   warning => log.Warning(warning, "ntsserver", "tsa"));

        private Accuracy ComputeTSAAccuracy()
        {
            if (Settings.TSA.AccuracyMs is Int32 configuredMs)
                return AccuracyFromMilliseconds(configuredMs);

            if (Description is ClockDescription desc)
            {
                var dispersionMs = desc.RootDispersion?.TotalMilliseconds ?? 0;
                var totalMs      = Math.Ceiling(dispersionMs + desc.RootDelay.TotalMilliseconds / 2.0);
                if (totalMs >= 1 && totalMs <= TSASettings.MaxAccuracyMs)
                    return AccuracyFromMilliseconds((Int32) totalMs);
            }

            return new Accuracy(Seconds: 1);
        }

        private static Accuracy AccuracyFromMilliseconds(Int32 TotalMilliseconds)
        {
            var seconds = TotalMilliseconds / 1000;
            var millis  = TotalMilliseconds % 1000;
            return new Accuracy(
                Seconds:      seconds > 0 ? seconds : null,
                Milliseconds: millis  > 0 ? millis  : null);
        }

        private void RecordTSAResponse(Byte[] RequestDer, Byte[] ReplyDer)
        {
            Interlocked.Increment(ref tsaRequestsReceived);
            try
            {
                var response = TimeStampResponse.Decode(ReplyDer);
                if (response.Status.Status is PKI_Status.Granted or PKI_Status.GrantedWithMods)
                {
                    Interlocked.Increment(ref tsaTokensGranted);
                }
                else
                {
                    Interlocked.Increment(ref tsaRequestsRejected);
                    if ((response.Status.FailureInfo & PKI_FailureInfo.TimeNotAvailable) != 0)
                        Interlocked.Increment(ref tsaTimeNotAvailable);
                }
            }
            catch
            {
                Interlocked.Increment(ref tsaErrors);
            }
        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Answer nobody any more - as often as asked: a node is let go of by
        /// whoever made it and stopped before, and both end here.
        /// </summary>
        /// <remarks>
        /// The gate is not disposed of: a SemaphoreSlim whose wait handle was
        /// never asked for holds nothing to release, and one disposed of would
        /// make every stop after the first throw instead of doing nothing.
        /// </remarks>
        public async ValueTask DisposeAsync()
        {
            await StopAsync();

            tsaIdentity?.Dispose();
            tsaIdentity = null;

            tsaTLSCertificate?.Dispose();
            tsaTLSCertificate = null;
        }

        #endregion

    }

}
