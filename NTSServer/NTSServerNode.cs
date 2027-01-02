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

using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Web;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.NTSServer.SecureShell;
using cloud.charging.open.NTSServer.CommandLine;

using NornNTSServer = org.GraphDefined.Vanaheimr.Norn.NTS.NTSServer;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// One time server for a local network: a WWCP node that answers NTS-KE
    /// over TLS 1.3 and over SSH, NTP and NTP+NTS (NTPv4 and optional NTPv5),
    /// and optional NTP over TLS and NTP over SSH - with the time of this
    /// machine, or with the time of a group of upstream NTS servers it follows.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What is this kind's own is the time server: the Norn NTS server that
    /// answers (see <see cref="TimeServerHost"/>), the clock it hands out (see
    /// <see cref="ServedClock"/>), what keeps that clock to upstream servers in
    /// upstream mode (see <see cref="UpstreamDiscipline"/>), and the machines
    /// that may make key exchanges and NTP queries over SSH (see
    /// <see cref="NTSClientSSHSignIns"/>).
    /// </para>
    /// <para>
    /// What every program of this family has - the sign-in, the name servers,
    /// the groups of time servers and the certificates they are held to, the
    /// certificate store, the SSH server with its command line, and the log -
    /// is the node below. The upstream servers are one of its NTS groups, so
    /// that they are written, held to their certificates and looked at where
    /// every node's time servers are. And the SSH server NTS-KE and NTP over
    /// SSH run in is the node's, beside its command line.
    /// </para>
    /// </remarks>
    public class NTSServerNode : WWCPNode
    {

        #region Data

        /// <summary>
        /// The TCP port the web interface listens on, unless another is given.
        /// </summary>
        /// <remarks>
        /// Clear of the ports of its siblings - the vehicle's 2347, the
        /// station's 2348, the CSMS's 2351, the gateway's 2353, the PKI's 2360
        /// and everything between - so that it can run on the same bench as
        /// everything it gives the time to. Its SSH server is then on 22361.
        /// </remarks>
        public static new readonly  IPPort    DefaultHTTPPort   = IPPort.Parse(2361);

        /// <summary>
        /// What kind of node an NTS server is.
        /// </summary>
        /// <remarks>
        /// "NTSServer" after "OpenChargingCloud" in the Server header,
        /// "ntsserver-2026-11-09.log" for a day's log file, and "NTSServer" as
        /// the organization its accounts are in - which a first start writes
        /// into the accounts file and every start after it reads back, so it is
        /// the one that must never change.
        /// </remarks>
        public static readonly      NodeKind  NTSServerKind     = new (
                                                                      Name:           "NTS server",
                                                                      Tag:            "ntsserver",
                                                                      Product:        "NTSServer",
                                                                      Organization:   "NTSServer",
                                                                      LogFilePrefix:  "ntsserver"
                                                                  );

        /// <summary>
        /// The kinds of certificate the node's store keeps: the four of TLS -
        /// the roots and certificates the upstream time servers and the name
        /// servers are held to, and the client roots NTP-over-TLS clients are
        /// held to where mTLS is switched on - and the TLS server identity,
        /// which NTS-KE over TLS and NTP over TLS show where one is there for
        /// "ntske", and the web interface where the "web" section asks for one.
        /// </summary>
        public static readonly      IReadOnlyList<CertificateKind>  CertificateKinds  = [ .. CertificateKindExtensions.TLS, CertificateKind.TLSServerIdentity ];

        /// <summary>
        /// The listener a TLS server identity of the store may be told it is
        /// shown on: NTS-KE and NTP over TLS. An identity told nothing is shown
        /// on every listener, NTS-KE's among them.
        /// </summary>
        public const                String    NTSKEListener     = "ntske";

        /// <summary>
        /// What the log and the SSH page call the NTP-over-SSH subsystem.
        /// </summary>
        public const                String    NTPOverSSHLabel   = "NTP over SSH";

        /// <summary>
        /// The directory beside the configuration file the time server keeps its
        /// own secrets in: the self-signed TLS identity of NTS-KE, the master
        /// keys of its cookies, and the keys its responses are signed with.
        /// </summary>
        public const                String    DefaultDirectory  = "ntsServer";

        /// <summary>
        /// The manifest resource prefix of the embedded web interface (see the
        /// EmbedFrontend target of NTSServer.csproj).
        /// </summary>
        public const                String    HTTPRoot          = "cloud.charging.open.NTSServer.HTTPRoot.";

        /// <summary>
        /// How often configured TLS PEM files are checked for content changes
        /// when no explicit reload signal arrives.
        /// </summary>
        public static readonly      TimeSpan  DefaultTLSFileCheckInterval  = TimeSpan.FromSeconds(10);

        private readonly Func<TimeServerSettings, TimeServerSettings>?   commandLine;
        private readonly SemaphoreSlim                                   settingsGate         = new (1, 1);
        private readonly SemaphoreSlim                                   tlsReloadGate        = new (1, 1);
        private readonly TLSCertificateFiles                             tlsFiles;
        private readonly TimeSpan                                        tlsFileCheckInterval;
        private          String?                                         loadedTLSDigest;
        private volatile String?                                         lastTLSError;
        private          CancellationTokenSource?                        tlsWatcherCTS;
        private          Task?                                           tlsWatcherTask;

        #endregion

        #region Properties

        /// <summary>
        /// The clock handed out - and the one this node runs on.
        /// </summary>
        public ServedClock          Clock         { get; }

        /// <summary>
        /// What the "ntsServer" section and the switches of this start said.
        /// </summary>
        public TimeServerSettings   Settings      { get; private set; }

        /// <summary>
        /// The time server that answers.
        /// </summary>
        public TimeServerHost       Host          { get; }

        /// <summary>
        /// What keeps the clock to the upstream servers, or null in local mode.
        /// </summary>
        public UpstreamDiscipline?  Upstream      { get; private set; }

        /// <summary>
        /// The machines that may make key exchanges (and NTP queries) over SSH.
        /// </summary>
        public NTSClientSSHSignIns  SSHClients    { get; }

        /// <summary>
        /// The directory the time server keeps its own secrets in.
        /// </summary>
        public String               Directory     { get; }

        /// <summary>
        /// The JSON API.
        /// </summary>
        public NTSServerHTTPAPI     API           { get; }

        /// <summary>
        /// Whether NTS-KE over SSH is switched on (served on the dedicated
        /// time-service SSH listener on <see cref="NTSSSHPort"/> whenever the
        /// time server is answering, independent of the admin SSH server).
        /// </summary>
        public Boolean              NTSKEOverSSH
            => Settings.SSHEnabled;

        /// <summary>
        /// Whether NTP over SSH is switched on (served on the dedicated
        /// time-service SSH listener on <see cref="NTSSSHPort"/> whenever the
        /// time server is answering, independent of the admin SSH server).
        /// </summary>
        public Boolean              NTPOverSSH
            => Settings.SSHNTP;

        /// <summary>
        /// The TCP port of the dedicated NTS-KE / NTP over SSH listener
        /// (on <see cref="TimeServerSettings.Listen"/>).
        /// </summary>
        public IPPort               NTSSSHPort
            => Settings.SSHPort;

        /// <summary>
        /// The dedicated Ed25519 host key of the NTS-KE / NTP over SSH listener
        /// ("ssh-ed25519 SHA256:...").
        /// </summary>
        public String?              NTSSSHHostKey
            => Host.NTSSSHHostKey;

        /// <summary>
        /// Where NTS-KE / NTP over SSH is reached ("ssh://0.0.0.0:4462"), or
        /// null when both subsystems are switched off.
        /// </summary>
        public String?              NTSSSHURL
            => (Settings.SSHEnabled || Settings.SSHNTP)
                   ? FormatSSHURL(Settings.Listen, Settings.SSHPort)
                   : null;

        /// <summary>
        /// The direct PEM file(s) NTS-KE over TLS and NTP over TLS read their
        /// server identity from, resolved beside the configuration file, or
        /// <see cref="TLSCertificateFiles.Store"/>.
        /// </summary>
        public TLSCertificateFiles  TLSFiles
            => tlsFiles;

        /// <summary>
        /// Why the configured TLS PEM file(s) could not be taken on the most
        /// recent reload attempt while the previous identity stays in service,
        /// or null where they are healthy (or where the store is used).
        /// </summary>
        public String?              LastTLSError
            => lastTLSError;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// One NTS server, with its web interface and its command line over SSH.
        /// </summary>
        public NTSServerNode(IPAddress?                                      HTTPHostname       = null,
                             IPPort?                                          HTTPPort           = null,
                             HTTPServer?                                      HTTPServer         = null,
                             HTTPPath?                                        BasePath           = null,
                             HTTPPath?                                        HTTPRootPath       = null,
                             HTTPExtAPI?                                      ExtAPI             = null,
                             String?                                          AccountsPath       = null,
                             WWCPConfigFile?                                  ConfigFile         = null,
                             DNSClient?                                       DNSClient          = null,
                             NTSClient?                                       NTSClient          = null,
                             IStaticContentSource?                            Frontend           = null,
                             String?                                          CertificatesPath   = null,
                             String?                                          NTSServerPath      = null,
                             EventLog?                                        Log                = null,
                             Boolean                                          LogToConsole       = true,
                             LogLevel                                         ConsoleLogLevel    = LogLevel.Info,
                             String?                                          LogPath            = null,
                             Boolean                                          BridgeDebugLog     = true,
                             ServedClock?                                     Clock              = null,
                             SSHSettings?                                     SSH                   = null,
                             WebConfiguration?                                Web                   = null,
                             Func<TimeServerSettings, TimeServerSettings>?    CommandLine           = null,
                             TimeSpan?                                        TLSFileCheckInterval  = null)

            : base(Kind:                  NTSServerKind,
                   Version:               typeof(NTSServerNode).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
                   HTTPPort:              HTTPPort ?? DefaultHTTPPort,
                   HTTPHostname:          HTTPHostname,
                   HTTPServer:            HTTPServer,
                   BasePath:              BasePath,
                   HTTPRootPath:          HTTPRootPath,
                   ExtAPI:                ExtAPI,
                   AccountsPath:          AccountsPath,
                   Resources:             NTSServerAccess.Resources,
                   RoleDefinitions:       NTSServerAccess.Roles,
                   ConfigFile:            ConfigFile,
                   DNSClient:             DNSClient,
                   NTSClient:             NTSClient,
                   Frontend:              Frontend ?? new EmbeddedContentSource(HTTPRoot, typeof(NTSServerNode).Assembly),
                   CertificatesPath:      CertificatesPath,
                   CertificateKinds:      CertificateKinds,
                   CertificateListeners:  [ NTSKEListener, WebServerCertificate.Listener ],
                   Log:                   Log,
                   LogToConsole:          LogToConsole,
                   ConsoleLogLevel:       ConsoleLogLevel,
                   LogPath:               LogPath,
                   BridgeDebugLog:        BridgeDebugLog,

                   // The clock handed out is the node's clock too: its log is
                   // stamped with the time it hands out, and its own check
                   // against the legal time servers measures that time rather
                   // than the machine's below it.
                   TimeProvider:          Clock ?? new ServedClock(),
                   SSH:                   SSH,
                   Web:                   Web)

        {

            this.Clock = (ServedClock) this.TimeProvider;

            #region The "ntsServer" section, and what the switches say over it

            if (!TimeServerSettings.TryParse(ConfigurationDocument[TimeServerSettings.SectionName], out var settings, out var settingsError))
                throw new InvalidOperationException($"'{this.ConfigFile.Path}': {settingsError} Repair or remove '{this.ConfigFile.Path}' and start again.");

            this.commandLine  = CommandLine;

            this.Settings     = CommandLine is not null
                                    ? CommandLine(settings)
                                    : settings;

            this.Directory             = NTSServerPath ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(this.ConfigFile.Path)) ?? ".", DefaultDirectory);
            this.tlsFiles              = this.Settings.TLS.Beside(this.ConfigFile.Path);
            this.tlsFileCheckInterval  = TLSFileCheckInterval is { Ticks: > 0 } interval
                                             ? interval
                                             : DefaultTLSFileCheckInterval;

            #endregion

            #region The clock: the machine's, or a free-running one kept to upstream servers

            if (Settings.TimeSource == TimeSource.Upstream)
                this.Clock.RunFreely();

            #endregion

            #region The TLS identity NTS-KE (and NTP over TLS) shows

            NTSKETLSIdentity identity;
            String?          identityNote = null;

            if (!tlsFiles.IsStore)
            {

                if (!NTSKETLSIdentity.TryFromFiles(tlsFiles.FullChain!, tlsFiles.PrivateKey, out var fromFiles, out var tlsError, out var digest))
                    throw new InvalidOperationException($"The TLS identity of NTS-KE could not be read from {tlsFiles}: {tlsError}.");

                identity              = fromFiles;
                this.loadedTLSDigest  = digest;

            }
            else
                identity = ChooseIdentity(out identityNote);

            if (Settings.NTSKEOverTLS || Settings.NTPOverTLS.IsEnabled)
            {

                this.Log.Info($"NTS-KE over TLS shows {identity.Subject} ({identity.Source}), valid until {identity.NotAfter:yyyy-MM-dd}, SHA-256 {identity.Fingerprint}" +
                              (identity.Chain.Count > 0 ? $", with {identity.Chain.Count} intermediate certificate(s)" : "") + "." +
                              (identityNote is not null ? $" {identityNote}" : ""),
                              "ntsserver", "tls");

                if (identity.IsSelfSigned)
                    this.Log.Notice($"The TLS identity of NTS-KE is self-signed: a client has to be told to trust it - by its fingerprint, or by the file '{Path.Combine(Directory, NTSKETLSIdentity.SelfSignedFileName)}' " +
                                    $"as a trusted certificate (chrony: ntstrustedcerts). A certificate of a PKI for the name clients reach this server by, imported as a TLS server identity " +
                                    $"(--import-certificate tlsServerIdentity=<file>) and not told to be for another listener, is shown instead.",
                                    "ntsserver", "tls");

            }

            #endregion

            #region The time server

            // The master keys of the cookies are kept beside the TLS identity, in a directory
            // nobody but the owner may enter: whoever reads them can open every cookie, and with
            // it the keys a client authenticates its time with.
            OwnerOnly.Directory(Directory, complaint => this.Log.Warning(complaint, "ntsserver"));

            this.Host = new TimeServerHost(
                            Settings,
                            this.Clock,
                            identity,
                            this.DNSClient,
                            this.Log,
                            Path.Combine(Directory, TimeServerHost.MasterKeysFileName),
                            Path.Combine(Directory, SigningKeys.FileName),
                            ValidateNTPOverTLSClientCertificate
                        );

            #endregion

            #region NTS-KE and NTP over SSH: dedicated time-service SSH listener

            this.SSHClients = new NTSClientSSHSignIns(
                                  Settings.SSHClients,
                                  NTSKE_SSH.SubsystemName,
                                  () => Settings.SSHEnabled,
                                  this.Clock,
                                  org.GraphDefined.Vanaheimr.Norn.NTP.NTPOverSSH.SubsystemName,
                                  () => Settings.SSHNTP
                              );

            this.SSHClients.OnNotice += (level, message) => this.Log.Log(level, message, "ntsserver", "ssh", "auth");

            this.Host.SSHServer = new NTSSSHServer(
                                      Directory:           Directory,
                                      Clients:             this.SSHClients,
                                      ExtAPI:              this.ExtAPI,
                                      AccountMayRunNTSKE:  user => IsAllowed(user, [ Permission.Run(NTSServerAccess.KeyExchange) ]),
                                      ServeNTSKE:          this.Host.ServeSSHSubsystemAsync,
                                      ServeNTP:            this.Host.ServeNTPOverSSHAsync,
                                      IsNTSKEEnabled:      () => Settings.SSHEnabled,
                                      IsNTPEnabled:        () => Settings.SSHNTP,
                                      RecheckEvery:        () => SSHSessionRecheckEvery,
                                      Clock:               this.Clock,
                                      Log:                 this.Log
                                  );

            #endregion

            #region Upstream mode: the servers followed

            if (Settings.TimeSource == TimeSource.Upstream)
            {

                this.Upstream = Following(Settings.Upstream);

                var group = NTSGroups.FirstOrDefault(group => group.Id == Settings.Upstream.Group);

                if (group is null)
                    this.Log.Error($"Upstream mode follows the NTS group '{Settings.Upstream.Group}', which this node does not have: nothing will be handed out until the \"nts\" section names it. " +
                                   $"The groups it has: {String.Join(", ", NTSGroups.Select(group => group.Id))}.",
                                   "ntsserver", "upstream");

                else
                    this.Log.Info($"Upstream mode: the time handed out follows NTS group '{group.Id}' ({group.Sources.Describe()}, at least {group.Sources.MinServers} of which must answer), " +
                                  $"asked every {Settings.Upstream.Poll.TotalSeconds:F0} s; this machine's clock is not touched.",
                                  "ntsserver", "upstream");

            }

            else
                this.Log.Info($"Local mode: the time handed out is this machine's clock, described as {ClockDescription.Local(Settings.Local)}.", "ntsserver");

            #endregion

            #region A TLS identity of the store that comes or goes

            this.Certificates.OnChanged += async () => {

                if (!tlsFiles.IsStore)
                    return;

                var chosen = ChooseIdentity(out _);

                if (chosen.SameChainAs(Host.Identity))
                    return;

                try
                {

                    await Host.RenewIdentityAsync(chosen);

                    this.Log.Notice($"NTS-KE over TLS shows {chosen.Subject} ({chosen.Source}) from now on, SHA-256 {chosen.Fingerprint}" +
                                    (chosen.Chain.Count > 0 ? $", with {chosen.Chain.Count} intermediate certificate(s)" : "") + ".",
                                    "ntsserver", "tls");

                }
                catch (Exception e)
                {
                    this.Log.Error($"NTS-KE over TLS goes on showing {Host.Identity.Subject}, SHA-256 {Host.Identity.Fingerprint}: {chosen.Subject} ({chosen.Source}) cannot be shown - {e.Message}", "ntsserver", "tls");
                }

            };

            #endregion

            #region The JSON API

            this.API = new NTSServerHTTPAPI(
                           HTTPServer:  this.HTTPServer,
                           Node:        this,
                           ExtAPI:      this.ExtAPI,
                           Log:         this.Log,
                           APIPath:     this.HTTPRootPath,
                           Version:     Version
                       );

            #endregion

            #region What somebody signed in over SSH gets

            // The NTS server's command line, with its commands beside the
            // node's - whichever program runs this NTS server, and not only
            // NTSServerCLI. Before the node starts, as the node asks; a
            // program with a command line of its own sets another after this.
            CommandLines = (terminal, caller) => new NTSServerCLI(this, terminal, caller);

            #endregion

        }

        #endregion


        #region (private) ChooseIdentity(out Note)

        /// <summary>
        /// The TLS identity of the store for NTS-KE - the newest that is usable
        /// and can be handed to the TLS stack, with its intermediate chain - or
        /// the self-signed one kept beside the configuration file.
        /// </summary>
        private NTSKETLSIdentity ChooseIdentity(out String? Note)

            => ChooseIdentity(Settings.Hostname, out Note);

        /// <summary>
        /// The same, with a self-signed one made out to the given name, where
        /// one is made - for a hostname changed while running.
        /// </summary>
        private NTSKETLSIdentity ChooseIdentity(String?      Hostname,
                                                out String?  Note)
        {

            Note = null;

            var passedOver = new List<String>();

            foreach (var entry in Certificates.UsableFor(CertificateKind.TLSServerIdentity, NTSKEListener).
                                               OrderByDescending(entry => entry.NotBefore))
            {

                if (NTSKETLSIdentity.TryFromFile(Certificates.FullPath(entry), $"the store's '{entry.Label}'", out var fromStore, out var error))
                {
                    Note = passedOver.Count > 0 ? $"Passed over: {String.Join("; ", passedOver)}." : null;
                    return fromStore;
                }

                passedOver.Add($"'{entry.Label}': {error}");

            }

            var names = new List<String>();

            if (Hostname is not null)
                names.Add(Hostname);

            names.Add(Environment.MachineName.ToLowerInvariant());
            names.Add("localhost");

            var selfSigned = NTSKETLSIdentity.SelfSigned(Directory, names, TimeProvider, out var made);

            Note = String.Join(" ", new[] {
                       passedOver.Count > 0 ? $"The store's TLS server identities were passed over: {String.Join("; ", passedOver)}." : null,
                       made is not null     ? $"It was made now: {made}."                                                          : null
                   }.Where(text => text is not null));

            if (Note.Length == 0)
                Note = null;

            return selfSigned;

        }

        #endregion

        #region (private) ValidateNTPOverTLSClientCertificate(...)

        /// <summary>
        /// Judges the client certificate shown on an NTP-over-TLS connection
        /// against the node's active, valid <see cref="CertificateKind.ClientRoot"/>
        /// certificates.
        /// </summary>
        private TLSValidationResult ValidateNTPOverTLSClientCertificate(Object             Sender,
                                                                        X509Certificate2?  Certificate,
                                                                        X509Chain?         Chain,
                                                                        NornNTSServer      Server,
                                                                        SslPolicyErrors    PolicyErrors)
        {

            if (Certificate is null)
                return TLSValidationResult.Failed("The NTP-over-TLS client showed no certificate.");

            foreach (var eku in Certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>())
            {
                if (!eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"))
                {
                    Log.Notice($"An NTP-over-TLS client presenting '{Certificate.Subject}' was turned away: its certificate's Extended Key Usage is not for TLS client authentication.",
                               "ntsserver", "tls", "auth");
                    return TLSValidationResult.Failed("The client certificate's Extended Key Usage does not allow TLS client authentication.");
                }
            }

            var clientRoots = Certificates.UsableCertificates(CertificateKind.ClientRoot);

            try
            {

                if (clientRoots.Count == 0)
                {
                    Log.Warning("An NTP-over-TLS client was turned away because the certificate store holds no active, valid clientRoot certificate.",
                                "ntsserver", "tls", "auth");
                    return TLSValidationResult.Failed("The certificate store holds no active, valid clientRoot certificate.");
                }

                using var customChain = new X509Chain();

                customChain.ChainPolicy.TrustMode               = X509ChainTrustMode.CustomRootTrust;
                customChain.ChainPolicy.RevocationMode          = X509RevocationMode.NoCheck;
                customChain.ChainPolicy.VerificationTime        = Clock.GetUtcNow().UtcDateTime;
                customChain.ChainPolicy.VerificationTimeIgnored = false;

                foreach (var root in clientRoots)
                    customChain.ChainPolicy.CustomTrustStore.Add(root);

                if (Chain is not null)
                    customChain.ChainPolicy.ExtraStore.AddRange(Chain.ChainPolicy.ExtraStore);

                if (customChain.Build(Certificate))
                    return TLSValidationResult.Success();

                var why = String.Join(", ", customChain.ChainStatus.Select(status => status.StatusInformation.Trim()).Where(info => info.Length > 0));

                Log.Notice($"An NTP-over-TLS client presenting '{Certificate.Subject}' was turned away: {why}",
                           "ntsserver", "tls", "auth");

                return TLSValidationResult.Failed(why.Length > 0 ? why : "The client certificate does not chain to any trusted clientRoot.");

            }
            finally
            {
                foreach (var root in clientRoots)
                    root.Dispose();
            }

        }

        #endregion

        #region (private static) FormatSSHURL(Listen, Port)

        private static String FormatSSHURL(IPAddress  Listen,
                                           IPPort     Port)
        {

            if (Listen is IPvXAddress)
                return $"ssh://[::]:{Port}";

            var text = Listen.ToString() ?? "";

            return Listen.IsIPv6 && !Listen.IsIPv4
                       ? $"ssh://[{text}]:{Port}"
                       : $"ssh://{text}:{Port}";

        }

        #endregion


        #region (protected override) OnListening()

        /// <summary>
        /// The ports of the time server, had before the node calls itself started:
        /// in local mode answered at once, in upstream mode once the upstream
        /// servers gave a time - and checked now either way.
        /// </summary>
        protected override async Task OnListening()
        {

            // The sockets systemd handed over for the ports of the time server -
            // ListenDatagram= and ListenStream= of a .socket unit, as
            // --systemd-socket writes them -, taken now and said once: every
            // server made answers on them, in upstream mode only once the
            // upstream servers gave a time.
            HandedOverSocketsFor(Host.Settings.NTPPort, SocketType.Dgram, "NTP");

            if (Host.Settings.NTSKEOverTLS)
                HandedOverSocketsFor(Host.Settings.NTSKEPort, SocketType.Stream, "NTS-KE over TLS");

            if (Host.Settings.NTPOverTLS.Port is IPPort ntpOverTLSPort)
                HandedOverSocketsFor(ntpOverTLSPort, SocketType.Stream, "NTP over TLS");

            if (Host.Settings.SSHEnabled || Host.Settings.SSHNTP)
                HandedOverSocketsFor(Host.Settings.SSHPort, SocketType.Stream, "NTS-KE over SSH");

            Host.HandedOverSockets = (port, socketType) => [ .. HandedOverSockets.AllFor(port, socketType).Select(handedOver => handedOver.Socket) ];

            Host.ProbePorts();

            if (Settings.TimeSource == TimeSource.Local)
                await Host.StartAsync(ClockDescription.Local(Settings.Local));

            StartTLSFileWatcher();

        }

        #endregion

        #region (protected override) OnReload() / ReloadTLSIdentityAsync()

        /// <summary>
        /// Re-read the TLS server identity of NTS-KE (and NTP over TLS) at once
        /// when 'systemctl reload' sends SIGHUP - without waiting for the
        /// background file-check interval.
        /// </summary>
        protected override Task OnReload()
            => ReloadTLSIdentityAsync();

        /// <summary>
        /// Check the configured TLS PEM file(s) - or the certificate store -
        /// right now and adopt a renewed identity from the next handshake on.
        /// Where renewed PEM file(s) cannot be read or their key does not match
        /// yet, the certificate currently in service stays and <see cref="LastTLSError"/>
        /// records why.
        /// </summary>
        public async Task ReloadTLSIdentityAsync()
        {

            await tlsReloadGate.WaitAsync();

            try
            {

                if (tlsFiles.IsStore)
                {

                    var chosen = ChooseIdentity(out _);

                    if (chosen.SameChainAs(Host.Identity))
                        return;

                    await Host.RenewIdentityAsync(chosen);

                    Log.Notice($"NTS-KE over TLS shows {chosen.Subject} ({chosen.Source}) from now on, valid until {chosen.NotAfter:yyyy-MM-dd}, SHA-256 {chosen.Fingerprint}" +
                               (chosen.Chain.Count > 0 ? $", with {chosen.Chain.Count} intermediate certificate(s)" : "") + ".",
                               "ntsserver", "tls", "security");

                    return;

                }

                Byte[]  certBytes;
                Byte[]? keyBytes = null;

                try
                {
                    certBytes = NTSKETLSIdentity.ReadSharedBytes(tlsFiles.FullChain!);
                    if (tlsFiles.PrivateKey is not null)
                        keyBytes = NTSKETLSIdentity.ReadSharedBytes(tlsFiles.PrivateKey);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    ReportTLSFileProblem($"could not be read: {e.Message}");
                    return;
                }

                var digest = NTSKETLSIdentity.DigestOf(certBytes, keyBytes);

                if (String.Equals(digest, loadedTLSDigest, StringComparison.Ordinal))
                {
                    lastTLSError = null;
                    return;
                }

                if (!NTSKETLSIdentity.TryFromOctets(certBytes, keyBytes, tlsFiles.FullChain!, tlsFiles.PrivateKey, out var renewed, out var parseError))
                {
                    ReportTLSFileProblem(parseError);
                    return;
                }

                var changed      = !renewed.SameChainAs(Host.Identity);
                loadedTLSDigest  = digest;
                lastTLSError     = null;

                await Host.RenewIdentityAsync(renewed);

                if (changed)
                    Log.Notice($"NTS-KE over TLS shows {renewed.Subject} ({renewed.Source}) from now on, valid until {renewed.NotAfter:yyyy-MM-dd}, SHA-256 {renewed.Fingerprint}" +
                               (renewed.Chain.Count > 0 ? $", with {renewed.Chain.Count} intermediate certificate(s)" : "") + ".",
                               "ntsserver", "tls", "security");

            }
            finally
            {
                tlsReloadGate.Release();
            }

        }

        private void ReportTLSFileProblem(String Problem)
        {

            if (String.Equals(Problem, lastTLSError, StringComparison.Ordinal))
                return;

            lastTLSError = Problem;

            Log.Warning($"The TLS identity of NTS-KE was not taken from {tlsFiles}: {Problem}. " +
                        $"{Host.Identity.Subject} (SHA-256 {Host.Identity.Fingerprint}) is shown still.",
                        "ntsserver", "tls", "security");

        }

        private void StartTLSFileWatcher()
        {

            if (tlsFiles.IsStore || tlsWatcherTask is not null)
                return;

            var cts         = new CancellationTokenSource();
            tlsWatcherCTS   = cts;
            var token       = cts.Token;

            tlsWatcherTask  = Task.Run(async () => {

                using var timer = new PeriodicTimer(tlsFileCheckInterval);

                try
                {
                    while (await timer.WaitForNextTickAsync(token))
                    {
                        try
                        {
                            await ReloadTLSIdentityAsync();
                        }
                        catch (Exception e)
                        {
                            Log.Warning($"Checking the TLS PEM files of NTS-KE failed: {e.Message}", "ntsserver", "tls");
                        }
                    }
                }
                catch (OperationCanceledException)
                { }

            }, token);

        }

        private async Task StopTLSFileWatcherAsync()
        {

            if (tlsWatcherCTS is CancellationTokenSource cts)
            {
                tlsWatcherCTS = null;
                await cts.CancelAsync();
                cts.Dispose();
            }

            if (tlsWatcherTask is Task watcher)
            {
                tlsWatcherTask = null;
                try
                {
                    await watcher;
                }
                catch (OperationCanceledException)
                { }
            }

        }

        #endregion

        #region (protected override) OnStarted()

        protected override Task OnStarted()
        {

            Log.Info($"The JSON API of the time server is at {APIURL}v1/ntsServer", "web", "http");

            if (Settings.SSHEnabled || Settings.SSHNTP)
            {

                var offered = String.Join(" and ", new[] {
                                  Settings.SSHEnabled ? $"NTS-KE (subsystem {NTSKE_SSH.SubsystemName})" : null,
                                  Settings.SSHNTP     ? $"NTP (subsystem {org.GraphDefined.Vanaheimr.Norn.NTP.NTPOverSSH.SubsystemName})" : null
                              }.Where(text => text is not null));

                Log.Notice($"{offered} over SSH: {NTSSSHURL}, host key {NTSSSHHostKey ?? "not known yet"} " +
                           $"({SSHClients.Clients.Count(client => client.Enabled && client.Keys.Count > 0)} NTS client(s) with a key, and every account allowed to run '{NTSServerAccess.KeyExchange}').",
                           "ntsserver", "ssh");

            }

            Upstream?.Start();

            return Task.CompletedTask;

        }

        #endregion

        #region (protected override) OnStopping()

        protected override async Task OnStopping()
        {

            await StopTLSFileWatcherAsync();

            if (Upstream is not null)
                await Upstream.StopAsync();

            await Host.StopAsync();

            await base.OnStopping();

        }

        #endregion


        #region TrySetSSHClients(Clients, out Error)

        /// <summary>
        /// The machines that may make key exchanges over SSH from now on - kept
        /// in the "ssh" of the "ntsServer" section.
        /// </summary>
        public Boolean TrySetSSHClients(IEnumerable<NTSClientEntry>       Clients,
                                        [NotNullWhen(false)] out String?  Error)
        {

            var clients = Clients.ToArray();

            var updated = Settings with { SSHClients = clients };

            if (!ConfigFile.TryMergeSection(TimeServerSettings.SectionName,
                                            new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                            out Error))
                return false;

            Settings = updated;
            SSHClients.Set(clients);

            // Whoever is no longer let in is ended now rather than at the next check.
            Host.RecheckNTSSSHSessions();

            return true;

        }

        #endregion

        #region TrySetSSHEnabled / TrySetSSHNTP / TrySetSSHPort

        /// <summary>
        /// Serve NTS-KE over SSH from now on, or not - kept in the "ssh" of the
        /// "ntsServer" section, starting or stopping the dedicated SSH listener
        /// as needed.
        /// </summary>
        public Boolean TrySetSSHEnabled(Boolean                           Enabled,
                                        [NotNullWhen(false)] out String?  Error)
        {

            var (ok, error) = TrySetSSHEnabledAsync(Enabled).GetAwaiter().GetResult();
            Error = error;
            return ok;

        }

        public async Task<(Boolean Ok, String? Error)> TrySetSSHEnabledAsync(Boolean Enabled)
        {

            var before  = Settings;
            var updated = before with { SSHEnabled = Enabled };

            if (Enabled)
            {
                if (updated.NTSKEOverTLS && updated.SSHPort == updated.NTSKEPort)
                    return (false, $"NTS-KE over SSH and NTS-KE over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.NTPOverTLS.Port is IPPort tlsPort && updated.SSHPort == tlsPort)
                    return (false, $"NTS-KE over SSH and NTP over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.TSA.Port is IPPort tsaPort && updated.SSHPort == tsaPort)
                    return (false, $"NTS-KE over SSH and RFC 3161 TSA cannot share the same TCP port ({updated.SSHPort}).");
            }

            if (await Host.ReconfigureSSHAsync(updated) is String problem)
                return (false, problem);

            if (!ConfigFile.TryMergeSection(TimeServerSettings.SectionName,
                                            new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                            out var saveError))
            {
                await Host.ReconfigureSSHAsync(before);
                return (false, saveError);
            }

            Settings = updated;
            Host.RecheckNTSSSHSessions();

            Log.Notice($"NTS-KE over SSH is switched {(Enabled ? "on" : "off")}.", "ntsserver", "ssh");

            return (true, null);

        }

        /// <summary>
        /// Serve NTP over SSH (subsystem "ntp@open.charging.cloud") from now on,
        /// or not - kept in the "ssh" of the "ntsServer" section.
        /// </summary>
        public Boolean TrySetSSHNTP(Boolean                           Enabled,
                                    [NotNullWhen(false)] out String?  Error)
        {

            var (ok, error) = TrySetSSHNTPAsync(Enabled).GetAwaiter().GetResult();
            Error = error;
            return ok;

        }

        public async Task<(Boolean Ok, String? Error)> TrySetSSHNTPAsync(Boolean Enabled)
        {

            var before  = Settings;
            var updated = before with { SSHNTP = Enabled };

            if (Enabled)
            {
                if (updated.NTSKEOverTLS && updated.SSHPort == updated.NTSKEPort)
                    return (false, $"NTP over SSH and NTS-KE over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.NTPOverTLS.Port is IPPort tlsPort && updated.SSHPort == tlsPort)
                    return (false, $"NTP over SSH and NTP over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.TSA.Port is IPPort tsaPort && updated.SSHPort == tsaPort)
                    return (false, $"NTP over SSH and RFC 3161 TSA cannot share the same TCP port ({updated.SSHPort}).");
            }

            if (await Host.ReconfigureSSHAsync(updated) is String problem)
                return (false, problem);

            if (!ConfigFile.TryMergeSection(TimeServerSettings.SectionName,
                                            new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                            out var saveError))
            {
                await Host.ReconfigureSSHAsync(before);
                return (false, saveError);
            }

            Settings = updated;
            Host.RecheckNTSSSHSessions();

            Log.Notice($"NTP over SSH is switched {(Enabled ? "on" : "off")}.", "ntsserver", "ssh");

            return (true, null);

        }

        /// <summary>
        /// Move the dedicated NTS-KE / NTP over SSH listener to <paramref name="Port"/>
        /// live, rolling back if the port is already taken.
        /// </summary>
        public async Task<(Boolean Ok, Boolean PortTaken, String? Error)> TrySetSSHPortAsync(IPPort Port)
        {

            var before  = Settings;
            var updated = before with { SSHPort = Port };

            if (updated.SSHEnabled || updated.SSHNTP)
            {
                if (updated.NTSKEOverTLS && updated.SSHPort == updated.NTSKEPort)
                    return (false, false, $"NTS-KE over SSH and NTS-KE over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.NTPOverTLS.Port is IPPort tlsPort && updated.SSHPort == tlsPort)
                    return (false, false, $"NTS-KE over SSH and NTP over TLS cannot share the same TCP port ({updated.SSHPort}).");
                if (updated.TSA.Port is IPPort tsaPort && updated.SSHPort == tsaPort)
                    return (false, false, $"NTS-KE over SSH and RFC 3161 TSA cannot share the same TCP port ({updated.SSHPort}).");
            }

            if (await Host.ReconfigureSSHAsync(updated) is String problem)
                return (false, true, problem);

            if (!ConfigFile.TryMergeSection(TimeServerSettings.SectionName,
                                            new JObject(new JProperty("ssh", updated.SSHToJSON())),
                                            out var saveError))
            {
                await Host.ReconfigureSSHAsync(before);
                return (false, false, saveError);
            }

            Settings = updated;

            Log.Notice($"NTS-KE / NTP over SSH listens on TCP port {Port} from now on.", "ntsserver", "ssh");

            return (true, false, null);

        }

        #endregion

        #region ChangeSettingsAsync(Changes, By)

        /// <summary>
        /// Change the time server's own settings while it runs - what it listens
        /// on, which protocols it offers, the names it goes by, where its time
        /// comes from and how - in effect at once, and kept in the "ntsServer"
        /// section.
        /// </summary>
        public async Task<TimeServerSettingsChange> ChangeSettingsAsync(JObject  Changes,
                                                                        String   By)
        {

            if (Changes.ContainsKey("ssh"))
                return new TimeServerSettingsChange(Settings, [], [],
                           Refused: "NTS-KE and NTP over SSH and the NTS clients are changed by PUT v1/ntsServer/ssh, not here.");

            await settingsGate.WaitAsync();

            try
            {

                var before  = Settings;
                var merged  = before.ToJSON();

                // Verify unknown keys in Changes before merging, so a typo in a
                // nested object of Changes is caught immediately.
                var preview = new JObject();
                preview.Merge(Changes);

                merged.Merge(Changes, new JsonMergeSettings {
                                          MergeArrayHandling      = MergeArrayHandling.Replace,
                                          MergeNullValueHandling  = MergeNullValueHandling.Merge
                                      });

                if (!TimeServerSettings.TryParse(merged, out var requested, out var invalid))
                    return new TimeServerSettingsChange(before, [], [], Refused: invalid ?? "These are no settings of the time server.");

                if (Changes.ContainsKey("tls") && requested.TLS != before.TLS)
                    return new TimeServerSettingsChange(before, [], [],
                               Refused: "The PEM files of NTS-KE over TLS are named on the command line (--ntske-cert and --ntske-key) or in configuration.json, not over HTTP.");

                var changed = TimeServerSettings.Differences(before, requested);

                if (changed.Count == 0)
                    return new TimeServerSettingsChange(before, [], []);

                var notes   = new List<String>();

                if (await ApplyAsync(before, requested, changed, notes) is String notApplied)
                    return new TimeServerSettingsChange(before, [], [], NotApplied: notApplied);

                if (!TryWriteSettings(requested, changed, out var overridden, out var notSaved))
                {
                    await ApplyAsync(requested, before, changed, []);
                    return new TimeServerSettingsChange(before, [], [], NotSaved: notSaved);
                }

                foreach (var key in overridden)
                    notes.Add($"\"{key}\" is set otherwise by a switch this program was started with: what was saved now is in effect now, " +
                              $"and at a start with the same switch the switch is again.");

                // SSH settings changed in the meantime are kept.
                var now     = Settings;

                Settings    = requested with {
                                  TLS         = now.TLS,
                                  SSHEnabled  = now.SSHEnabled,
                                  SSHPort     = now.SSHPort,
                                  SSHNTP      = now.SSHNTP,
                                  SSHClients  = now.SSHClients
                              };

                var was     = before.   Flat();
                var is_     = requested.Flat();

                Log.Notice($"'{By}' changed the settings of the time server: " +
                           String.Join(", ", changed.Select(key => $"{key} {TextOf(was[key])} -> {TextOf(is_[key])}")) + ".",
                           "ntsserver");

                return new TimeServerSettingsChange(Settings, changed, notes);

            }
            finally
            {
                settingsGate.Release();
            }

        }

        private static String TextOf(JToken Value)

            => Value.Type == JTokenType.Null
                   ? "nothing"
                   : Value.ToString(Formatting.None);

        #endregion

        #region (private) ApplyAsync(From, To, Changed, Notes)

        /// <summary>
        /// Put the given settings into effect where the ones in effect are the
        /// first: null where they took, why not otherwise - and then nothing
        /// has changed.
        /// </summary>
        private async Task<String?> ApplyAsync(TimeServerSettings     From,
                                               TimeServerSettings     To,
                                               IReadOnlyList<String>  Changed,
                                               List<String>           Notes)
        {

            var localChanged        = Changed.Any(key => key.StartsWith("local.",       StringComparison.Ordinal));
            var upstreamChanged     = Changed.Any(key => key.StartsWith("upstream.",    StringComparison.Ordinal));
            var rateLimiterChanged  = Changed.Any(key => key.StartsWith("rateLimiter.", StringComparison.Ordinal));
            var accessChanged       = Changed.Any(key => key.StartsWith("access.",      StringComparison.Ordinal));
            var ntpOverTLSChanged   = Changed.Any(key => key.StartsWith("ntpOverTLS.",  StringComparison.Ordinal));
            var tsaChanged          = Changed.Any(key => key.StartsWith("tsa.",         StringComparison.Ordinal));

            #region What is listened on, and what the key exchange names

            var portsChanged = From.NTSKEPort        != To.NTSKEPort ||
                               From.NTPPort          != To.NTPPort   ||
                               From.NTPOverTLS.Port  != To.NTPOverTLS.Port ||
                               From.TSA.Port         != To.TSA.Port;

            if (portsChanged                                                                      ||
                From.NTSKEOverTLS    != To.NTSKEOverTLS                                           ||
                From.PlainNTP        != To.PlainNTP                                               ||
                From.NTPv5           != To.NTPv5                                                  ||
                From.InterleavedMode != To.InterleavedMode                                        ||
                TimeServerSettings.TextOf(From.Listen) != TimeServerSettings.TextOf(To.Listen)    ||
                From.RateLimit       != To.RateLimit                                              ||
                (To.RateLimit && rateLimiterChanged)                                              ||
                accessChanged                                                                     ||
                ntpOverTLSChanged                                                                 ||
                tsaChanged                                                                        ||
                TimeServerHost.AdvertisedNTPOf(From)?.ToString() != TimeServerHost.AdvertisedNTPOf(To)?.ToString())
            {

                if (await Host.ReconfigureAsync(To) is String problem)
                    return problem;

                if (portsChanged)
                    Notes.Add("Clients are to be told the port" +
                              (new[] { From.NTSKEPort != To.NTSKEPort, From.NTPPort != To.NTPPort, From.NTPOverTLS.Port != To.NTPOverTLS.Port, From.TSA.Port != To.TSA.Port }.Count(x => x) > 1 ? "s" : "") + ": " +
                              (To.NTSKEOverTLS ? $"NTS-KE on TCP {To.NTSKEPort}, " : "") +
                              $"NTP on UDP {To.NTPPort}" +
                              (To.NTPOverTLS.Port is IPPort tlsPort ? $", NTP over TLS on TCP {tlsPort}" : "") +
                              (To.TSA.Port is IPPort tsaPort ? $", RFC 3161 TSA on {(To.TSA.TLS ? "HTTPS" : "HTTP")} TCP {tsaPort}{To.TSA.EffectivePath}" : "") + ".");

            }

            #endregion

            #region The name a self-signed certificate of NTS-KE is made out to

            if (From.Hostname != To.Hostname && tlsFiles.IsStore)
            {

                var chosen = ChooseIdentity(To.Hostname, out _);

                if (!chosen.SameChainAs(Host.Identity))
                {

                    await Host.RenewIdentityAsync(chosen);

                    Log.Notice($"NTS-KE over TLS shows {chosen.Subject} ({chosen.Source}) from now on, SHA-256 {chosen.Fingerprint}.", "ntsserver", "tls");

                    Notes.Add($"NTS-KE shows a certificate made anew for the name now, {chosen.Subject}, SHA-256 {chosen.Fingerprint}: " +
                              $"a client that holds this server to the fingerprint of the one before has to be told this one.");

                }

            }

            #endregion

            #region Where the time comes from

            if (From.TimeSource == TimeSource.Local && To.TimeSource == TimeSource.Upstream)
            {

                Clock.RunFreely();

                var following = Following(To.Upstream);

                Upstream = following;

                await Host.StopAsync($"the time comes from the NTS group '{To.Upstream.Group}' from now on, and nothing is answered until it has given one.");

                following.Start();

                Notes.Add($"Nothing is answered until the NTS group '{To.Upstream.Group}' has given a time.");

            }

            else if (From.TimeSource == TimeSource.Upstream && To.TimeSource == TimeSource.Local)
            {

                if (Upstream is UpstreamDiscipline following)
                {
                    Upstream = null;
                    await following.DisposeAsync();
                }

                var jump = Clock.RunOnTheSystemClock();

                await Host.StartAsync(ClockDescription.Local(To.Local));

                Host.MarkSynchronized(Clock.GetUtcNow());

                Notes.Add(String.Create(CultureInfo.InvariantCulture,
                              $"The time handed out is this machine's clock from now on: it jumped by {jump.TotalMilliseconds:+0.000;-0.000} ms."));

            }

            else if (To.TimeSource == TimeSource.Local && localChanged)
                await Host.StartAsync(ClockDescription.Local(To.Local));

            else if (To.TimeSource == TimeSource.Upstream && upstreamChanged)
                Upstream?.Reconfigure(To.Upstream);

            if (To.TimeSource == TimeSource.Upstream && localChanged)
                Notes.Add("What local mode says of its clock is kept for local mode: it is not in effect while the time comes from upstream servers.");

            if (To.TimeSource == TimeSource.Local && upstreamChanged)
                Notes.Add("How the upstream servers are followed is kept for upstream mode: it is not in effect while the time is this machine's.");

            #endregion

            return null;

        }

        #endregion

        #region (private) Following(Settings)

        /// <summary>
        /// What keeps the clock to the upstream servers, wired to the time
        /// server: answering once they gave a time, described anew where the
        /// clock's description changes, and answering no more after the holdover.
        /// </summary>
        private UpstreamDiscipline Following(UpstreamSettings Settings)
        {

            var upstream = new UpstreamDiscipline(
                               Settings,
                               id => NTSGroups.FirstOrDefault(group => group.Id == id),
                               this.DNSClient,
                               this.Clock,
                               this.Log
                           );

            upstream.OnSynchronized   += description => Host.StartAsync(description);
            upstream.OnRedescribed    += description => Host.StartAsync(description);
            upstream.OnUnsynchronized += why         => Host.StopAsync(why);
            upstream.OnMeasured       += at          => Host.MarkSynchronized(at);

            // What a server asked for signed responses signed - or did not - goes
            // into the metrological log, as for the node's own check of its time
            // servers: the evidence of what the time handed out rests on.
            upstream.OnRound          += verdict     => WriteDownSignedResponses(verdict.Results);

            return upstream;

        }

        #endregion

        #region (private) TryWriteSettings(Settings, Changed, out Overridden, out Error)

        /// <summary>
        /// Write what changed into the "ntsServer" section, and nothing else -
        /// a null taken out of the file rather than written into it, so that it
        /// reads as the default - and say which of it a switch of this start
        /// sets otherwise.
        /// </summary>
        private Boolean TryWriteSettings(TimeServerSettings                Settings,
                                         IReadOnlyList<String>             Changed,
                                         out IReadOnlyList<String>         Overridden,
                                         [NotNullWhen(false)] out String?  Error)
        {

            Overridden = [];

            if (!ConfigFile.TryLoadDocument(out var document, out Error))
                return false;

            var section = document[TimeServerSettings.SectionName] as JObject ?? new JObject();
            var values  = Settings.Flat();

            foreach (var key in Changed)
            {

                var into  = section;
                var name  = key;
                var dot   = key.IndexOf('.');

                if (dot > 0)
                {

                    name = key[(dot + 1)..];

                    if (section[key[..dot]] is not JObject inner)
                    {
                        inner = new JObject();
                        section[key[..dot]] = inner;
                    }

                    into = inner;

                }

                if (values[key].Type == JTokenType.Null)
                    into.Remove(name);
                else
                    into[name] = values[key].DeepClone();

                if (dot > 0 && into.Count == 0)
                    section.Remove(key[..dot]);

            }

            if (!TimeServerSettings.TryParse(section, out var inFile, out var invalid))
            {
                Error = $"The \"{TimeServerSettings.SectionName}\" section would no longer read: {invalid}";
                return false;
            }

            var atNextStart = (commandLine?.Invoke(inFile) ?? inFile).Flat();

            Overridden = [ .. Changed.Where(key => !JToken.DeepEquals(atNextStart[key], values[key])) ];

            document[TimeServerSettings.SectionName] = section;

            return ConfigFile.TryWrite(document, out Error);

        }

        #endregion


        #region StatusJSON()

        /// <summary>
        /// How the time server stands, as the JSON API and the command line say it.
        /// </summary>
        public JObject StatusJSON()
        {

            var now       = Clock.GetUtcNow();
            var upstream  = Upstream?.Status();

            return new JObject(
                       new JProperty("timeSource",    TimeServerSettings.TextOf(Settings.TimeSource)),
                       new JProperty("serving",       Host.IsServing),
                       new JProperty("servingSince",  Host.ServingSince?.ToString("o")),
                       new JProperty("generations",   Host.Generations),
                       new JProperty("listen",        TimeServerSettings.TextOf(Settings.Listen)),
                       new JProperty("ntsKE",         new JObject(
                           new JProperty("enabled",       Settings.NTSKEOverTLS),
                           new JProperty("port",          Settings.NTSKEPort.ToUInt16()),
                           new JProperty("tls",           new JObject(
                               new JProperty("subject",        Host.Identity.Subject),
                               new JProperty("names",          new JArray(Host.Identity.Names)),
                               new JProperty("fingerprint",    Host.Identity.Fingerprint),
                               new JProperty("notAfter",       Host.Identity.NotAfter.ToString("o")),
                               new JProperty("source",         Host.Identity.Source),
                               new JProperty("selfSigned",     Host.Identity.IsSelfSigned),
                               new JProperty("intermediates",  Host.Identity.Chain.Count),
                               new JProperty("problem",        LastTLSError),
                               new JProperty("pem",            Host.Identity.CertificatePEM)
                           ))
                       )),
                       new JProperty("ntp",           new JObject(
                           new JProperty("port",             Settings.NTPPort.ToUInt16()),
                           new JProperty("advertised",       Host.AdvertisedNTP?.ToString()),
                           new JProperty("plainNTP",         Settings.PlainNTP),
                           new JProperty("ntpv5",            Settings.NTPv5),
                           new JProperty("interleavedMode",  TimeServerSettings.TextOf(Settings.InterleavedMode))
                       )),
                       new JProperty("ntpOverTLS",    new JObject(
                           new JProperty("enabled",             Settings.NTPOverTLS.IsEnabled),
                           new JProperty("port",                Settings.NTPOverTLS.Port?.ToUInt16()),
                           new JProperty("clientCertificates",  Settings.NTPOverTLS.ClientCertificates),
                           new JProperty("idleTimeoutSeconds",  Settings.NTPOverTLS.EffectiveIdleTimeout.TotalSeconds)
                       )),
                       new JProperty("tsa",           TSAStatusJSON()),
                       new JProperty("rateLimit",     Settings.RateLimit),
                       new JProperty("access",        new JObject(
                           new JProperty("everyone",  Settings.Access.IsEveryone),
                           new JProperty("allow",     new JArray(Settings.Access.Allow.Select(network => network.ToString()))),
                           new JProperty("deny",      new JArray(Settings.Access.Deny. Select(network => network.ToString())))
                       )),
                       new JProperty("ssh",           new JObject(
                           new JProperty("enabled",       Settings.SSHEnabled),
                           new JProperty("port",          Settings.SSHPort.ToUInt16()),
                           new JProperty("served",        Host.IsServing && Settings.SSHEnabled),
                           new JProperty("subsystem",     NTSKE_SSH.SubsystemName),
                           new JProperty("ntp",           Settings.SSHNTP),
                           new JProperty("ntpServed",     Host.IsServing && Settings.SSHNTP),
                           new JProperty("ntpSubsystem",  org.GraphDefined.Vanaheimr.Norn.NTP.NTPOverSSH.SubsystemName),
                           new JProperty("url",           NTSSSHURL),
                           new JProperty("hostKey",       NTSSSHHostKey),
                           new JProperty("clients",       new JArray(SSHClients.Clients.Select(client => new JObject(
                                                              new JProperty("name",      client.Name),
                                                              new JProperty("enabled",   client.Enabled),
                                                              new JProperty("keys",      client.Keys.Count),
                                                              new JProperty("activity",  ActivityJSON(client.Name))
                                                          )))),
                           new JProperty("accounts",      AccountsJSON())
                       )),
                       new JProperty("masterKeys",    MasterKeysJSON()),
                       new JProperty("signingKeys",   SigningKeysJSON()),
                       new JProperty("clock",         new JObject(
                           new JProperty("now",           now.ToString("o")),
                           new JProperty("base",          Clock.IsFreeRunning ? "free-running" : "system"),
                           new JProperty("correctionMs",  Math.Round(Clock.Correction.TotalMilliseconds, 3)),
                           new JProperty("frequencyPPM",  Math.Round(Clock.Frequency * 1e6, 3)),
                           new JProperty("leapSeconds",   (Int32) Math.Round(Clock.LeapSeconds.TotalSeconds)),
                           new JProperty("leapSecond",    Clock.ScheduledLeap?.ToJSON()),
                           new JProperty("description",   Host.Description?.ToJSON())
                       )),
                       new JProperty("upstream",      upstream?.ToJSON(Clock.Base.GetUtcNow())),
                       new JProperty("metrics",       Host.MetricsJSON())
                   );

        }

        #endregion

        #region SSHJSON()

        /// <summary>
        /// NTS-KE and NTP over SSH as the NTS clients page shows them: whether
        /// each is switched on and served, where a client reaches them and what
        /// host key it holds the server to - and the NTS clients, each key with
        /// what it is, and each client with what it made of NTS-KE over SSH
        /// since the start, as the accounts that made key exchanges are.
        /// </summary>
        public JObject SSHJSON()

            => new (
                   new JProperty("enabled",       Settings.SSHEnabled),
                   new JProperty("port",          Settings.SSHPort.ToUInt16()),
                   new JProperty("served",        Host.IsServing && Settings.SSHEnabled),
                   new JProperty("subsystem",     NTSKE_SSH.SubsystemName),
                   new JProperty("ntp",           Settings.SSHNTP),
                   new JProperty("ntpServed",     Host.IsServing && Settings.SSHNTP),
                   new JProperty("ntpSubsystem",  org.GraphDefined.Vanaheimr.Norn.NTP.NTPOverSSH.SubsystemName),
                   new JProperty("url",           NTSSSHURL),
                   new JProperty("hostKey",       NTSSSHHostKey),
                   new JProperty("clients",       new JArray(Settings.SSHClients.Select(client => new JObject(
                       new JProperty("name",          client.Name),
                       new JProperty("enabled",       client.Enabled),
                       new JProperty("keys",          new JArray(client.Keys.Select(KeyJSON))),
                       new JProperty("activity",      ActivityJSON(client.Name))
                   )))),
                   new JProperty("accounts",      AccountsJSON())
               );

        /// <summary>
        /// What the login of this name made of NTS-KE over SSH since the start:
        /// when it was last served and how, when it was last turned away and why.
        /// </summary>
        private JObject ActivityJSON(String Name)

            => (Host.SSHActivity.TryGetValue(Name, out var activity)
                    ? activity
                    : NTSClientActivity.None).ToJSON();

        /// <summary>
        /// The logins that made key exchanges over SSH but are no NTS client:
        /// accounts of the node that may run "ntske", each with what it made of it.
        /// </summary>
        private JArray AccountsJSON()

            => new (Host.SSHActivity.
                        Where  (activity => !(User_Id.TryParse(activity.Key) is User_Id client && SSHClients.Knows(client))).
                        OrderBy(activity => activity.Key, StringComparer.OrdinalIgnoreCase).
                        Select (activity => new JObject(
                                                new JProperty("name",      activity.Key),
                                                new JProperty("activity",  activity.Value.ToJSON())
                                            )));

        /// <summary>
        /// The public properties of a TSA signing certificate (never its private key).
        /// </summary>
        public static JObject TSACertificateJSON(TSASigningIdentity Signing)

            => new (
                   new JProperty("subject",        Signing.Subject),
                   new JProperty("issuer",         Signing.Issuer),
                   new JProperty("fingerprint",    Signing.Fingerprint),
                   new JProperty("notAfter",       Signing.NotAfter.ToString("o")),
                   new JProperty("source",         Signing.Source),
                   new JProperty("selfSigned",     Signing.IsSelfSigned),
                   new JProperty("intermediates",  Signing.Chain.Count),
                   new JProperty("pem",            Signing.CertificatePEM)
               );

        /// <summary>
        /// The RFC 3161 Time Stamp Authority status for GET /api/v1/ntsServer.
        /// </summary>
        private JObject TSAStatusJSON()
        {

            var tsa            = Settings.TSA;
            var listen         = TimeServerSettings.TextOf(Settings.Listen);
            var urlHost        = listen.Contains(':') ? $"[{listen}]" : listen;
            var url            = tsa.Port is IPPort port
                                     ? $"{(tsa.TLS ? "https" : "http")}://{urlHost}:{port.ToUInt16()}{tsa.EffectivePath}"
                                     : null;
            var certificateUrl = url is not null
                                     ? $"{url.TrimEnd('/')}/certificate.pem"
                                     : null;

            var certJson = Host.TSAIdentity is TSASigningIdentity signing
                               ? TSACertificateJSON(signing)
                               : null;

            return new JObject(
                       new JProperty("enabled",                 tsa.IsEnabled),
                       new JProperty("served",                  Host.IsServingTSA),
                       new JProperty("port",                    tsa.Port?.ToUInt16()),
                       new JProperty("path",                    tsa.EffectivePath),
                       new JProperty("tls",                     tsa.TLS),
                       new JProperty("url",                     url),
                       new JProperty("certificateUrl",          certificateUrl),
                       new JProperty("policy",                  tsa.EffectivePolicy),
                       new JProperty("acceptedPolicies",        new JArray(tsa.EffectiveAcceptedPolicies)),
                       new JProperty("acceptedHashAlgorithms",  new JArray(tsa.EffectiveAcceptedHashAlgorithms)),
                       new JProperty("ordering",                tsa.Ordering),
                       new JProperty("accuracyMs",              tsa.AccuracyMs),
                       new JProperty("maxRequestBytes",         tsa.EffectiveMaxRequestBytes),
                       new JProperty("certificate",             certJson)
                   );

        }

        /// <summary>
        /// The master keys the cookies are sealed with, oldest first: their ids
        /// and when they are valid, and which one seals now - never their values.
        /// </summary>
        public JArray MasterKeysJSON()

            => new (Host.MasterKeys.Select(MasterKeyJSON));

        /// <summary>
        /// One master key of the cookies, without its value.
        /// </summary>
        public static JObject MasterKeyJSON(MasterKeyInfo Key)

            => new (
                   new JProperty("id",         Key.Id),
                   new JProperty("notBefore",  Key.NotBefore.ToString("o")),
                   new JProperty("notAfter",   Key.NotAfter. ToString("o")),
                   new JProperty("current",    Key.IsCurrent)
               );

        /// <summary>
        /// The keys the responses are signed with, by their id: their public
        /// keys and when they are valid, and what each is now - never a private
        /// key.
        /// </summary>
        public JArray SigningKeysJSON()

            => new (Host.SigningKeys.All.Select(SigningKeyJSON));

        /// <summary>
        /// One signing key, without its private key.
        /// </summary>
        public JObject SigningKeyJSON(KeyPair Key)

            => new (
                   new JProperty("id",                  Key.Id),
                   new JProperty("publicKey",           Convert.ToBase64String(Key.PublicKey)),
                   new JProperty("ellipticCurve",       Key.EllipticCurve),
                   new JProperty("signatureAlgorithm",  Key.SignatureAlgorithm),
                   new JProperty("notBefore",           Key.NotBefore?.ToString("o")),
                   new JProperty("notAfter",            Key.NotAfter?. ToString("o")),
                   new JProperty("state",               Host.SigningKeys.StateOf(Key).ToString().ToLowerInvariant())
               );

        /// <summary>
        /// A new signing key as the log and the command line say it: from when
        /// it signs.
        /// </summary>
        public String SigningKeySaid(KeyPair Key)

            => Key.NotBefore is DateTimeOffset begins && begins > Clock.GetUtcNow()
                   ? String.Create(CultureInfo.InvariantCulture,
                         $"the new signing key {Key.Id}, which signs from {begins.UtcDateTime:yyyy-MM-dd HH:mm} UTC on - its public key is handed out in the key exchange until then")
                   : $"the new signing key {Key.Id}, which signs from now on";

        private static JObject KeyJSON(String Line)
        {

            if (!TimeServerSettings.IsAuthorizedKeyLine(Line, out _) ||
                !org.GraphDefined.Vanaheimr.Hermod.SSH.AuthorizedKeysFile.TryParseLine(Line, out var key) ||
                key is null)
            {
                return new JObject(new JProperty("line", Line));
            }

            return new JObject(
                       new JProperty("line",           Line),
                       new JProperty("algorithm",      key.PublicKey.Algorithm),
                       new JProperty("fingerprint",    key.PublicKey.Sha256Fingerprint),
                       new JProperty("comment",        key.PublicKey.Comment.Length > 0 ? key.PublicKey.Comment : null),
                       new JProperty("notAfter",       key.NotAfter?.ToString("o")),
                       new JProperty("options",        new JArray(key.Options)),
                       new JProperty("certAuthority",  key.IsCertAuthority),
                       new JProperty("principals",     key.Principals.Count > 0 ? new JArray(key.Principals) : null)
                   );

        }

        #endregion

        #region ConfigurationJSON()

        /// <summary>
        /// What this NTS server is, as the Configuration page reads it: what the
        /// node below says of itself, and on top the time server.
        /// </summary>
        public override JObject ConfigurationJSON()
        {

            var json = base.ConfigurationJSON();

            json.AddFirst(new JProperty("ntsServer", new JObject(
                              new JProperty("version",   Version),
                              new JProperty("createdAt", CreatedAt.ToString("o")),
                              new JProperty("machine",   Environment.MachineName),
                              new JProperty("runtime",   Environment.Version.ToString()),
                              new JProperty("os",        Environment.OSVersion.ToString()),
                              new JProperty("settings",  Settings.ToJSON()),
                              new JProperty("status",    StatusJSON())
                          )));

            return json;

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// The node first - which stops, and so ends the upstream servers being
        /// asked and the time being answered - and then what is left of them.
        /// </summary>
        public override async ValueTask DisposeAsync()
        {

            await StopTLSFileWatcherAsync();

            await base.DisposeAsync();

            if (Upstream is not null)
                await Upstream.DisposeAsync();

            await Host.DisposeAsync();

            GC.SuppressFinalize(this);

        }

        #endregion

    }

}
