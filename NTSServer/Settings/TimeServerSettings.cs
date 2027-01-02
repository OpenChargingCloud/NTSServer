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
using System.Diagnostics.CodeAnalysis;

using IPNetwork = System.Net.IPNetwork;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Urdr;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;

using cloud.charging.open.protocols.WWCP.Node.Configuration;

#endregion

namespace cloud.charging.open.NTSServer
{

    /// <summary>
    /// Where the time this server hands out comes from.
    /// </summary>
    public enum TimeSource
    {

        /// <summary>
        /// The clock of this machine, as the operating system keeps it.
        /// </summary>
        Local,

        /// <summary>
        /// A group of upstream NTS servers, asked over NTS-KE (TLS 1.3) and
        /// NTP+NTS: this machine's clock is measured against them and the time
        /// handed out is corrected by what was found - the machine's own clock
        /// is never set.
        /// </summary>
        Upstream

    }


    /// <summary>
    /// What this server says of its clock in local mode, RFC 5905 § 7.3.
    /// </summary>
    /// <param name="Stratum">The stratum it reports: 1 by default, a primary server reading its reference directly.</param>
    /// <param name="ReferenceId">The four characters of its reference: "LOCL" by default, an uncalibrated local clock.</param>
    /// <param name="RootDispersion">The largest error it admits to, or null for what Norn measures: the clock's resolution and one millisecond on top.</param>
    public sealed record LocalClockSettings(Byte       Stratum         = 1,
                                            String     ReferenceId     = "LOCL",
                                            TimeSpan?  RootDispersion  = null)
    {

        /// <summary>
        /// What local mode is when the file says nothing.
        /// </summary>
        public static LocalClockSettings Default { get; } = new ();

    }


    /// <summary>
    /// How the upstream time servers are followed.
    /// </summary>
    /// <param name="Group">The NTS group of the node whose servers are followed - "legal" by default, the PTB's four unless the "nts" section says otherwise.</param>
    /// <param name="PollInterval">How often they are asked: 64 seconds by default, RFC 5905's MINPOLL.</param>
    /// <param name="StepThreshold">How far off a measurement may be before it is taken for an outlier - and, repeated, for a step: 128 ms by default, as ntpd's.</param>
    /// <param name="MaxSlew">The largest rate the time handed out is moved at to catch up: 500 ppm by default, as ntpd's and the kernel's.</param>
    /// <param name="Holdover">How long the time is still handed out as synchronized after the last usable answer: one hour by default.</param>
    public sealed record UpstreamSettings(String    Group          = UpstreamSettings.DefaultGroup,
                                          TimeSpan  PollInterval   = default,
                                          TimeSpan  StepThreshold  = default,
                                          Double    MaxSlew        = UpstreamSettings.DefaultMaxSlew,
                                          TimeSpan  Holdover       = default)
    {

        #region Data

        public const           String    DefaultGroup          = "legal";
        public const           Double    DefaultMaxSlew        = 500e-6;
        public static readonly TimeSpan  DefaultPollInterval   = TimeSpan.FromSeconds(64);
        public static readonly TimeSpan  MinPollInterval       = TimeSpan.FromSeconds(16);
        public static readonly TimeSpan  MaxPollInterval       = TimeSpan.FromSeconds(1024);
        public static readonly TimeSpan  DefaultStepThreshold  = TimeSpan.FromMilliseconds(128);
        public static readonly TimeSpan  DefaultHoldover       = TimeSpan.FromHours(1);

        #endregion

        #region Properties

        /// <summary>
        /// The poll interval actually used: the default where none was given.
        /// </summary>
        public TimeSpan  Poll
            => PollInterval  > TimeSpan.Zero ? PollInterval  : DefaultPollInterval;

        /// <summary>
        /// The step threshold actually used: the default where none was given.
        /// </summary>
        public TimeSpan  Step
            => StepThreshold > TimeSpan.Zero ? StepThreshold : DefaultStepThreshold;

        /// <summary>
        /// The holdover actually used: the default where none was given.
        /// </summary>
        public TimeSpan  HoldoverTime
            => Holdover      > TimeSpan.Zero ? Holdover      : DefaultHoldover;

        /// <summary>
        /// The largest slew rate actually used, as a fraction: 500 ppm is 0.0005.
        /// </summary>
        public Double    Slew
            => MaxSlew is > 0 and <= DefaultMaxSlew ? MaxSlew : DefaultMaxSlew;

        #endregion

        /// <summary>
        /// What upstream mode is when the file says nothing.
        /// </summary>
        public static UpstreamSettings Default { get; } = new ();

    }


    /// <summary>
    /// The parameters of the RFC 8633 § 5.4 token-bucket request rate limiter,
    /// in effect when <see cref="TimeServerSettings.RateLimit"/> is switched on.
    /// </summary>
    /// <param name="MinimumInterval">The average interval between answered requests from one address (default: 2 s).</param>
    /// <param name="Burst">How many requests one address may fire back to back after being quiet (default: 8).</param>
    /// <param name="KissInterval">The shortest interval between two RATE kisses to the same address (default: 30 s).</param>
    /// <param name="MaxKissesPerSecond">The ceiling on RATE kisses per second across all addresses together (default: 4).</param>
    public sealed record RateLimiterSettings(TimeSpan  MinimumInterval     = default,
                                             Int32     Burst               = NTPRateLimiter.DefaultBurst,
                                             TimeSpan  KissInterval        = default,
                                             Double    MaxKissesPerSecond  = NTPRateLimiter.DefaultMaxKissesPerSecond)
    {

        public TimeSpan  Interval
            => MinimumInterval > TimeSpan.Zero ? MinimumInterval : NTPRateLimiter.DefaultMinimumInterval;

        public Int32     EffectiveBurst
            => Burst > 0 ? Burst : NTPRateLimiter.DefaultBurst;

        public TimeSpan  Kiss
            => KissInterval > TimeSpan.Zero ? KissInterval : NTPRateLimiter.DefaultKissInterval;

        public Double    EffectiveMaxKissesPerSecond
            => MaxKissesPerSecond >= 0 ? MaxKissesPerSecond : NTPRateLimiter.DefaultMaxKissesPerSecond;

        public NTPRateLimiter ToRateLimiter(TimeProvider Clock)

            => new (MinimumInterval:     Interval,
                    Burst:               EffectiveBurst,
                    KissInterval:        Kiss,
                    MaxKissesPerSecond:  EffectiveMaxKissesPerSecond,
                    TimeProvider:        Clock);

        public static RateLimiterSettings Default { get; } = new ();

    }


    /// <summary>
    /// Who may query this server over NTP, NTS-KE over TLS and NTP over TLS:
    /// the access list of RFC 8633 § 5.1.
    /// </summary>
    /// <param name="Allow">The networks allowed inside networks that are denied.</param>
    /// <param name="Deny">The networks denied.</param>
    public sealed record AccessListSettings(IReadOnlyList<IPNetwork>  Allow,
                                            IReadOnlyList<IPNetwork>  Deny)
    {

        public AccessListSettings()
            : this([], [])
        { }

        public Boolean IsEveryone
            => Allow.Count == 0 && Deny.Count == 0;

        public NTPAccessList ToAccessList()

            => IsEveryone
                   ? NTPAccessList.Everyone
                   : new NTPAccessList(Allow, Deny);

        public static AccessListSettings Default { get; } = new ();

    }


    /// <summary>
    /// Where the TLS server identity of NTS-KE over TLS 1.3 (and NTP over TLS)
    /// comes from: the node's certificate store (falling back to the kept
    /// self-signed identity), or direct PEM file(s) kept up to date on disk -
    /// certbot's fullchain.pem and privkey.pem, say.
    /// </summary>
    /// <param name="FullChain">The PEM file holding the leaf certificate and any intermediate CA certificates; null for the certificate store.</param>
    /// <param name="PrivateKey">The PEM file holding the private key; null where the key is in <paramref name="FullChain"/>.</param>
    public sealed record TLSCertificateFiles(String? FullChain  = null,
                                             String? PrivateKey = null)
    {

        public const String StoreText     = "store";
        public const Int32  MaxPathLength = 4096;

        /// <summary>
        /// The node's certificate store (with self-signed fallback).
        /// </summary>
        public static TLSCertificateFiles Store { get; } = new ();

        /// <summary>
        /// Whether the certificate is chosen from the node's certificate store
        /// rather than from direct PEM file paths.
        /// </summary>
        public Boolean IsStore
            => FullChain is null;

        /// <summary>
        /// Relative paths resolved beside the configuration file that named
        /// them, as the store's own directory and "web.tls.certificate" are.
        /// </summary>
        public TLSCertificateFiles Beside(String ConfigurationFile)
        {

            if (IsStore)
                return this;

            var directory = Path.GetDirectoryName(Path.GetFullPath(ConfigurationFile)) ?? ".";

            return new (Path.GetFullPath(FullChain!, directory),
                        PrivateKey is not null
                            ? Path.GetFullPath(PrivateKey, directory)
                            : null);

        }

        public override String ToString()

            => IsStore
                   ? "the certificate store"
                   : PrivateKey is not null
                         ? $"'{FullChain}' and '{PrivateKey}'"
                         : $"'{FullChain}'";

    }


    /// <summary>
    /// NTP over TLS after BSI TR-03109-5 § 7: optional TCP listener showing the
    /// same TLS server identity as NTS-KE over TLS, and optionally requiring
    /// every client to present a certificate chaining to a client root of the
    /// node's certificate store.
    /// </summary>
    /// <param name="Port">The TCP port NTP over TLS listens on, or null where it is not served.</param>
    /// <param name="ClientCertificates">Whether an NTP-over-TLS client has to present a valid client certificate (mTLS).</param>
    /// <param name="IdleTimeout">How long a connection may stay silent before the server closes it (default: 30 s).</param>
    public sealed record NTPOverTLSSettings(IPPort?   Port                = null,
                                            Boolean   ClientCertificates  = false,
                                            TimeSpan  IdleTimeout         = default)
    {

        public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromSeconds(30);

        public Boolean   IsEnabled
            => Port.HasValue;

        public TimeSpan  EffectiveIdleTimeout
            => IdleTimeout > TimeSpan.Zero ? IdleTimeout : DefaultIdleTimeout;

        public static NTPOverTLSSettings Default { get; } = new ();

    }


    /// <summary>
    /// Optional RFC 3161 Time Stamp Authority (Urdr) hosted on this NTS server,
    /// drawing its time from <see cref="ServedClock"/> and failing closed while
    /// the clock is not synchronized.
    /// </summary>
    /// <param name="Port">The TCP port the TSA HTTP/HTTPS endpoint listens on, or null where TSA is off.</param>
    /// <param name="Path">The HTTP path of the TSA endpoint (default: "/tsa").</param>
    /// <param name="TLS">Whether to serve the TSA endpoint over HTTPS using the server's TLS identity (default: false).</param>
    /// <param name="Policy">The default TSA policy OID issued when a request names none.</param>
    /// <param name="AcceptedPolicies">Additional TSA policy OIDs accepted alongside <paramref name="Policy"/>.</param>
    /// <param name="AcceptedHashAlgorithms">MessageImprint hash algorithms accepted ("SHA256", "SHA384", "SHA512").</param>
    /// <param name="Ordering">Whether to set RFC 3161 ordering=true and guarantee strictly monotonic genTime values.</param>
    /// <param name="AccuracyMs">Explicit accuracy in milliseconds, or null to derive it from the clock's dispersion.</param>
    /// <param name="MaxRequestBytes">Maximum permitted DER TimeStampReq body size in bytes (default: 16384).</param>
    public sealed record TSASettings(IPPort?                Port                    = null,
                                     String                 Path                    = TSASettings.DefaultPath,
                                     Boolean                TLS                     = false,
                                     String                 Policy                  = OIDMap.DefaultTsaPolicy,
                                     IReadOnlyList<String>? AcceptedPolicies        = null,
                                     IReadOnlyList<String>? AcceptedHashAlgorithms  = null,
                                     Boolean                Ordering                = false,
                                     Int32?                 AccuracyMs              = null,
                                     Int32                  MaxRequestBytes         = TSAHTTPServer.DefaultMaxRequestBytes)
    {

        public const           String                 DefaultPath             = "/tsa";
        public const           Int32                  MinMaxRequestBytes      = 256;
        public const           Int32                  MaxMaxRequestBytes      = 1024 * 1024;
        public const           Int32                  MinAccuracyMs           = 1;
        public const           Int32                  MaxAccuracyMs           = 60_000;
        public static readonly IReadOnlyList<String>  DefaultHashAlgorithms   = [ "SHA256", "SHA384", "SHA512" ];

        public Boolean                IsEnabled
            => Port.HasValue;

        public String                 EffectivePath
            => String.IsNullOrWhiteSpace(Path) ? DefaultPath : Path;

        public String                 EffectivePolicy
            => String.IsNullOrWhiteSpace(Policy) ? OIDMap.DefaultTsaPolicy : Policy;

        public IReadOnlyList<String>  EffectiveAcceptedPolicies
            => AcceptedPolicies ?? [];

        public IReadOnlyList<String>  EffectiveAcceptedHashAlgorithms
            => AcceptedHashAlgorithms is { Count: > 0 } list ? list : DefaultHashAlgorithms;

        public Int32                  EffectiveMaxRequestBytes
            => MaxRequestBytes is >= MinMaxRequestBytes and <= MaxMaxRequestBytes
                   ? MaxRequestBytes
                   : TSAHTTPServer.DefaultMaxRequestBytes;

        public IReadOnlyList<String>  AcceptedHashAlgorithmOids()
            => [ .. EffectiveAcceptedHashAlgorithms.Select(name => name switch {
                        "SHA256" => OIDMap.Sha256,
                        "SHA384" => OIDMap.Sha384,
                        "SHA512" => OIDMap.Sha512,
                        _        => OIDMap.Sha256
                    }) ];

        public static TSASettings Default { get; } = new ();

    }


    /// <summary>
    /// A machine that may make NTS key exchanges (and, where enabled, NTP
    /// queries) over SSH: its login name and the authorized_keys lines it signs
    /// in with.
    /// </summary>
    /// <param name="Name">The login name it signs in with.</param>
    /// <param name="Keys">Its keys, each as an authorized_keys line - options such as from="10.0.0.0/8" in front of it hold as OpenSSH holds them.</param>
    /// <param name="Enabled">Whether it is let in at all.</param>
    public sealed record NTSClientEntry(String                 Name,
                                        IReadOnlyList<String>  Keys,
                                        Boolean                Enabled = true)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("name",     Name),
                   new JProperty("keys",     new JArray(Keys)),
                   new JProperty("enabled",  Enabled)
               );

    }


    /// <summary>
    /// The "ntsServer" section of the configuration file: what this time
    /// server listens on, which protocols it offers, where its time comes from,
    /// and whom it lets in over the network and over SSH.
    /// </summary>
    /// <remarks>
    /// <code>
    /// "ntsServer": {
    ///   "listen":          "0.0.0.0",
    ///   "ntsKEOverTLS":    true,
    ///   "ntsKEPort":       4460,
    ///   "tls":             { "fullchain": null, "privateKey": null },
    ///   "ntpPort":         123,
    ///   "plainNTP":        true,
    ///   "ntpv5":           false,
    ///   "interleavedMode": "everyone",
    ///   "hostname":        "time.lan",
    ///   "ntpServer":       "time.lan",
    ///   "timeSource":      "local",
    ///   "local":           { "stratum": 1, "referenceId": "LOCL" },
    ///   "upstream":        { "group": "legal", "pollSeconds": 64 },
    ///   "rateLimit":       false,
    ///   "rateLimiter":     { "minimumIntervalSeconds": 2, "burst": 8 },
    ///   "access":          { "allow": [], "deny": [] },
    ///   "ntpOverTLS":      { "port": null, "clientCertificates": false, "idleTimeoutSeconds": 30 },
    ///   "ssh":             { "enabled": true, "port": 4462, "ntp": false,
    ///                        "clients": [ { "name": "cs001", "keys": [ "ssh-ed25519 AAAA... cs001" ] } ] }
    /// }
    /// </code>
    /// Everything is optional; what is left out is the default. Unknown keys in
    /// any object and values of the wrong type are refused.
    /// </remarks>
    public sealed record TimeServerSettings
    {

        #region Data

        /// <summary>
        /// The name of the section in the configuration file.
        /// </summary>
        public const           String  SectionName       = "ntsServer";

        /// <summary>
        /// The TCP port of NTS-KE, RFC 8915 § 6: 4460.
        /// </summary>
        public static readonly IPPort  DefaultNTSKEPort  = IPPort.NTSKE;

        /// <summary>
        /// The UDP port of NTP: 123.
        /// </summary>
        public static readonly IPPort  DefaultNTPPort    = IPPort.NTP;

        /// <summary>
        /// The TCP port of the dedicated NTS-KE / NTP over SSH listener: 4462.
        /// </summary>
        public static readonly IPPort  DefaultNTSSSHPort = IPPort.Parse(4462);

        private static readonly HashSet<String> knownKeys = [
            "listen", "ntsKEOverTLS", "ntsKEPort", "tls", "ntpPort", "plainNTP", "ntpv5", "interleavedMode",
            "hostname", "ntpServer", "timeSource", "local", "upstream",
            "rateLimit", "rateLimiter", "access", "ntpOverTLS", "tsa", "ssh"
        ];

        private static readonly HashSet<String> knownTLSKeys = [
            "fullchain", "privateKey"
        ];

        private static readonly HashSet<String> knownLocalKeys = [
            "stratum", "referenceId", "rootDispersionMs"
        ];

        private static readonly HashSet<String> knownUpstreamKeys = [
            "group", "pollSeconds", "stepThresholdMs", "maxSlewPPM", "holdoverMinutes"
        ];

        private static readonly HashSet<String> knownRateLimiterKeys = [
            "minimumIntervalSeconds", "burst", "kissIntervalSeconds", "maxKissesPerSecond"
        ];

        private static readonly HashSet<String> knownAccessKeys = [
            "allow", "deny"
        ];

        private static readonly HashSet<String> knownNTPOverTLSKeys = [
            "port", "clientCertificates", "idleTimeoutSeconds"
        ];

        private static readonly HashSet<String> knownTSAKeys = [
            "port", "path", "tls", "policy", "acceptedPolicies",
            "acceptedHashAlgorithms", "ordering", "accuracyMs", "maxRequestBytes"
        ];

        private static readonly HashSet<String> knownSSHKeys = [
            "enabled", "port", "ntp", "clients"
        ];

        private static readonly HashSet<String> knownClientKeys = [
            "name", "keys", "enabled"
        ];

        #endregion

        #region Properties

        /// <summary>
        /// The address the listeners are bound to: every IPv4 address by
        /// default. "::" or "any" for IPv6 as well.
        /// </summary>
        public IPAddress                     Listen           { get; init; } = IPv4Address.Any;

        /// <summary>
        /// Whether NTS-KE is served over TLS 1.3 on <see cref="NTSKEPort"/>
        /// (default: true). False for a server whose key exchange goes over SSH
        /// alone.
        /// </summary>
        public Boolean                       NTSKEOverTLS     { get; init; } = true;

        /// <summary>
        /// The TCP port of NTS-KE over TLS 1.3.
        /// </summary>
        public IPPort                        NTSKEPort        { get; init; } = DefaultNTSKEPort;

        /// <summary>
        /// Direct PEM file(s) for the TLS server identity of NTS-KE over TLS
        /// and NTP over TLS, or <see cref="TLSCertificateFiles.Store"/>.
        /// </summary>
        public TLSCertificateFiles           TLS              { get; init; } = TLSCertificateFiles.Store;

        /// <summary>
        /// The UDP port of NTP and NTS.
        /// </summary>
        public IPPort                        NTPPort          { get; init; } = DefaultNTPPort;

        /// <summary>
        /// Whether plain NTP requests without NTS authentication are answered
        /// (default: true). False answers NTS-authenticated requests alone.
        /// </summary>
        public Boolean                       PlainNTP         { get; init; } = true;

        /// <summary>
        /// Whether NTPv5 (draft-ietf-ntp-ntpv5-10, plain and under NTS) is
        /// answered alongside NTPv4 (default: false).
        /// </summary>
        public Boolean                       NTPv5            { get; init; }

        /// <summary>
        /// Who is answered in the RFC 9769 interleaved client/server mode
        /// (default: everyone).
        /// </summary>
        public InterleavedModePolicy         InterleavedMode  { get; init; } = InterleavedModePolicy.Everyone;

        /// <summary>
        /// The name clients reach this server by: what the self-signed TLS
        /// identity of NTS-KE is made out to, beside the machine's own name.
        /// </summary>
        public String?                       Hostname         { get; init; }

        /// <summary>
        /// The NTP server the key exchange names to its clients, "host" or
        /// "host:port" - RFC 8915 § 4.1.7 and § 4.1.8. Without it nothing is
        /// named, and a client asks the host it made the key exchange with, on
        /// port 123; with an NTP port other than 123 and a hostname, that
        /// hostname and the port are named.
        /// </summary>
        public String?                       NTPServer        { get; init; }

        /// <summary>
        /// Where the time comes from.
        /// </summary>
        public TimeSource                    TimeSource       { get; init; } = TimeSource.Local;

        /// <summary>
        /// What is said of the clock in local mode.
        /// </summary>
        public LocalClockSettings            Local            { get; init; } = LocalClockSettings.Default;

        /// <summary>
        /// How the upstream servers are followed in upstream mode.
        /// </summary>
        public UpstreamSettings              Upstream         { get; init; } = UpstreamSettings.Default;

        /// <summary>
        /// Whether a client asking too often is limited and answered with a
        /// RATE kiss-o'-death rather than the time - RFC 8633 § 5.4.
        /// </summary>
        public Boolean                       RateLimit        { get; init; }

        /// <summary>
        /// The parameters of the RFC 8633 § 5.4 request rate limiter when
        /// <see cref="RateLimit"/> is switched on.
        /// </summary>
        public RateLimiterSettings           RateLimiter      { get; init; } = RateLimiterSettings.Default;

        /// <summary>
        /// Who may query this server over NTP, NTS-KE over TLS and NTP over TLS
        /// (RFC 8633 § 5.1).
        /// </summary>
        public AccessListSettings            Access           { get; init; } = AccessListSettings.Default;

        /// <summary>
        /// NTP over TLS after BSI TR-03109-5 § 7.
        /// </summary>
        public NTPOverTLSSettings            NTPOverTLS       { get; init; } = NTPOverTLSSettings.Default;

        /// <summary>
        /// Optional RFC 3161 Time Stamp Authority (Urdr) served on this node.
        /// </summary>
        public TSASettings                   TSA              { get; init; } = TSASettings.Default;

        /// <summary>
        /// Whether NTS-KE is served over SSH on the dedicated time-service SSH
        /// listener (subsystem "ntske/1@open.charging.cloud").
        /// </summary>
        public Boolean                       SSHEnabled       { get; init; } = true;

        /// <summary>
        /// The TCP port of the dedicated NTS-KE / NTP over SSH listener, bound
        /// on <see cref="Listen"/> (default: 4462).
        /// </summary>
        public IPPort                        SSHPort          { get; init; } = DefaultNTSSSHPort;

        /// <summary>
        /// Whether NTP itself is also served over SSH on the dedicated
        /// time-service SSH listener (subsystem "ntp@open.charging.cloud").
        /// </summary>
        public Boolean                       SSHNTP           { get; init; }

        /// <summary>
        /// The machines that may make key exchanges (and NTP queries) over SSH.
        /// </summary>
        public IReadOnlyList<NTSClientEntry> SSHClients       { get; init; } = [];

        /// <summary>
        /// What this section is when the file says nothing.
        /// </summary>
        public static TimeServerSettings     Default          { get; } = new ();

        #endregion


        #region (static) TryParse(Section, out Settings, out Error)

        /// <summary>
        /// The "ntsServer" section, or the defaults where there is none.
        /// </summary>
        /// <remarks>
        /// A key nobody knows - at the top or in any sub-object - or a value of
        /// the wrong kind is refused rather than passed over: a typo in
        /// "timeSource" or "upstream.group" would otherwise be a server that
        /// quietly serves the wrong clock while somebody believes it follows
        /// another.
        /// </remarks>
        /// <param name="Section">The section, or null.</param>
        /// <param name="Settings">What it says.</param>
        /// <param name="Error">Why it cannot be followed.</param>
        public static Boolean TryParse(JToken?                                      Section,
                                       [NotNullWhen(true)]  out TimeServerSettings? Settings,
                                       [NotNullWhen(false)] out String?             Error)
        {

            Settings  = null;
            Error     = null;

            if (Section is null || Section.Type == JTokenType.Null)
            {
                Settings = Default;
                return true;
            }

            if (Section is not JObject json)
            {
                Error = $"The \"{SectionName}\" section is no JSON object.";
                return false;
            }

            if (!CheckKnownKeys(json, knownKeys, $"The \"{SectionName}\" section", out Error))
                return false;

            var settings = Default;

            #region listen

            if (!TryReadString(json, "listen", $"the \"{SectionName}\" section", out var listenText, out Error))
                return false;

            if (listenText is not null)
            {

                if (!TryParseListen(listenText, out var listen))
                {
                    Error = $"\"listen\" of the \"{SectionName}\" section is no address to listen on: '{listenText}'. " +
                             "An IPv4 or IPv6 address, or \"any\" for both families.";
                    return false;
                }

                settings = settings with { Listen = listen };

            }

            #endregion

            #region ntsKEOverTLS / ntsKEPort / ntpPort / plainNTP / ntpv5 / interleavedMode

            if (!TryReadBoolean(json, "ntsKEOverTLS", settings.NTSKEOverTLS, $"the \"{SectionName}\" section", out var ntsKEOverTLS, out Error))
                return false;

            if (!TryParsePort(json, "ntsKEPort", $"the \"{SectionName}\" section", out var ntsKEPort, out Error))
                return false;

            if (!TryParsePort(json, "ntpPort",   $"the \"{SectionName}\" section", out var ntpPort,   out Error))
                return false;

            if (!TryReadBoolean(json, "plainNTP", settings.PlainNTP, $"the \"{SectionName}\" section", out var plainNTP, out Error))
                return false;

            if (!TryReadBoolean(json, "ntpv5",    settings.NTPv5,    $"the \"{SectionName}\" section", out var ntpv5,    out Error))
                return false;

            if (!TryReadString(json, "interleavedMode", $"the \"{SectionName}\" section", out var interleavedText, out Error))
                return false;

            var interleavedMode = settings.InterleavedMode;

            if (interleavedText is not null)
            {
                if (!TryParseInterleavedMode(interleavedText, out var parsedInterleaved))
                {
                    Error = $"\"interleavedMode\" of the \"{SectionName}\" section is \"everyone\", \"authenticatedOnly\" or \"disabled\", not '{interleavedText}'.";
                    return false;
                }
                interleavedMode = parsedInterleaved.Value;
            }

            settings = settings with {
                           NTSKEOverTLS     = ntsKEOverTLS,
                           NTSKEPort        = ntsKEPort ?? settings.NTSKEPort,
                           NTPPort          = ntpPort   ?? settings.NTPPort,
                           PlainNTP         = plainNTP,
                           NTPv5            = ntpv5,
                           InterleavedMode  = interleavedMode
                       };

            #endregion

            #region tls

            if (json["tls"] is JToken tlsToken && tlsToken.Type != JTokenType.Null)
            {
                switch (tlsToken)
                {

                    case JValue { Type: JTokenType.String } tlsString:

                        if (!String.Equals(tlsString.Value<String>()?.Trim(), TLSCertificateFiles.StoreText, StringComparison.OrdinalIgnoreCase))
                        {
                            Error = $"\"tls\" of the \"{SectionName}\" section is \"{TLSCertificateFiles.StoreText}\" or {{ \"fullchain\": \"<file>\", \"privateKey\": \"<file>\" }}, not '{tlsString.Value<String>()}'.";
                            return false;
                        }

                        settings = settings with { TLS = TLSCertificateFiles.Store };
                        break;

                    case JObject tlsObject:

                        if (!CheckKnownKeys(tlsObject, knownTLSKeys, $"\"tls\" of the \"{SectionName}\" section", out Error) ||
                            !TryReadString(tlsObject, "fullchain",  $"\"tls\" of the \"{SectionName}\" section", out var fullChain,  out Error) ||
                            !TryReadString(tlsObject, "privateKey", $"\"tls\" of the \"{SectionName}\" section", out var privateKey, out Error))
                        {
                            return false;
                        }

                        if (fullChain  is { Length: 0 }) fullChain  = null;
                        if (privateKey is { Length: 0 }) privateKey = null;

                        if (fullChain is { Length: > TLSCertificateFiles.MaxPathLength })
                        {
                            Error = $"\"tls\".\"fullchain\" of the \"{SectionName}\" section is longer than {TLSCertificateFiles.MaxPathLength} characters.";
                            return false;
                        }

                        if (privateKey is { Length: > TLSCertificateFiles.MaxPathLength })
                        {
                            Error = $"\"tls\".\"privateKey\" of the \"{SectionName}\" section is longer than {TLSCertificateFiles.MaxPathLength} characters.";
                            return false;
                        }

                        if (privateKey is not null && fullChain is null)
                        {
                            Error = $"\"tls\".\"privateKey\" of the \"{SectionName}\" section is the key of the certificate \"tls\".\"fullchain\" names: give \"fullchain\" as well.";
                            return false;
                        }

                        settings = settings with {
                                       TLS = fullChain is not null
                                                 ? new TLSCertificateFiles(fullChain, privateKey)
                                                 : TLSCertificateFiles.Store
                                   };
                        break;

                    default:
                        Error = $"\"tls\" of the \"{SectionName}\" section is \"{TLSCertificateFiles.StoreText}\" or {{ \"fullchain\": \"<file>\", \"privateKey\": \"<file>\" }}.";
                        return false;

                }
            }

            #endregion

            #region hostname / ntpServer

            if (!TryReadString(json, "hostname",  $"the \"{SectionName}\" section", out var hostname,  out Error))
                return false;

            if (!TryReadString(json, "ntpServer", $"the \"{SectionName}\" section", out var ntpServer, out Error))
                return false;

            if (hostname  is { Length: 0 }) hostname  = null;
            if (ntpServer is { Length: 0 }) ntpServer = null;

            if (hostname is not null && !IsHostname(hostname))
            {
                Error = $"\"hostname\" of the \"{SectionName}\" section is no host name: '{hostname}'.";
                return false;
            }

            if (ntpServer is not null && !TrySplitHostAndPort(ntpServer, out _, out _))
            {
                Error = $"\"ntpServer\" of the \"{SectionName}\" section is neither \"host\" nor \"host:port\": '{ntpServer}'.";
                return false;
            }

            settings = settings with {
                           Hostname   = hostname,
                           NTPServer  = ntpServer
                       };

            #endregion

            #region timeSource

            if (!TryReadString(json, "timeSource", $"the \"{SectionName}\" section", out var sourceText, out Error))
                return false;

            if (sourceText is not null)
            {

                if (!TryParseTimeSource(sourceText, out var timeSource))
                {
                    Error = $"\"timeSource\" of the \"{SectionName}\" section is \"local\" or \"upstream\", not '{sourceText}'.";
                    return false;
                }

                settings = settings with { TimeSource = timeSource.Value };

            }

            #endregion

            #region local

            if (json["local"] is JToken localToken && localToken.Type != JTokenType.Null)
            {

                if (localToken is not JObject local)
                {
                    Error = $"\"local\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(local, knownLocalKeys, $"\"local\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryReadInt32(local, "stratum", $"\"local\" of the \"{SectionName}\" section", out var stratumValue, out Error))
                    return false;

                var stratum = stratumValue ?? LocalClockSettings.Default.Stratum;

                if (stratum is < 1 or > 15)
                {
                    Error = $"\"local\".\"stratum\" of the \"{SectionName}\" section is {stratum}, and a server that is synchronized has a stratum from 1 to 15.";
                    return false;
                }

                if (!TryReadString(local, "referenceId", $"\"local\" of the \"{SectionName}\" section", out var referenceIdValue, out Error))
                    return false;

                var referenceId = referenceIdValue ?? LocalClockSettings.Default.ReferenceId;

                if (referenceId.Length is < 1 or > 4 || referenceId.Any(c => c is < ' ' or > '~'))
                {
                    Error = $"\"local\".\"referenceId\" of the \"{SectionName}\" section is one to four printable ASCII characters - \"LOCL\", \"GPS\", \"PPS\" - not '{referenceId}'.";
                    return false;
                }

                if (!TryReadDouble(local, "rootDispersionMs", $"\"local\" of the \"{SectionName}\" section", out var rootDispersionMs, out Error))
                    return false;

                if (rootDispersionMs is not null && (rootDispersionMs <= 0 || rootDispersionMs > 16000))
                {
                    Error = $"\"local\".\"rootDispersionMs\" of the \"{SectionName}\" section is more than 0 and at most 16000 - never 0, which would claim a perfect clock.";
                    return false;
                }

                settings = settings with {
                               Local = new LocalClockSettings(
                                           (Byte) stratum,
                                           referenceId,
                                           rootDispersionMs.HasValue ? TimeSpan.FromMilliseconds(rootDispersionMs.Value) : null
                                       )
                           };

            }

            #endregion

            #region upstream

            if (json["upstream"] is JToken upstreamToken && upstreamToken.Type != JTokenType.Null)
            {

                if (upstreamToken is not JObject upstream)
                {
                    Error = $"\"upstream\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(upstream, knownUpstreamKeys, $"\"upstream\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryReadString(upstream, "group",           $"\"upstream\" of the \"{SectionName}\" section", out var groupValue,      out Error) ||
                    !TryReadDouble(upstream, "pollSeconds",     $"\"upstream\" of the \"{SectionName}\" section", out var pollSeconds,     out Error) ||
                    !TryReadDouble(upstream, "stepThresholdMs", $"\"upstream\" of the \"{SectionName}\" section", out var stepThresholdMs, out Error) ||
                    !TryReadDouble(upstream, "maxSlewPPM",      $"\"upstream\" of the \"{SectionName}\" section", out var maxSlewPPM,      out Error) ||
                    !TryReadDouble(upstream, "holdoverMinutes", $"\"upstream\" of the \"{SectionName}\" section", out var holdoverMinutes, out Error))
                {
                    return false;
                }

                var group = groupValue ?? UpstreamSettings.DefaultGroup;

                if (group.Length == 0)
                {
                    Error = $"\"upstream\".\"group\" of the \"{SectionName}\" section names no NTS group.";
                    return false;
                }

                if (pollSeconds is not null &&
                   (pollSeconds < UpstreamSettings.MinPollInterval.TotalSeconds || pollSeconds > UpstreamSettings.MaxPollInterval.TotalSeconds))
                {
                    Error = $"\"upstream\".\"pollSeconds\" of the \"{SectionName}\" section is from {UpstreamSettings.MinPollInterval.TotalSeconds} to {UpstreamSettings.MaxPollInterval.TotalSeconds}: " +
                             "public time servers ask not to be asked more often, and a clock asked less often has drifted too far in between.";
                    return false;
                }

                if (stepThresholdMs is not null && (stepThresholdMs < 1 || stepThresholdMs > 3600000))
                {
                    Error = $"\"upstream\".\"stepThresholdMs\" of the \"{SectionName}\" section is from 1 to 3600000.";
                    return false;
                }

                if (maxSlewPPM is not null && (maxSlewPPM <= 0 || maxSlewPPM > 500))
                {
                    Error = $"\"upstream\".\"maxSlewPPM\" of the \"{SectionName}\" section is more than 0 and at most 500.";
                    return false;
                }

                if (holdoverMinutes is not null && (holdoverMinutes < 1 || holdoverMinutes > 10080))
                {
                    Error = $"\"upstream\".\"holdoverMinutes\" of the \"{SectionName}\" section is from 1 to 10080 (a week).";
                    return false;
                }

                settings = settings with {
                               Upstream = new UpstreamSettings(
                                              group,
                                              pollSeconds.HasValue      ? TimeSpan.FromSeconds     (pollSeconds.    Value) : default,
                                              stepThresholdMs.HasValue  ? TimeSpan.FromMilliseconds(stepThresholdMs.Value) : default,
                                              maxSlewPPM.HasValue       ? maxSlewPPM.Value * 1e-6                          : UpstreamSettings.DefaultMaxSlew,
                                              holdoverMinutes.HasValue  ? TimeSpan.FromMinutes     (holdoverMinutes.Value) : default
                                          )
                           };

            }

            #endregion

            #region rateLimit / rateLimiter

            if (!TryReadBoolean(json, "rateLimit", settings.RateLimit, $"the \"{SectionName}\" section", out var rateLimit, out Error))
                return false;

            settings = settings with { RateLimit = rateLimit };

            if (json["rateLimiter"] is JToken limiterToken && limiterToken.Type != JTokenType.Null)
            {

                if (limiterToken is not JObject limiter)
                {
                    Error = $"\"rateLimiter\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(limiter, knownRateLimiterKeys, $"\"rateLimiter\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryReadDouble(limiter, "minimumIntervalSeconds", $"\"rateLimiter\" of the \"{SectionName}\" section", out var minIntervalSeconds, out Error) ||
                    !TryReadInt32 (limiter, "burst",                  $"\"rateLimiter\" of the \"{SectionName}\" section", out var burst,              out Error) ||
                    !TryReadDouble(limiter, "kissIntervalSeconds",    $"\"rateLimiter\" of the \"{SectionName}\" section", out var kissSeconds,        out Error) ||
                    !TryReadDouble(limiter, "maxKissesPerSecond",     $"\"rateLimiter\" of the \"{SectionName}\" section", out var maxKisses,          out Error))
                {
                    return false;
                }

                if (minIntervalSeconds is not null && (minIntervalSeconds <= 0 || minIntervalSeconds > 3600))
                {
                    Error = $"\"rateLimiter\".\"minimumIntervalSeconds\" of the \"{SectionName}\" section is more than 0 and at most 3600.";
                    return false;
                }

                if (burst is not null && (burst < 1 || burst > 1000))
                {
                    Error = $"\"rateLimiter\".\"burst\" of the \"{SectionName}\" section is from 1 to 1000.";
                    return false;
                }

                if (kissSeconds is not null && (kissSeconds < 1 || kissSeconds > 86400))
                {
                    Error = $"\"rateLimiter\".\"kissIntervalSeconds\" of the \"{SectionName}\" section is from 1 to 86400.";
                    return false;
                }

                if (maxKisses is not null && (maxKisses < 0 || maxKisses > 1000))
                {
                    Error = $"\"rateLimiter\".\"maxKissesPerSecond\" of the \"{SectionName}\" section is from 0 to 1000.";
                    return false;
                }

                settings = settings with {
                               RateLimiter = new RateLimiterSettings(
                                                 minIntervalSeconds.HasValue ? TimeSpan.FromSeconds(minIntervalSeconds.Value) : default,
                                                 burst            ?? NTPRateLimiter.DefaultBurst,
                                                 kissSeconds.HasValue        ? TimeSpan.FromSeconds(kissSeconds.Value)        : default,
                                                 maxKisses        ?? NTPRateLimiter.DefaultMaxKissesPerSecond
                                             )
                           };

            }

            #endregion

            #region access

            if (json["access"] is JToken accessToken && accessToken.Type != JTokenType.Null)
            {

                if (accessToken is not JObject access)
                {
                    Error = $"\"access\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(access, knownAccessKeys, $"\"access\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryReadNetworks(access, "allow", out var allow, out Error) ||
                    !TryReadNetworks(access, "deny",  out var deny,  out Error))
                {
                    return false;
                }

                try
                {
                    _ = new NTPAccessList(allow, deny);
                }
                catch (ArgumentException e)
                {
                    Error = $"\"access\" of the \"{SectionName}\" section cannot be followed: {e.Message}";
                    return false;
                }

                settings = settings with {
                               Access = new AccessListSettings(allow, deny)
                           };

            }

            #endregion

            #region ntpOverTLS

            if (json["ntpOverTLS"] is JToken ntpOverTLSToken && ntpOverTLSToken.Type != JTokenType.Null)
            {

                if (ntpOverTLSToken is not JObject ntpOverTLS)
                {
                    Error = $"\"ntpOverTLS\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(ntpOverTLS, knownNTPOverTLSKeys, $"\"ntpOverTLS\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryParsePort   (ntpOverTLS, "port",                                   $"\"ntpOverTLS\" of the \"{SectionName}\" section", out var tlsPort,     out Error) ||
                    !TryReadBoolean (ntpOverTLS, "clientCertificates", false,              $"\"ntpOverTLS\" of the \"{SectionName}\" section", out var clientCerts, out Error) ||
                    !TryReadDouble  (ntpOverTLS, "idleTimeoutSeconds",                     $"\"ntpOverTLS\" of the \"{SectionName}\" section", out var idleSeconds, out Error))
                {
                    return false;
                }

                if (idleSeconds is not null && (idleSeconds < 1 || idleSeconds > 86400))
                {
                    Error = $"\"ntpOverTLS\".\"idleTimeoutSeconds\" of the \"{SectionName}\" section is from 1 to 86400.";
                    return false;
                }

                settings = settings with {
                               NTPOverTLS = new NTPOverTLSSettings(
                                                tlsPort,
                                                clientCerts,
                                                idleSeconds.HasValue ? TimeSpan.FromSeconds(idleSeconds.Value) : default
                                            )
                           };

            }

            if (settings.NTPOverTLS.Port is IPPort configuredTLSPort &&
                settings.NTSKEOverTLS &&
                configuredTLSPort == settings.NTSKEPort)
            {
                Error = $"\"ntpOverTLS\".\"port\" and \"ntsKEPort\" of the \"{SectionName}\" section cannot share the same TCP port ({configuredTLSPort}).";
                return false;
            }

            #endregion

            #region tsa

            if (json["tsa"] is JToken tsaToken && tsaToken.Type != JTokenType.Null)
            {

                if (tsaToken is not JObject tsa)
                {
                    Error = $"\"tsa\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                var tsaWhere = $"\"tsa\" of the \"{SectionName}\" section";

                if (!CheckKnownKeys(tsa, knownTSAKeys, tsaWhere, out Error))
                    return false;

                if (!TryParsePort   (tsa, "port",            tsaWhere, out var tsaPort,       out Error) ||
                    !TryReadString  (tsa, "path",            tsaWhere, out var tsaPathRaw,    out Error) ||
                    !TryReadBoolean (tsa, "tls",      false, tsaWhere, out var tsaTLS,        out Error) ||
                    !TryReadString  (tsa, "policy",          tsaWhere, out var tsaPolicyRaw,  out Error) ||
                    !TryReadBoolean (tsa, "ordering", false, tsaWhere, out var tsaOrdering,   out Error) ||
                    !TryReadInt32   (tsa, "accuracyMs",      tsaWhere, out var tsaAccuracyMs, out Error) ||
                    !TryReadInt32   (tsa, "maxRequestBytes", tsaWhere, out var tsaMaxBytes,   out Error))
                {
                    return false;
                }

                var tsaPath = String.IsNullOrEmpty(tsaPathRaw) ? TSASettings.DefaultPath : tsaPathRaw;
                if (!IsValidTSAPath(tsaPath))
                {
                    Error = $"\"tsa\".\"path\" of the \"{SectionName}\" section must start with '/' and contain no whitespace or control characters (at most 256 characters), not '{tsaPath}'.";
                    return false;
                }

                var tsaPolicy = String.IsNullOrEmpty(tsaPolicyRaw) ? OIDMap.DefaultTsaPolicy : tsaPolicyRaw;
                if (!IsValidOid(tsaPolicy))
                {
                    Error = $"\"tsa\".\"policy\" of the \"{SectionName}\" section is no valid OID: '{tsaPolicy}'.";
                    return false;
                }

                var acceptedPolicies = new List<String>();
                if (tsa["acceptedPolicies"] is JToken acceptedPoliciesToken && acceptedPoliciesToken.Type != JTokenType.Null)
                {

                    if (acceptedPoliciesToken is not JArray policiesArray)
                    {
                        Error = $"\"tsa\".\"acceptedPolicies\" of the \"{SectionName}\" section is a list of policy OIDs.";
                        return false;
                    }

                    foreach (var entry in policiesArray)
                    {
                        if (entry.Type != JTokenType.String)
                        {
                            Error = $"\"tsa\".\"acceptedPolicies\" of the \"{SectionName}\" section holds '{entry}', which is not an OID string.";
                            return false;
                        }

                        var oid = entry.Value<String>()?.Trim() ?? "";
                        if (!IsValidOid(oid))
                        {
                            Error = $"\"tsa\".\"acceptedPolicies\" of the \"{SectionName}\" section contains invalid OID '{oid}'.";
                            return false;
                        }

                        if (!acceptedPolicies.Contains(oid, StringComparer.Ordinal))
                            acceptedPolicies.Add(oid);
                    }

                }

                IReadOnlyList<String>? acceptedHashes = null;
                if (tsa["acceptedHashAlgorithms"] is JToken hashesToken && hashesToken.Type != JTokenType.Null)
                {

                    if (hashesToken is not JArray hashesArray)
                    {
                        Error = $"\"tsa\".\"acceptedHashAlgorithms\" of the \"{SectionName}\" section is a list of hash algorithms (SHA256, SHA384, SHA512).";
                        return false;
                    }

                    var parsedHashes = new List<String>();
                    foreach (var entry in hashesArray)
                    {
                        if (entry.Type != JTokenType.String)
                        {
                            Error = $"\"tsa\".\"acceptedHashAlgorithms\" of the \"{SectionName}\" section holds '{entry}', which is not a hash algorithm name.";
                            return false;
                        }

                        if (!TryNormalizeHashAlgorithm(entry.Value<String>(), out var normalized))
                        {
                            Error = $"\"tsa\".\"acceptedHashAlgorithms\" of the \"{SectionName}\" section names '{entry}', which is not supported (use SHA256, SHA384, SHA512).";
                            return false;
                        }

                        if (!parsedHashes.Contains(normalized, StringComparer.Ordinal))
                            parsedHashes.Add(normalized);
                    }

                    if (parsedHashes.Count == 0)
                    {
                        Error = $"\"tsa\".\"acceptedHashAlgorithms\" of the \"{SectionName}\" section must list at least one hash algorithm (SHA256, SHA384, SHA512).";
                        return false;
                    }

                    acceptedHashes = parsedHashes;

                }

                if (tsaAccuracyMs.HasValue && (tsaAccuracyMs.Value < TSASettings.MinAccuracyMs || tsaAccuracyMs.Value > TSASettings.MaxAccuracyMs))
                {
                    Error = $"\"tsa\".\"accuracyMs\" of the \"{SectionName}\" section is from {TSASettings.MinAccuracyMs} to {TSASettings.MaxAccuracyMs}.";
                    return false;
                }

                if (tsaMaxBytes.HasValue && (tsaMaxBytes.Value < TSASettings.MinMaxRequestBytes || tsaMaxBytes.Value > TSASettings.MaxMaxRequestBytes))
                {
                    Error = $"\"tsa\".\"maxRequestBytes\" of the \"{SectionName}\" section is from {TSASettings.MinMaxRequestBytes} to {TSASettings.MaxMaxRequestBytes}.";
                    return false;
                }

                settings = settings with {
                               TSA = new TSASettings(
                                         Port:                    tsaPort,
                                         Path:                    tsaPath,
                                         TLS:                     tsaTLS,
                                         Policy:                  tsaPolicy,
                                         AcceptedPolicies:        acceptedPolicies,
                                         AcceptedHashAlgorithms:  acceptedHashes,
                                         Ordering:                tsaOrdering,
                                         AccuracyMs:              tsaAccuracyMs,
                                         MaxRequestBytes:         tsaMaxBytes ?? TSAHTTPServer.DefaultMaxRequestBytes
                                     )
                           };

            }

            if (settings.TSA.Port is IPPort configuredTSAPort)
            {

                if (settings.NTSKEOverTLS && configuredTSAPort == settings.NTSKEPort)
                {
                    Error = $"\"tsa\".\"port\" and \"ntsKEPort\" of the \"{SectionName}\" section cannot share the same TCP port ({configuredTSAPort}).";
                    return false;
                }

                if (settings.NTPOverTLS.Port is IPPort ntpTLSPortForTSA && configuredTSAPort == ntpTLSPortForTSA)
                {
                    Error = $"\"tsa\".\"port\" and \"ntpOverTLS\".\"port\" of the \"{SectionName}\" section cannot share the same TCP port ({configuredTSAPort}).";
                    return false;
                }

            }

            #endregion

            #region ssh

            if (json["ssh"] is JToken sshToken && sshToken.Type != JTokenType.Null)
            {

                if (sshToken is not JObject ssh)
                {
                    Error = $"\"ssh\" of the \"{SectionName}\" section is no JSON object.";
                    return false;
                }

                if (!CheckKnownKeys(ssh, knownSSHKeys, $"\"ssh\" of the \"{SectionName}\" section", out Error))
                    return false;

                if (!TryReadBoolean(ssh, "enabled", true,  $"\"ssh\" of the \"{SectionName}\" section", out var enabled, out Error) ||
                    !TryParsePort  (ssh, "port",           $"\"ssh\" of the \"{SectionName}\" section", out var sshPort, out Error) ||
                    !TryReadBoolean(ssh, "ntp",     false, $"\"ssh\" of the \"{SectionName}\" section", out var sshNTP,  out Error))
                {
                    return false;
                }

                var clients = new List<NTSClientEntry>();

                if (ssh["clients"] is JToken clientsToken && clientsToken.Type != JTokenType.Null)
                {

                    if (clientsToken is not JArray clientsArray)
                    {
                        Error = $"\"ssh\".\"clients\" of the \"{SectionName}\" section is a list of {{ \"name\", \"keys\" }}.";
                        return false;
                    }

                    foreach (var clientToken in clientsArray)
                    {

                        if (!TryParseClient(clientToken, out var client, out Error))
                            return false;

                        if (clients.Any(known => String.Equals(known.Name, client.Name, StringComparison.OrdinalIgnoreCase)))
                        {
                            Error = $"The NTS client '{client.Name}' is listed twice in \"ssh\".\"clients\" of the \"{SectionName}\" section.";
                            return false;
                        }

                        clients.Add(client);

                    }

                }

                settings = settings with {
                               SSHEnabled  = enabled,
                               SSHPort     = sshPort ?? settings.SSHPort,
                               SSHNTP      = sshNTP,
                               SSHClients  = clients
                           };

            }

            if (settings.SSHEnabled || settings.SSHNTP)
            {

                if (settings.NTSKEOverTLS && settings.SSHPort == settings.NTSKEPort)
                {
                    Error = $"\"ssh\".\"port\" and \"ntsKEPort\" of the \"{SectionName}\" section cannot share the same TCP port ({settings.SSHPort}).";
                    return false;
                }

                if (settings.NTPOverTLS.Port is IPPort ntpTLSPort && settings.SSHPort == ntpTLSPort)
                {
                    Error = $"\"ssh\".\"port\" and \"ntpOverTLS\".\"port\" of the \"{SectionName}\" section cannot share the same TCP port ({settings.SSHPort}).";
                    return false;
                }

                if (settings.TSA.Port is IPPort tsaPortForSSH && settings.SSHPort == tsaPortForSSH)
                {
                    Error = $"\"ssh\".\"port\" and \"tsa\".\"port\" of the \"{SectionName}\" section cannot share the same TCP port ({settings.SSHPort}).";
                    return false;
                }

            }

            #endregion

            Settings = settings;
            return true;

        }

        #endregion

        #region (static) TryParseClient(JSON, out Client, out Error)

        /// <summary>
        /// One NTS client: { "name": "cs001", "keys": [ "ssh-ed25519 AAAA..." ], "enabled": true }.
        /// </summary>
        public static Boolean TryParseClient(JToken?                                  JSON,
                                             [NotNullWhen(true)]  out NTSClientEntry? Client,
                                             [NotNullWhen(false)] out String?         Error)
        {

            Client = null;

            if (JSON is not JObject json)
            {
                Error = $"An entry of \"ssh\".\"clients\" of the \"{SectionName}\" section is no JSON object.";
                return false;
            }

            if (!CheckKnownKeys(json, knownClientKeys, $"An entry of \"ssh\".\"clients\" of the \"{SectionName}\" section", out Error))
                return false;

            if (!TryReadString(json, "name", $"an entry of \"ssh\".\"clients\" of the \"{SectionName}\" section", out var rawName, out Error))
                return false;

            var name = rawName ?? "";

            if (!IsClientName(name))
            {
                Error = $"'{name}' can not name an NTS client: letters, digits and . _ @ + -, not beginning with a dot, at most 128 characters.";
                return false;
            }

            if (!TryReadBoolean(json, "enabled", true, $"the NTS client '{name}'", out var enabled, out Error))
                return false;

            var keys = new List<String>();

            if (json["keys"] is JArray keysArray)
            {
                foreach (var keyToken in keysArray)
                {

                    if (keyToken.Type != JTokenType.String)
                    {
                        Error = $"A key of the NTS client '{name}' is no authorized_keys line: it is not a string.";
                        return false;
                    }

                    var line = keyToken.Value<String>()?.Trim() ?? "";

                    if (!IsAuthorizedKeyLine(line, out var why))
                    {
                        Error = $"A key of the NTS client '{name}' is no authorized_keys line: {why}";
                        return false;
                    }

                    keys.Add(line);

                }
            }

            else if (json["keys"] is JToken other && other.Type != JTokenType.Null)
            {
                Error = $"\"keys\" of the NTS client '{name}' is a list of authorized_keys lines.";
                return false;
            }

            Client = new NTSClientEntry(
                         name,
                         keys,
                         enabled
                     );

            Error  = null;
            return true;

        }

        #endregion


        #region ToJSON()

        /// <summary>
        /// The section as the configuration file has it - every value, the
        /// defaults included, so that whoever reads the file sees what is in
        /// effect.
        /// </summary>
        public JObject ToJSON()

            => new (
                   new JProperty("listen",           TextOf(Listen)),
                   new JProperty("ntsKEOverTLS",     NTSKEOverTLS),
                   new JProperty("ntsKEPort",        NTSKEPort.ToUInt16()),
                   new JProperty("tls",              new JObject(
                       new JProperty("fullchain",               TLS.FullChain),
                       new JProperty("privateKey",              TLS.PrivateKey)
                   )),
                   new JProperty("ntpPort",          NTPPort.  ToUInt16()),
                   new JProperty("plainNTP",         PlainNTP),
                   new JProperty("ntpv5",            NTPv5),
                   new JProperty("interleavedMode",  TextOf(InterleavedMode)),
                   new JProperty("hostname",         Hostname),
                   new JProperty("ntpServer",        NTPServer),
                   new JProperty("timeSource",       TextOf(TimeSource)),
                   new JProperty("local",            new JObject(
                       new JProperty("stratum",                 Local.Stratum),
                       new JProperty("referenceId",             Local.ReferenceId),
                       new JProperty("rootDispersionMs",        Local.RootDispersion?.TotalMilliseconds)
                   )),
                   new JProperty("upstream",         new JObject(
                       new JProperty("group",                   Upstream.Group),
                       new JProperty("pollSeconds",             Upstream.Poll.TotalSeconds),
                       new JProperty("stepThresholdMs",         Upstream.Step.TotalMilliseconds),
                       new JProperty("maxSlewPPM",              Math.Round(Upstream.Slew * 1e6, 3)),
                       new JProperty("holdoverMinutes",         Upstream.HoldoverTime.TotalMinutes)
                   )),
                   new JProperty("rateLimit",        RateLimit),
                   new JProperty("rateLimiter",      new JObject(
                       new JProperty("minimumIntervalSeconds",  RateLimiter.Interval.TotalSeconds),
                       new JProperty("burst",                   RateLimiter.EffectiveBurst),
                       new JProperty("kissIntervalSeconds",     RateLimiter.Kiss.TotalSeconds),
                       new JProperty("maxKissesPerSecond",      Math.Round(RateLimiter.EffectiveMaxKissesPerSecond, 3))
                   )),
                   new JProperty("access",           new JObject(
                       new JProperty("allow",                   new JArray(Access.Allow.Select(network => network.ToString()))),
                       new JProperty("deny",                    new JArray(Access.Deny. Select(network => network.ToString())))
                   )),
                   new JProperty("ntpOverTLS",       new JObject(
                       new JProperty("port",                    NTPOverTLS.Port?.ToUInt16()),
                       new JProperty("clientCertificates",      NTPOverTLS.ClientCertificates),
                       new JProperty("idleTimeoutSeconds",      NTPOverTLS.EffectiveIdleTimeout.TotalSeconds)
                   )),
                   new JProperty("tsa",              new JObject(
                       new JProperty("port",                    TSA.Port?.ToUInt16()),
                       new JProperty("path",                    TSA.EffectivePath),
                       new JProperty("tls",                     TSA.TLS),
                       new JProperty("policy",                  TSA.EffectivePolicy),
                       new JProperty("acceptedPolicies",        new JArray(TSA.EffectiveAcceptedPolicies)),
                       new JProperty("acceptedHashAlgorithms",  new JArray(TSA.EffectiveAcceptedHashAlgorithms)),
                       new JProperty("ordering",                TSA.Ordering),
                       new JProperty("accuracyMs",              TSA.AccuracyMs),
                       new JProperty("maxRequestBytes",         TSA.EffectiveMaxRequestBytes)
                   )),
                   new JProperty("ssh",              SSHToJSON())
               );

        /// <summary>
        /// The "ssh" of the section: whether NTS-KE and NTP are served over SSH,
        /// and to whom.
        /// </summary>
        public JObject SSHToJSON()

            => new (
                   new JProperty("enabled",  SSHEnabled),
                   new JProperty("port",     SSHPort.ToUInt16()),
                   new JProperty("ntp",      SSHNTP),
                   new JProperty("clients",  new JArray(SSHClients.Select(client => client.ToJSON())))
               );

        #endregion

        #region Flat()

        /// <summary>
        /// Every setting of the section but "ssh", each at its key - "ntpPort",
        /// "upstream.group" - and with the value the file has for it.
        /// </summary>
        public IReadOnlyDictionary<String, JToken> Flat()
        {

            var flat = new Dictionary<String, JToken>();

            foreach (var property in ToJSON().Properties())
            {

                if (property.Name is "ssh" or "tls")
                    continue;

                if (property.Value is JObject inner)
                    foreach (var innerProperty in inner.Properties())
                        flat[$"{property.Name}.{innerProperty.Name}"] = innerProperty.Value;

                else
                    flat[property.Name] = property.Value;

            }

            return flat;

        }

        #endregion

        #region (static) Differences(A, B)

        /// <summary>
        /// The settings - "ssh" aside - that are not the same in both, each at
        /// its key in <see cref="Flat"/>.
        /// </summary>
        public static IReadOnlyList<String> Differences(TimeServerSettings  A,
                                                        TimeServerSettings  B)
        {

            var a = A.Flat();
            var b = B.Flat();

            return [ .. a.Keys.Where(key => !b.TryGetValue(key, out var other) || !JToken.DeepEquals(a[key], other)) ];

        }

        #endregion


        #region Helpers

        /// <summary>
        /// What "listen" says: an address, or "any" for every address of both
        /// families.
        /// </summary>
        public static Boolean TryParseListen(String?       Text,
                                             out IPAddress Address)
        {

            Address = default;

            var text = Text?.Trim() ?? "";

            if (text.Equals("any", StringComparison.OrdinalIgnoreCase) || text == "::")
            {
                Address = IPvXAddress.Any;
                return true;
            }

            return org.GraphDefined.Vanaheimr.Hermod.IPAddress.TryParse(text, out Address);

        }

        /// <summary>
        /// "local" or "upstream".
        /// </summary>
        public static Boolean TryParseTimeSource(String? Text, [NotNullWhen(true)] out TimeSource? Source)
        {

            Source = (Text?.Trim().ToLowerInvariant()) switch {
                         "local"     => TimeSource.Local,
                         "upstream"  => TimeSource.Upstream,
                         _           => null
                     };

            return Source.HasValue;

        }

        /// <summary>
        /// "everyone", "authenticatedOnly" or "disabled".
        /// </summary>
        public static Boolean TryParseInterleavedMode(String? Text, [NotNullWhen(true)] out InterleavedModePolicy? Policy)
        {

            Policy = (Text?.Trim().ToLowerInvariant()) switch {
                         "everyone"           => InterleavedModePolicy.Everyone,
                         "authenticatedonly"  => InterleavedModePolicy.AuthenticatedOnly,
                         "authenticated"      => InterleavedModePolicy.AuthenticatedOnly,
                         "disabled"           => InterleavedModePolicy.Disabled,
                         "off"                => InterleavedModePolicy.Disabled,
                         _                    => null
                     };

            return Policy.HasValue;

        }

        public static String TextOf(TimeSource Source)

            => Source == TimeSource.Upstream ? "upstream" : "local";

        public static String TextOf(InterleavedModePolicy Policy)

            => Policy switch {
                   InterleavedModePolicy.AuthenticatedOnly => "authenticatedOnly",
                   InterleavedModePolicy.Disabled          => "disabled",
                   _                                       => "everyone"
               };

        public static String TextOf(IPAddress Address)

            => Address is IPvXAddress ? "any" : Address.ToString() ?? "";

        public NTPv5Support NTPv5Support
            => NTPv5 ? NTPv5Support.Draft : NTPv5Support.Disabled;

        /// <summary>
        /// Whether the given text names a host: a DNS name or an address.
        /// </summary>
        public static Boolean IsHostname(String Text)

            => Text.Length is > 0 and <= 253 &&
               (org.GraphDefined.Vanaheimr.Hermod.IPAddress.TryParse(Text.Trim('[', ']'), out _) ||
                Text.Split('.').All(label => label.Length is > 0 and <= 63 &&
                                             label.All(c => Char.IsAsciiLetterOrDigit(c) || c == '-') &&
                                             label[0] != '-' && label[^1] != '-'));

        /// <summary>
        /// "host" or "host:port" - an IPv6 address in brackets where a port follows it.
        /// </summary>
        public static Boolean TrySplitHostAndPort(String                              Text,
                                                  [NotNullWhen(true)] out String?     Host,
                                                  out IPPort?                         Port)
        {

            Host = null;
            Port = null;

            var text = Text.Trim();

            if (text.StartsWith('['))
            {

                var close = text.IndexOf(']');

                if (close < 0)
                    return false;

                Host = text[1..close];
                var rest = text[(close + 1)..];

                if (rest.Length > 0)
                {
                    if (!rest.StartsWith(':') || !UInt16.TryParse(rest[1..], NumberStyles.None, CultureInfo.InvariantCulture, out var bracketPort) || bracketPort == 0)
                        return false;
                    Port = IPPort.Parse(bracketPort);
                }

                return IsHostname(Host);

            }

            var colons = text.Count(c => c == ':');

            if (colons == 1)
            {

                var parts = text.Split(':');

                if (!UInt16.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0)
                    return false;

                Host = parts[0];
                Port = IPPort.Parse(port);

                return IsHostname(Host);

            }

            // No colon, or an IPv6 address without brackets and so without a port.
            Host = text;
            return IsHostname(Host);

        }

        /// <summary>
        /// What a login name of an NTS client may be: what the node's accounts
        /// may be called.
        /// </summary>
        public static Boolean IsClientName(String Name)

            => protocols.WWCP.Node.SecureShell.AuthorizedKeysStore.IsAccountName(Name);

        /// <summary>
        /// Whether the line is one authorized_keys line Hermod can hold a key to:
        /// a client's own key, or with cert-authority the key of an SSH CA whose
        /// user certificates let the client in.
        /// </summary>
        public static Boolean IsAuthorizedKeyLine(String                            Line,
                                                  [NotNullWhen(false)] out String?  Why)
        {

            if (Line.Length == 0 || Line.Contains('\n'))
            {
                Why = "it is empty, or more than one line.";
                return false;
            }

            if (!org.GraphDefined.Vanaheimr.Hermod.SSH.AuthorizedKeysFile.TryParseLine(Line, out var entry) || entry is null)
            {
                Why = $"'{(Line.Length > 40 ? Line[..40] + "..." : Line)}' could not be read as one.";
                return false;
            }

            Why = null;
            return true;

        }

        private static Boolean CheckKnownKeys(JObject                           JSON,
                                              HashSet<String>                   Allowed,
                                              String                            Where,
                                              [NotNullWhen(false)] out String?  Error)
        {

            if (JSON.Properties().FirstOrDefault(property => !Allowed.Contains(property.Name)) is JProperty unknown)
            {
                Error = $"{Where} has a key \"{unknown.Name}\" nobody knows: {String.Join(", ", Allowed)}.";
                return false;
            }

            Error = null;
            return true;

        }

        private static Boolean TryReadBoolean(JObject                           JSON,
                                              String                            Key,
                                              Boolean                           DefaultValue,
                                              String                            Where,
                                              out Boolean                       Value,
                                              [NotNullWhen(false)] out String?  Error)
        {

            Value = DefaultValue;
            Error = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token.Type != JTokenType.Boolean)
            {
                Error = $"\"{Key}\" of {Where} is true or false, not '{token}'.";
                return false;
            }

            Value = token.Value<Boolean>();
            return true;

        }

        /// <summary>
        /// Whether the given text is a valid TSA HTTP endpoint path: starts with '/',
        /// at most 256 characters, and contains no whitespace, control characters or query string.
        /// </summary>
        public static Boolean IsValidTSAPath(String? Path)
        {
            if (String.IsNullOrEmpty(Path) || Path.Length > 256 || Path[0] != '/')
                return false;

            foreach (var c in Path)
                if (c <= ' ' || c == '\x7F' || c == '?' || c == '#')
                    return false;

            return true;
        }

        /// <summary>
        /// Whether the given text is a valid ASN.1 dotted-decimal OID.
        /// </summary>
        public static Boolean IsValidOid(String? Text)
        {
            if (String.IsNullOrWhiteSpace(Text) || Text.Length > 128)
                return false;

            try
            {
                _ = Asn1Writer.EncodeOidContent(Text.Trim());
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Normalize a TSA hash algorithm name ("sha256", "SHA-384", OID) to "SHA256", "SHA384" or "SHA512".
        /// </summary>
        public static Boolean TryNormalizeHashAlgorithm(String?                           Text,
                                                        [NotNullWhen(true)] out String?   Normalized)
        {
            Normalized = (Text?.Trim().ToUpperInvariant()) switch {
                "SHA256" or "SHA-256" or OIDMap.Sha256 => "SHA256",
                "SHA384" or "SHA-384" or OIDMap.Sha384 => "SHA384",
                "SHA512" or "SHA-512" or OIDMap.Sha512 => "SHA512",
                _                                      => null
            };
            return Normalized is not null;
        }

        private static Boolean TryReadString(JObject                           JSON,
                                             String                            Key,
                                             String                            Where,
                                             out String?                       Value,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Value = null;
            Error = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token.Type != JTokenType.String)
            {
                Error = $"\"{Key}\" of {Where} is text, not '{token}'.";
                return false;
            }

            Value = token.Value<String>()?.Trim();
            return true;

        }

        private static Boolean TryReadInt32(JObject                           JSON,
                                            String                            Key,
                                            String                            Where,
                                            out Int32?                        Value,
                                            [NotNullWhen(false)] out String?  Error)
        {

            Value = null;
            Error = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token.Type != JTokenType.Integer)
            {
                Error = $"\"{Key}\" of {Where} is a whole number, not '{token}'.";
                return false;
            }

            try
            {
                var raw = token.Value<Int64>();
                if (raw is < Int32.MinValue or > Int32.MaxValue)
                {
                    Error = $"\"{Key}\" of {Where} is out of range: '{token}'.";
                    return false;
                }
                Value = (Int32) raw;
                return true;
            }
            catch (Exception e)
            {
                Error = $"\"{Key}\" of {Where} is no whole number: {e.Message}";
                return false;
            }

        }

        private static Boolean TryReadDouble(JObject                           JSON,
                                             String                            Key,
                                             String                            Where,
                                             out Double?                       Value,
                                             [NotNullWhen(false)] out String?  Error)
        {

            Value = null;
            Error = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token.Type is not (JTokenType.Integer or JTokenType.Float))
            {
                Error = $"\"{Key}\" of {Where} is a number, not '{token}'.";
                return false;
            }

            try
            {
                var raw = token.Value<Double>();
                if (!Double.IsFinite(raw))
                {
                    Error = $"\"{Key}\" of {Where} is not a finite number.";
                    return false;
                }
                Value = raw;
                return true;
            }
            catch (Exception e)
            {
                Error = $"\"{Key}\" of {Where} is no number: {e.Message}";
                return false;
            }

        }

        private static Boolean TryReadNetworks(JObject                           JSON,
                                               String                            Key,
                                               out IReadOnlyList<IPNetwork>      Networks,
                                               [NotNullWhen(false)] out String?  Error)
        {

            var parsed = new List<IPNetwork>();
            Networks   = parsed;
            Error      = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenType.Null)
                return true;

            if (token is not JArray array)
            {
                Error = $"\"access\".\"{Key}\" of the \"{SectionName}\" section is a list of IP addresses or CIDR networks.";
                return false;
            }

            foreach (var entry in array)
            {

                if (entry.Type != JTokenType.String)
                {
                    Error = $"\"access\".\"{Key}\" of the \"{SectionName}\" section holds '{entry}', which is not a network string.";
                    return false;
                }

                var text = entry.Value<String>()?.Trim() ?? "";

                // IPv4-mapped IPv6 networks like "::ffff:10.0.0.0/104" are kept as
                // parsed by IPNetwork so NTPAccessList can refuse them explicitly;
                // a plain IPv4 or IPv6 address or canonical CIDR uses TryParseNetwork.
                if (text.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
                {
                    Error = $"\"access\".\"{Key}\" of the \"{SectionName}\" section names '{text}', which is IPv4 written as IPv6: write it as an IPv4 address or network.";
                    return false;
                }

                if (!WebConfiguration.TryParseNetwork(text, out var network))
                {
                    Error = $"\"access\".\"{Key}\" of the \"{SectionName}\" section names '{text}', which is neither an IP address nor a network such as 10.0.0.0/8 with no bits set past its prefix.";
                    return false;
                }

                if (!parsed.Contains(network))
                    parsed.Add(network);

            }

            return true;

        }

        private static Boolean TryParsePort(JObject                           JSON,
                                            String                            Key,
                                            String                            Where,
                                            out IPPort?                       Port,
                                            [NotNullWhen(false)] out String?  Error)
        {

            Port  = null;
            Error = null;

            if (JSON[Key] is not JToken token || token.Type == JTokenTokenNull)
                return true;

            if (token.Type != JTokenType.Integer)
            {
                Error = $"\"{Key}\" of {Where} is a port from 1 to 65535, not '{token}'.";
                return false;
            }

            try
            {
                var value = token.Value<Int64>();
                if (value is < 1 or > 65535)
                {
                    Error = $"\"{Key}\" of {Where} is a port from 1 to 65535, not '{token}'.";
                    return false;
                }
                Port = IPPort.Parse((Int32) value);
                return true;
            }
            catch (Exception e)
            {
                Error = $"\"{Key}\" of {Where} is a port from 1 to 65535: {e.Message}";
                return false;
            }

        }

        private const JTokenType JTokenTokenNull = JTokenType.Null;

        #endregion

    }

}
