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

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;
using org.GraphDefined.Vanaheimr.Urdr;
using org.GraphDefined.Vanaheimr.Urdr.Asn1;
using UrdrAlgorithmIdentifier = org.GraphDefined.Vanaheimr.Urdr.AlgorithmIdentifier;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using BCX509Certificate = Org.BouncyCastle.X509.X509Certificate;

#endregion

namespace cloud.charging.open.NTSServer.Tests
{

    /// <summary>
    /// Full TLS certificate chains and private key algorithms (ECDSA, RSA,
    /// Ed25519), atomic self-signed identity files, NTS-only mode, NTPv5,
    /// SSH-only NTS-KE, NTP over SSH, NTP over TLS (with and without mTLS),
    /// network access lists, and preservation of all 32 server metrics.
    /// </summary>
    public partial class NTSServerNodeTests
    {

        #region (private static) BouncyCastle PKI helpers

        private static (BCX509Certificate Certificate, AsymmetricKeyParameter PrivateKey, String PEM)
            MakeCA(String CommonName, (BCX509Certificate Certificate, AsymmetricKeyParameter PrivateKey)? Issuer = null)
        {

            var generator = new ECKeyPairGenerator();
            generator.Init(new KeyGenerationParameters(new SecureRandom(), 256));
            var keyPair   = generator.GenerateKeyPair();

            var subject   = new X509Name($"CN={CommonName}");
            var issuer    = Issuer?.Certificate.SubjectDN ?? subject;
            var signerKey = Issuer?.PrivateKey            ?? keyPair.Private;

            var certGen   = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(new BigInteger(128, new SecureRandom()).Abs().Add(BigInteger.One));
            certGen.SetIssuerDN(issuer);
            certGen.SetSubjectDN(subject);
            certGen.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
            certGen.SetNotAfter (DateTime.UtcNow.AddDays(30));
            certGen.SetPublicKey(keyPair.Public);
            certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
            certGen.AddExtension(X509Extensions.KeyUsage,         true, new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));

            var cert = certGen.Generate(new Asn1SignatureFactory("SHA256WITHECDSA", signerKey));

            return (cert, keyPair.Private, ToPEM(cert, keyPair.Private));

        }

        private static (BCX509Certificate Certificate, AsymmetricKeyParameter PrivateKey, String PEM)
            MakeLeaf(String                  CommonName,
                     BCX509Certificate       IssuerCertificate,
                     AsymmetricKeyParameter  IssuerKey,
                     String                  Algorithm  = "ECDSA",
                     Boolean                 ClientAuth = false)
        {

            AsymmetricCipherKeyPair keyPair;
            String signatureAlgorithm;

            switch (Algorithm)
            {

                case "RSA":
                {
                    var rsa = new RsaKeyPairGenerator();
                    rsa.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
                    keyPair            = rsa.GenerateKeyPair();
                    signatureAlgorithm = "SHA256WITHECDSA"; // issuer is ECDSA CA
                    break;
                }

                case "Ed25519":
                {
                    var ed = new Ed25519KeyPairGenerator();
                    ed.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
                    keyPair            = ed.GenerateKeyPair();
                    signatureAlgorithm = "SHA256WITHECDSA"; // issuer is ECDSA CA
                    break;
                }

                default:
                {
                    var ec = new ECKeyPairGenerator();
                    ec.Init(new KeyGenerationParameters(new SecureRandom(), 256));
                    keyPair            = ec.GenerateKeyPair();
                    signatureAlgorithm = "SHA256WITHECDSA";
                    break;
                }

            }

            var certGen = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(new BigInteger(128, new SecureRandom()).Abs().Add(BigInteger.One));
            certGen.SetIssuerDN(IssuerCertificate.SubjectDN);
            certGen.SetSubjectDN(new X509Name($"CN={CommonName}"));
            certGen.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
            certGen.SetNotAfter (DateTime.UtcNow.AddDays(10));
            certGen.SetPublicKey(keyPair.Public);
            certGen.AddExtension(X509Extensions.BasicConstraints, false, new BasicConstraints(false));
            certGen.AddExtension(X509Extensions.KeyUsage,         true,  new KeyUsage(KeyUsage.DigitalSignature));
            certGen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(ClientAuth ? KeyPurposeID.id_kp_clientAuth : KeyPurposeID.id_kp_serverAuth));
            certGen.AddExtension(X509Extensions.SubjectAlternativeName, false,
                                 new GeneralNames([
                                     new GeneralName(GeneralName.DnsName, CommonName),
                                     new GeneralName(GeneralName.IPAddress, "127.0.0.1")
                                 ]));

            var cert = certGen.Generate(new Asn1SignatureFactory(signatureAlgorithm, IssuerKey));

            return (cert, keyPair.Private, ToPEM(cert, keyPair.Private));

        }

        private static String ToPEM(params Object[] Objects)
        {

            using var writer = new StringWriter();
            var pemWriter    = new PemWriter(writer);

            foreach (var item in Objects)
                pemWriter.WriteObject(item);

            pemWriter.Writer.Flush();
            return writer.ToString();

        }

        #endregion


        #region TLSIdentity_SupportsIntermediateChain_AndMultipleKeyAlgorithms()

        [Test]
        public async Task TLSIdentity_SupportsIntermediateChain_AndMultipleKeyAlgorithms()
        {

            var tempDir = Path.Combine(Path.GetTempPath(), "NTSIdentityTests-" + Guid.NewGuid().ToString("N")[..10]);
            Directory.CreateDirectory(tempDir);
            directories.Add(tempDir);

            // 1. Atomic self-signed PEM creation leaves no .next file behind.
            var selfSignedPem = Path.Combine(tempDir, NTSKETLSIdentity.SelfSignedFileName);
            var selfSigned    = NTSKETLSIdentity.SelfSigned(tempDir, [ "time.lan" ], TimeProvider.System, out var madeNote);

            Assert.That(File.Exists(selfSignedPem),           Is.True);
            Assert.That(File.Exists(selfSignedPem + ".next"), Is.False);
            Assert.That(selfSigned.IsSelfSigned,              Is.True);
            Assert.That(madeNote,                             Is.Not.Null);

            if (!OperatingSystem.IsWindows())
                Assert.That(File.GetUnixFileMode(selfSignedPem), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));

            // 2. RSA-2048 and Ed25519 leaf identities with an intermediate CA chain.
            var root         = MakeCA("Test Root CA");
            var intermediate = MakeCA("Test Intermediate CA", (root.Certificate, root.PrivateKey));
            var rsaLeaf      = MakeLeaf("localhost", intermediate.Certificate, intermediate.PrivateKey, "RSA");
            var edLeaf       = MakeLeaf("localhost", intermediate.Certificate, intermediate.PrivateKey, "Ed25519");

            var rsaPemPath   = Path.Combine(tempDir, "rsa-chain.pem");
            File.WriteAllText(rsaPemPath, ToPEM(rsaLeaf.Certificate, intermediate.Certificate, rsaLeaf.PrivateKey));

            Assert.That(NTSKETLSIdentity.TryFromFile(rsaPemPath, "rsa test", out var rsaIdentity, out var rsaError), Is.True, rsaError);
            Assert.That(rsaIdentity!.Chain, Has.Count.EqualTo(1));
            Assert.That(rsaIdentity.Chain[0].SubjectDN.ToString(), Does.Contain("Test Intermediate CA"));

            var edPemPath    = Path.Combine(tempDir, "ed25519-chain.pem");
            File.WriteAllText(edPemPath, ToPEM(edLeaf.Certificate, intermediate.Certificate, edLeaf.PrivateKey));

            Assert.That(NTSKETLSIdentity.TryFromFile(edPemPath, "ed25519 test", out var edIdentity, out var edError), Is.True, edError);
            Assert.That(edIdentity!.Chain, Has.Count.EqualTo(1));

            // 3. End-to-end TLS 1.3 handshake where the server presents Leaf + Intermediate CA
            //    and the client trusts ONLY the Root CA.
            var ecLeaf       = MakeLeaf("localhost", intermediate.Certificate, intermediate.PrivateKey, "ECDSA");
            var chainPemBytes = Encoding.UTF8.GetBytes(ToPEM(ecLeaf.Certificate, intermediate.Certificate, ecLeaf.PrivateKey));

            var node = await Started(BeforeStart: created => {
                Assert.That(created.Certificates.Import(chainPemBytes,
                                                        CertificateKind.TLSServerIdentity,
                                                        Password:  null,
                                                        Label:     "chained",
                                                        Usages:    [ NTSServerNode.NTSKEListener ],
                                                        out var entry,
                                                        out var importError),
                            Is.True, importError);
                Assert.That(entry, Is.Not.Null);
            });

            // Trigger reload so ChooseIdentity picks up the imported store entry.
            await node.ChangeSettingsAsync(new JObject(new JProperty("rateLimit", true)), "tester");

            Assert.That(node.Host.Identity.IsSelfSigned, Is.False);
            Assert.That(node.Host.Identity.Chain,        Has.Count.EqualTo(1));
            Assert.That(node.StatusJSON()["ntsKE"]!["tls"]!["intermediates"]!.Value<Int32>(), Is.EqualTo(1));

            using var trustedRoot = X509CertificateLoader.LoadCertificate(root.Certificate.GetEncoded());

            var client = new NTSClient(
                             DomainName.Parse("localhost"),
                             NTSKE_Port:          node.Settings.NTSKEPort,
                             NTP_Port:            node.Settings.NTPPort,
                             IPVersionPreference: IPVersionPreference.IPv4Only,
                             Timeout:             TimeSpan.FromSeconds(10),
                             RemoteCertificateValidator: (_, leaf, presentedChain, _, _) => {

                                 if (leaf is null || presentedChain is null)
                                     return TLSValidationResult.Failed("No certificate presented.");

                                 using var verify = new X509Chain();
                                 verify.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                                 verify.ChainPolicy.TrustMode      = X509ChainTrustMode.CustomRootTrust;
                                 verify.ChainPolicy.CustomTrustStore.Add(trustedRoot);
                                 verify.ChainPolicy.ExtraStore.AddRange(presentedChain.ChainPolicy.ExtraStore);

                                 return verify.Build(leaf)
                                            ? TLSValidationResult.Success()
                                            : TLSValidationResult.Failed("Intermediate CA was missing from TLS handshake.");

                             }
                         );

            var keyExchange = await client.GetNTSKERecords();
            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage?.ToString());

        }

        #endregion

        #region PlainNTPDisabled_IgnoresPlainQueriesAndAnswersNTS()

        [Test]
        public async Task PlainNTPDisabled_IgnoresPlainQueriesAndAnswersNTS()
        {

            var node = await Started(new JObject(new JProperty("plainNTP", false)));

            // Send a raw 48-byte plain NTPv4 client query (0x23 ...): server must ignore it.
            using (var udp = new UdpClient())
            {
                var packet    = new Byte[48];
                packet[0]     = 0x23;
                await udp.SendAsync(packet, new IPEndPoint(System.Net.IPAddress.Loopback, node.Settings.NTPPort.ToInt32()));

                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(350));
                Assert.That(async () => await udp.ReceiveAsync(cts.Token), Throws.InstanceOf<OperationCanceledException>());
            }

            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPPlainRequestsIgnored >= 1), Is.True);

            // NTS-authenticated query still succeeds.
            var client      = ClientOf(node);
            var keyExchange = await client.GetNTSKERecords();
            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage?.ToString());

            var query       = await client.QueryTime(NTSKEResponse: keyExchange.Response, Timeout: TimeSpan.FromSeconds(5));
            Assert.That(query.Success, Is.True, query.ErrorMessage);

        }

        #endregion

        #region NTPv5Enabled_NegotiatesAndAnswersAuthenticatedNTPv5()

        [Test]
        public async Task NTPv5Enabled_NegotiatesAndAnswersAuthenticatedNTPv5()
        {

            var node   = await Started(new JObject(new JProperty("ntpv5", true)));

            var client = new NTSClient(
                             DomainName.Parse("localhost"),
                             NTSKE_Port:                  node.Settings.NTSKEPort,
                             NTP_Port:                    node.Settings.NTPPort,
                             RemoteCertificateValidator:  (_, certificate, _, _, _)
                                                              => certificate is not null &&
                                                                 Convert.ToHexString(SHA256.HashData(certificate.RawData)) == node.Host.Identity.Fingerprint
                                                                     ? TLSValidationResult.Success()
                                                                     : TLSValidationResult.Failed("fingerprint mismatch"),
                             IPVersionPreference:         IPVersionPreference.IPv4Only,
                             Timeout:                     TimeSpan.FromSeconds(10)
                         ) {
                             NTPv5 = NTPv5Support.Draft
                         };

            var keyExchange = await client.GetNTSKERecords();
            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage?.ToString());
            Assert.That(keyExchange.Response!.NextProtocols, Does.Contain(NTPv5Draft.NTSNextProtocolId));

            var query = await client.QueryNTPv5(Timeout:       TimeSpan.FromSeconds(5),
                                                NTSKEResponse: keyExchange.Response);

            Assert.That(query.Success, Is.True, query.ErrorMessage);
            Assert.That(node.Host.Metrics.NTPv5RequestsReceived,           Is.GreaterThanOrEqualTo(1));
            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPv5ResponsesSent              >= 1), Is.True);
            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPv5AuthenticatedResponsesSent >= 1), Is.True);

        }

        #endregion

        #region SSHOnlyNTSKE_ClosesTLSPortAndServesNTSKEAndNTPOverSSH()

        [Test]
        public async Task SSHOnlyNTSKE_ClosesTLSPortAndServesNTSKEAndNTPOverSSH()
        {

            var sshKey = SshHostKey.GenerateEd25519();
            var line   = SshPublicKey.FromHostKey(sshKey, "cs001").ToAuthorizedKeyLine();

            var node   = await Started(new JObject(
                             new JProperty("ntsKEOverTLS", false),
                             new JProperty("ssh", new JObject(
                                 new JProperty("enabled", true),
                                 new JProperty("ntp",     false),
                                 new JProperty("clients", new JArray(
                                     new JObject(
                                         new JProperty("name", "cs001"),
                                         new JProperty("keys", new JArray(line))
                                     )
                                 ))
                             ))
                         ));

            // 1. NTS-KE over TLS TCP port is not listening at all.
            var tlsKeyExchange = await ClientOf(node).GetNTSKERecords(Timeout: TimeSpan.FromSeconds(2));
            Assert.That(tlsKeyExchange.Success, Is.False);

            // 2. NTS-KE over SSH + UDP NTP+NTS works.
            await using var ssh = await ConnectOverSSH(node, "cs001", sshKey);
            var client          = ClientOf(node);
            var sshKeyExchange  = await client.GetNTSKERecordsOverSSH(ssh);

            Assert.That(sshKeyExchange.Success, Is.True, sshKeyExchange.ErrorMessage?.ToString());

            var udpQuery = await client.QueryTime(NTSKEResponse: sshKeyExchange.Response, Timeout: TimeSpan.FromSeconds(5));
            Assert.That(udpQuery.Success, Is.True, udpQuery.ErrorMessage);

            // 3. Switch NTP over SSH on via CLI ('ntsClients ntp on') and verify PutSSH rejects unknown JSON keys.
            var toggled = await AtTheConsole(node, "ntsClients ntp on");
            Assert.That(toggled,         Is.EqualTo(new[] { "NTP is served over SSH from now on." }));
            Assert.That(node.NTPOverSSH, Is.True);

            using var admin = new HttpClient();
            admin.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                            "Basic",
                                                            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{WWCPNode.DefaultAdminUser}:{node.GeneratedPassword}"))
                                                        );

            var badPut = await admin.PutAsync($"{node.APIURL}v1/ntsServer/ssh",
                                              new StringContent("""{ "unknownKey": true }""", Encoding.UTF8, "application/json"));
            Assert.That((Int32) badPut.StatusCode, Is.EqualTo(400));

            // 4. Query NTP directly over the SSH subsystem "ntp@open.charging.cloud" on a newly signed-in session.
            await using var sshWithNTP = await ConnectOverSSH(node, "cs001", sshKey);
            await using var channel    = await NTPOverSSHChannel.OpenAsync(sshWithNTP);
            var             sshQuery   = await client.QueryTimeOverSSH(channel, Timeout: TimeSpan.FromSeconds(5));

            Assert.That(sshQuery.Success, Is.True, sshQuery.ErrorMessage);
            Assert.That(node.Host.Metrics.NTPOverSSHChannelsOpened,   Is.GreaterThanOrEqualTo(1));
            Assert.That(node.Host.Metrics.NTPOverSSHRequestsReceived, Is.GreaterThanOrEqualTo(1));

        }

        #endregion

        #region NTPOverTLS_WorksWithoutAndWithMutualTLSClientRoots()

        [Test]
        public async Task NTPOverTLS_WorksWithoutAndWithMutualTLSClientRoots()
        {

            var tlsPort = TestPorts.Free();
            var node    = await Started(new JObject(
                              new JProperty("ntpOverTLS", new JObject(
                                  new JProperty("port",               tlsPort.ToUInt16()),
                                  new JProperty("clientCertificates", false)
                              ))
                          ));

            TLSValidationResult PinServer(Object                                                   Sender,
                                          System.Security.Cryptography.X509Certificates.X509Certificate2? Cert,
                                          X509Chain?                                               Chain,
                                          NTPOverTLS_TLSClient                                     Client,
                                          System.Net.Security.SslPolicyErrors                      Errors)
                => Cert is not null &&
                   Convert.ToHexString(SHA256.HashData(Cert.RawData)) == node.Host.Identity.Fingerprint
                       ? TLSValidationResult.Success()
                       : TLSValidationResult.Failed("server fingerprint mismatch");

            // 1. Without mTLS: query over TLS 1.3 succeeds.
            var plainClient = new NTPOverTLSClient(
                                  Host:                       "127.0.0.1",
                                  Port:                       tlsPort,
                                  RemoteCertificateValidator: PinServer,
                                  Timeout:                    TimeSpan.FromSeconds(5)
                              );

            var first = await plainClient.QueryTime();
            Assert.That(first.Success, Is.True, first.ErrorMessage);
            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPOverTLSResponsesSent == 1), Is.True);

            // 2. Enable clientCertificates (mTLS) and import a trusted ClientRoot CA.
            var trustedClientCA   = MakeCA("Trusted Client Root CA");
            var untrustedClientCA = MakeCA("Untrusted Client Root CA");
            var validClientLeaf   = MakeLeaf("evse-01", trustedClientCA.Certificate,   trustedClientCA.PrivateKey,   ClientAuth: true);
            var rogueClientLeaf   = MakeLeaf("evse-99", untrustedClientCA.Certificate, untrustedClientCA.PrivateKey, ClientAuth: true);

            Assert.That(node.Certificates.Import(Encoding.UTF8.GetBytes(ToPEM(trustedClientCA.Certificate)),
                                                 CertificateKind.ClientRoot,
                                                 Password: null,
                                                 Label:    "trusted-client-ca",
                                                 out _,
                                                 out var importError),
                        Is.True, importError);

            var change = await node.ChangeSettingsAsync(
                             new JObject(new JProperty("ntpOverTLS", new JObject(new JProperty("clientCertificates", true)))),
                             "tester"
                         );
            Assert.That(change.IsDone, Is.True, change.NotApplied ?? change.Refused ?? change.NotSaved);

            // Without a client certificate -> refused.
            var withoutCert = await plainClient.QueryTime();
            Assert.That(withoutCert.Success, Is.False);

            // With a client certificate from an untrusted CA -> refused.
            var rogueClient = new NTPOverTLSClient(
                                  Host:                       "127.0.0.1",
                                  Port:                       tlsPort,
                                  RemoteCertificateValidator: PinServer,
                                  ClientCertificate:          rogueClientLeaf.Certificate,
                                  ClientPrivateKey:           rogueClientLeaf.PrivateKey,
                                  Timeout:                    TimeSpan.FromSeconds(5)
                              );
            var withRogueCert = await rogueClient.QueryTime();
            Assert.That(withRogueCert.Success, Is.False);

            // With a client certificate chaining to the imported ClientRoot -> succeeds!
            var trustedClient = new NTPOverTLSClient(
                                    Host:                       "127.0.0.1",
                                    Port:                       tlsPort,
                                    RemoteCertificateValidator: PinServer,
                                    ClientCertificate:          validClientLeaf.Certificate,
                                    ClientPrivateKey:           validClientLeaf.PrivateKey,
                                    Timeout:                    TimeSpan.FromSeconds(5)
                                );
            var withValidCert = await trustedClient.QueryTime();
            Assert.That(withValidCert.Success, Is.True, withValidCert.ErrorMessage);
            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPOverTLSResponsesSent == 2), Is.True);

        }

        #endregion

        #region AccessList_DeniesAndAllowsLongestPrefix_AndMetricsExposeAll32Counters()

        [Test]
        public async Task AccessList_DeniesAndAllowsLongestPrefix_AndMetricsExposeAll32Counters()
        {

            var node = await Started(new JObject(
                           new JProperty("access", new JObject(
                               new JProperty("deny", new JArray("127.0.0.0/8"))
                           ))
                       ));

            Assert.That(node.Host.MetricsJSON().Properties().Count(), Is.EqualTo(38));

            // 127.0.0.1 is denied by 127.0.0.0/8 -> dropped and counted in NTPRequestsDenied.
            using (var udp = new UdpClient())
            {
                var packet    = new Byte[48];
                packet[0]     = 0x23;
                await udp.SendAsync(packet, new IPEndPoint(System.Net.IPAddress.Loopback, node.Settings.NTPPort.ToInt32()));

                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(350));
                Assert.That(async () => await udp.ReceiveAsync(cts.Token), Throws.InstanceOf<OperationCanceledException>());
            }

            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPRequestsDenied >= 1), Is.True);

            // Reconfigure with narrower allow 127.0.0.1/32 over deny 127.0.0.0/8 -> allowed,
            // and the earlier NTPRequestsDenied count is preserved across server recreation!
            var change = await node.ChangeSettingsAsync(
                             new JObject(new JProperty("access", new JObject(
                                 new JProperty("allow", new JArray("127.0.0.1/32")),
                                 new JProperty("deny",  new JArray("127.0.0.0/8"))
                             ))),
                             "tester"
                         );
            Assert.That(change.IsDone, Is.True, change.NotApplied ?? change.Refused ?? change.NotSaved);

            var client      = ClientOf(node);
            var keyExchange = await client.GetNTSKERecords();
            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage?.ToString());

            var query       = await client.QueryTime(NTSKEResponse: keyExchange.Response, Timeout: TimeSpan.FromSeconds(5));
            Assert.That(query.Success, Is.True, query.ErrorMessage);

            Assert.That(await WithinASecond(() => node.Host.Metrics.NTPResponsesSent >= 1), Is.True);

            var metricsJson = node.Host.MetricsJSON();
            Assert.That(metricsJson["ntpRequestsDenied"]!.Value<Int64>(), Is.GreaterThanOrEqualTo(1));
            Assert.That(metricsJson["ntpResponsesSent"]!. Value<Int64>(), Is.GreaterThanOrEqualTo(1));

        }

        #endregion

        #region DirectPEMFiles_ServeChainReloadOnSIGHUPAndWatcher_KeepPreviousOnHalfRenewal_AndRefuseHTTPPathChanges()

        [Test]
        public async Task DirectPEMFiles_ServeChainReloadOnSIGHUPAndWatcher_KeepPreviousOnHalfRenewal_AndRefuseHTTPPathChanges()
        {

            var directory = Path.Combine(Path.GetTempPath(), "NTSPems-" + Guid.NewGuid().ToString("N")[..10]);
            var certsDir  = Path.Combine(directory, "certs");
            Directory.CreateDirectory(certsDir);
            directories.Add(directory);

            var root         = MakeCA("PEM Root CA");
            var intermediate = MakeCA("PEM Intermediate CA 1", (root.Certificate, root.PrivateKey));
            var leaf1        = MakeLeaf("localhost", intermediate.Certificate, intermediate.PrivateKey, "ECDSA");

            var fullchainPath = Path.Combine(certsDir, "fullchain.pem");
            var privkeyPath   = Path.Combine(certsDir, "privkey.pem");

            File.WriteAllText(fullchainPath, ToPEM(leaf1.Certificate, intermediate.Certificate));
            File.WriteAllText(privkeyPath,   ToPEM(leaf1.PrivateKey));

            // Configure relative paths beside configuration.json + fast 120 ms watcher for test responsiveness.
            var configFile = Path.Combine(directory, "configuration.json");
            var section    = new JObject(
                                 new JProperty("listen",    "127.0.0.1"),
                                 new JProperty("ntsKEPort", TestPorts.Free().ToUInt16()),
                                 new JProperty("ntpPort",   UDPPorts.Free().ToUInt16()),
                                 new JProperty("hostname",  "localhost"),
                                 new JProperty("ssh",       new JObject(
                                     new JProperty("port", TestPorts.Free().ToUInt16())
                                 )),
                                 new JProperty("tls",       new JObject(
                                     new JProperty("fullchain",  "certs/fullchain.pem"),
                                     new JProperty("privateKey", "certs/privkey.pem")
                                 ))
                             );
            File.WriteAllText(configFile, new JObject(new JProperty(TimeServerSettings.SectionName, section)).ToString());

            var node = new NTSServerNode(
                           HTTPPort:              TestPorts.Free(),
                           AccountsPath:          Path.Combine(directory, "accounts"),
                           ConfigFile:            new cloud.charging.open.protocols.WWCP.Node.Configuration.WWCPConfigFile(configFile),
                           CertificatesPath:      Path.Combine(directory, "certificates"),
                           LogToConsole:          false,
                           BridgeDebugLog:        false,
                           SSH:                   new cloud.charging.open.protocols.WWCP.Node.SecureShell.SSHSettings(Enabled: false),
                           TLSFileCheckInterval:  TimeSpan.FromMilliseconds(120)
                       );
            nodes.Add(node);
            await node.Start();

            using var dotNetLeaf1 = X509CertificateLoader.LoadCertificate(leaf1.Certificate.GetEncoded());
            var fingerprint1      = Convert.ToHexString(SHA256.HashData(dotNetLeaf1.RawData));

            Assert.That(node.Host.Identity.Fingerprint,  Is.EqualTo(fingerprint1));
            Assert.That(node.Host.Identity.IsSelfSigned, Is.False);
            Assert.That(node.Host.Identity.Chain,        Has.Count.EqualTo(1));
            Assert.That(node.Host.Generations,           Is.EqualTo(1));
            Assert.That(node.LastTLSError,               Is.Null);

            // The first handshake of a process pays for all the code that runs for the first
            // time, and on a busy machine that alone may take longer than the timeout. This one
            // pays, whatever comes of it, so that those below are about the certificates.
            await ClientOf(node).GetNTSKERecords();

            // 1. Verify live TLS 1.3 handshake validates leaf1 + intermediate against root CA alone.
            using var trustedRoot = X509CertificateLoader.LoadCertificate(root.Certificate.GetEncoded());

            async Task<String> HandshakeLeafFingerprintAsync()
            {

                String? seen = null;

                var client = new NTSClient(
                                 DomainName.Parse("localhost"),
                                 NTSKE_Port:          node.Settings.NTSKEPort,
                                 NTP_Port:            node.Settings.NTPPort,
                                 IPVersionPreference: IPVersionPreference.IPv4Only,
                                 Timeout:             TimeSpan.FromSeconds(10),
                                 RemoteCertificateValidator: (_, leaf, presentedChain, _, _) => {

                                     if (leaf is null || presentedChain is null)
                                         return TLSValidationResult.Failed("No certificate presented.");

                                     seen = Convert.ToHexString(SHA256.HashData(leaf.RawData));

                                     using var verify = new X509Chain();
                                     verify.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                                     verify.ChainPolicy.TrustMode      = X509ChainTrustMode.CustomRootTrust;
                                     verify.ChainPolicy.CustomTrustStore.Add(trustedRoot);
                                     verify.ChainPolicy.ExtraStore.AddRange(presentedChain.ChainPolicy.ExtraStore);

                                     return verify.Build(leaf)
                                                ? TLSValidationResult.Success()
                                                : TLSValidationResult.Failed("Chain did not verify against PEM Root CA.");

                                 }
                             );

                var ke = await client.GetNTSKERecords();
                Assert.That(ke.Success, Is.True, ke.ErrorMessage?.ToString());
                return seen!;

            }

            Assert.That(await HandshakeLeafFingerprintAsync(), Is.EqualTo(fingerprint1));

            // 2. Half-renewal: replace fullchain.pem with leaf2, leaving privkey.pem on leaf1's key.
            //    Reload() (SIGHUP) must record the mismatch problem while keeping leaf1 live!
            var intermediate2 = MakeCA("PEM Intermediate CA 2", (root.Certificate, root.PrivateKey));
            var leaf2         = MakeLeaf("localhost", intermediate2.Certificate, intermediate2.PrivateKey, "Ed25519");
            using var dotNetLeaf2 = X509CertificateLoader.LoadCertificate(leaf2.Certificate.GetEncoded());
            var fingerprint2      = Convert.ToHexString(SHA256.HashData(dotNetLeaf2.RawData));

            File.WriteAllText(fullchainPath, ToPEM(leaf2.Certificate, intermediate2.Certificate));

            await node.Reload();

            Assert.That(node.LastTLSError,              Does.Contain("does not match"));
            Assert.That(node.StatusJSON()["ntsKE"]!["tls"]!["problem"]!.Value<String>(), Does.Contain("does not match"));
            Assert.That(node.Host.Identity.Fingerprint, Is.EqualTo(fingerprint1));
            Assert.That(await HandshakeLeafFingerprintAsync(), Is.EqualTo(fingerprint1));

            // 3. Complete the renewal by writing leaf2's Ed25519 privkey.pem:
            //    the background content-hash watcher adopts leaf2 + intermediate2 automatically without recreating the server!
            File.WriteAllText(privkeyPath, ToPEM(leaf2.PrivateKey));

            Assert.That(await WithinASecond(() => node.Host.Identity.Fingerprint == fingerprint2), Is.True);
            Assert.That(node.LastTLSError,     Is.Null);
            Assert.That(node.StatusJSON()["ntsKE"]!["tls"]!["problem"]!.Type, Is.EqualTo(JTokenType.Null));
            Assert.That(node.Host.Generations, Is.EqualTo(1), "TLS identity renewal must swap in place without recreating NornNTSServer");
            Assert.That(await HandshakeLeafFingerprintAsync(), Is.EqualTo(fingerprint2));

            // 4. Explicit SIGHUP reload ('node.Reload()') swaps to leaf3 (RSA-2048) immediately.
            var leaf3 = MakeLeaf("localhost", intermediate2.Certificate, intermediate2.PrivateKey, "RSA");
            using var dotNetLeaf3 = X509CertificateLoader.LoadCertificate(leaf3.Certificate.GetEncoded());
            var fingerprint3      = Convert.ToHexString(SHA256.HashData(dotNetLeaf3.RawData));

            File.WriteAllText(fullchainPath, ToPEM(leaf3.Certificate, intermediate2.Certificate));
            File.WriteAllText(privkeyPath,   ToPEM(leaf3.PrivateKey));

            await node.Reload();

            Assert.That(node.Host.Identity.Fingerprint,        Is.EqualTo(fingerprint3));
            Assert.That(await HandshakeLeafFingerprintAsync(), Is.EqualTo(fingerprint3));
            Assert.That(node.Host.Generations,                 Is.EqualTo(1));

            // 5. Security: changing "tls" file paths over HTTP / ChangeSettingsAsync is refused,
            //    while echoing the current "tls" unchanged alongside a normal setting change is allowed.
            var hijack = await node.ChangeSettingsAsync(
                             JObject.Parse("""{ "tls": { "fullchain": "/etc/other.pem", "privateKey": null } }"""),
                             "attacker"
                         );
            Assert.That(hijack.IsDone,  Is.False);
            Assert.That(hijack.Refused, Does.Contain("--ntske-cert"));

            var echoed        = node.Settings.ToJSON();
            echoed.Remove("ssh");
            echoed["plainNTP"] = false;

            var allowed = await node.ChangeSettingsAsync(echoed, "admin");
            Assert.That(allowed.IsDone,         Is.True, allowed.Refused ?? allowed.NotApplied ?? allowed.NotSaved);
            Assert.That(node.Settings.PlainNTP, Is.False);

        }

        #endregion

        #region PEMFiles_AreReadWithoutLockingOutTheProgramThatRenewsThem(HowHeld)

        /// <summary>
        /// Windows checks the sharing of a file in both directions: a file another
        /// program has open for writing or for deleting can only be read by one who
        /// allows just that - and only such a reader does not turn away a program
        /// that renews the certificate in the same moment. Linux locks nobody out,
        /// so there this holds anyway.
        /// </summary>
        [TestCase("writing")]
        [TestCase("deleting")]
        public async Task PEMFiles_AreReadWithoutLockingOutTheProgramThatRenewsThem(String HowHeld)
        {

            var directory = Path.Combine(Path.GetTempPath(), "NTSPems-" + Guid.NewGuid().ToString("N")[..10]);
            Directory.CreateDirectory(directory);
            directories.Add(directory);

            var root          = MakeCA("PEM Root CA");
            var leaf1         = MakeLeaf("localhost", root.Certificate, root.PrivateKey, "ECDSA");
            var leaf2         = MakeLeaf("localhost", root.Certificate, root.PrivateKey, "Ed25519");
            var fingerprint2  = Convert.ToHexString(SHA256.HashData(leaf2.Certificate.GetEncoded()));

            var fullchainPath = Path.Combine(directory, "fullchain.pem");
            var privkeyPath   = Path.Combine(directory, "privkey.pem");
            var combinedPath  = Path.Combine(directory, "combined.pem");

            File.WriteAllText(fullchainPath, ToPEM(leaf1.Certificate));
            File.WriteAllText(privkeyPath,   ToPEM(leaf1.PrivateKey));
            File.WriteAllText(combinedPath,  ToPEM(leaf2.Certificate) + ToPEM(leaf2.PrivateKey));

            FileStream HeldByAnotherProgram(String FilePath)

                => HowHeld == "writing"
                       ? new (FilePath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete)
                       : new (FilePath, FileMode.Open, FileAccess.Read,  FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.DeleteOnClose);

            var configFile = Path.Combine(directory, "configuration.json");
            File.WriteAllText(
                configFile,
                new JObject(
                    new JProperty(TimeServerSettings.SectionName, new JObject(
                        new JProperty("listen",    "127.0.0.1"),
                        new JProperty("ntsKEPort", TestPorts.Free().ToUInt16()),
                        new JProperty("ntpPort",   UDPPorts.Free().ToUInt16()),
                        new JProperty("hostname",  "localhost"),
                        new JProperty("ssh",       new JObject(
                            new JProperty("port", TestPorts.Free().ToUInt16())
                        )),
                        new JProperty("tls",       new JObject(
                            new JProperty("fullchain",  "fullchain.pem"),
                            new JProperty("privateKey", "privkey.pem")
                        ))
                    ))
                ).ToString()
            );

            // The watcher is kept out of this: only Reload() reads the files.
            var node = new NTSServerNode(
                           HTTPPort:              TestPorts.Free(),
                           AccountsPath:          Path.Combine(directory, "accounts"),
                           ConfigFile:            new cloud.charging.open.protocols.WWCP.Node.Configuration.WWCPConfigFile(configFile),
                           CertificatesPath:      Path.Combine(directory, "certificates"),
                           LogToConsole:          false,
                           BridgeDebugLog:        false,
                           SSH:                   new cloud.charging.open.protocols.WWCP.Node.SecureShell.SSHSettings(Enabled: false),
                           TLSFileCheckInterval:  TimeSpan.FromHours(1)
                       );
            nodes.Add(node);
            await node.Start();

            File.WriteAllText(fullchainPath, ToPEM(leaf2.Certificate));
            File.WriteAllText(privkeyPath,   ToPEM(leaf2.PrivateKey));

            using (HeldByAnotherProgram(fullchainPath))
            using (HeldByAnotherProgram(privkeyPath))
            using (HeldByAnotherProgram(combinedPath))
            {

                await node.Reload();

                Assert.Multiple(() => {

                    Assert.That(node.LastTLSError,              Is.Null);
                    Assert.That(node.Host.Identity.Fingerprint, Is.EqualTo(fingerprint2));

                    Assert.That(NTSKETLSIdentity.TryFromFiles(fullchainPath, privkeyPath, out _, out var filesError), Is.True, filesError);
                    Assert.That(NTSKETLSIdentity.TryFromFile (combinedPath,  "combined",  out _, out var fileError),  Is.True, fileError);

                });

            }

        }

        #endregion

        #region DedicatedNTSSSHListener_RunsWithoutAdminSSH_RefusesShell_EnforcesAccessList_AndRebindsPort()

        [Test]
        public async Task DedicatedNTSSSHListener_RunsWithoutAdminSSH_RefusesShell_EnforcesAccessList_AndRebindsPort()
        {

            var clientKey = SshHostKey.GenerateEd25519();
            var rootKey   = SshHostKey.GenerateEd25519();
            var clientLine = SshPublicKey.FromHostKey(clientKey, "cs001").ToAuthorizedKeyLine();

            // Admin SSH is completely OFF; the dedicated time-service SSH listener runs independently!
            var node = await Started(
                           new JObject(
                               new JProperty("ssh", new JObject(
                                   new JProperty("enabled", true),
                                   new JProperty("ntp",     true),
                                   new JProperty("clients", new JArray(
                                       new JObject(
                                           new JProperty("name", "cs001"),
                                           new JProperty("keys", new JArray(clientLine))
                                       )
                                   ))
                               ))
                           ),
                           SSH: new cloud.charging.open.protocols.WWCP.Node.SecureShell.SSHSettings(Enabled: false)
                       );

            // Not by its SSHPort: that is the web interface's plus 20000 also while SSH is off, and null
            // only where the sum is no port - which it was wherever the web interface got one above 45535.
            Assert.That(node.SSHEnabled,               Is.False, "admin SSH should be off");
            Assert.That(node.SSHURL,                   Is.Null,  "admin SSH should be off");
            Assert.That(node.Host.IsServingNTSSSH,     Is.True);
            Assert.That(node.NTSSSHPort.ToUInt16(),    Is.GreaterThan(0));
            Assert.That(node.NTSSSHHostKey,            Does.StartWith("ssh-ed25519 SHA256:"));
            Assert.That(File.Exists(Path.Combine(node.Directory, SecureShell.NTSSSHServer.HostKeyFileName)), Is.True);

            // 1. NTS client gets NTS-KE and NTP over SSH on the dedicated listener.
            await using (var ssh = await ConnectOverSSH(node, "cs001", clientKey))
            {
                var client = ClientOf(node);
                var ke     = await client.GetNTSKERecordsOverSSH(ssh);
                Assert.That(ke.Success, Is.True, ke.ErrorMessage?.ToString());

                await using var channel = await NTPOverSSHChannel.OpenAsync(ssh);
                var query = await client.QueryTimeOverSSH(channel, Timeout: TimeSpan.FromSeconds(5));
                Assert.That(query.Success, Is.True, query.ErrorMessage);
            }

            // 2. Even an admin account ('root' with ntske:run) is strictly confined on the dedicated listener:
            //    NTS-KE works, but interactive shell / exec are refused.
            var added = await node.AuthorizeSSHKey(WWCPNode.DefaultAdminUser, SshPublicKey.FromHostKey(rootKey).ToAuthorizedKeyLine());
            Assert.That(added.IsAdded, Is.True, added.Reason);

            await using (var rootSsh = await ConnectOverSSH(node, WWCPNode.DefaultAdminUser.ToString(), rootKey))
            {
                var ke = await ClientOf(node).GetNTSKERecordsOverSSH(rootSsh);
                Assert.That(ke.Success, Is.True, ke.ErrorMessage?.ToString());

                Assert.That(async () => await rootSsh.OpenShell(), Throws.Exception, "dedicated NTS-SSH listener must never grant a shell");
                Assert.That(async () => await rootSsh.Execute("timeServer"), Throws.Exception, "dedicated NTS-SSH listener must never grant exec");
                Assert.That(async () => await rootSsh.OpenSFTPClient(), Throws.Exception, "dedicated NTS-SSH listener must never grant SFTP");
            }

            // 3. ntsServer.access deny blocks new connections on the dedicated NTS-SSH listener.
            var denied = await node.ChangeSettingsAsync(
                             new JObject(new JProperty("access", new JObject(new JProperty("deny", new JArray("127.0.0.0/8"))))),
                             "tester"
                         );
            Assert.That(denied.IsDone, Is.True, denied.Refused ?? denied.NotApplied ?? denied.NotSaved);
            Assert.That(async () => await ConnectOverSSH(node, "cs001", clientKey), Throws.Exception);

            var allowed = await node.ChangeSettingsAsync(
                              new JObject(new JProperty("access", JValue.CreateNull())),
                              "tester"
                          );
            Assert.That(allowed.IsDone, Is.True, allowed.Refused ?? allowed.NotApplied ?? allowed.NotSaved);

            // 4. Live port change via PUT /api/v1/ntsServer/ssh moves the dedicated listener;
            //    an occupied port returns 409 Conflict and keeps the running listener intact.
            using var admin = new HttpClient();
            admin.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                            "Basic",
                                                            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{WWCPNode.DefaultAdminUser}:{node.GeneratedPassword}"))
                                                        );

            var newPort  = TestPorts.Free();
            var moved    = await admin.PutAsync($"{node.APIURL}v1/ntsServer/ssh",
                                                new StringContent($$"""{ "port": {{newPort}} }""", Encoding.UTF8, "application/json"));
            var movedDoc = JObject.Parse(await moved.Content.ReadAsStringAsync());

            Assert.That((Int32) moved.StatusCode,          Is.EqualTo(200), movedDoc.ToString());
            Assert.That(movedDoc["port"]!.Value<Int32>(),  Is.EqualTo(newPort.ToInt32()));
            Assert.That(node.NTSSSHPort,                   Is.EqualTo(newPort));

            await using (var sshMoved = await ConnectOverSSH(node, "cs001", clientKey))
            {
                var ke = await ClientOf(node).GetNTSKERecordsOverSSH(sshMoved);
                Assert.That(ke.Success, Is.True, ke.ErrorMessage?.ToString());
            }

            using var occupied = new TcpListener(System.Net.IPAddress.Loopback, 0);
            occupied.Start();
            var occupiedPort = ((IPEndPoint) occupied.LocalEndpoint).Port;

            var conflict = await admin.PutAsync($"{node.APIURL}v1/ntsServer/ssh",
                                                new StringContent($$"""{ "port": {{occupiedPort}} }""", Encoding.UTF8, "application/json"));
            Assert.That((Int32) conflict.StatusCode, Is.EqualTo(409));
            Assert.That(node.NTSSSHPort,             Is.EqualTo(newPort));

        }

        #endregion

        #region CoLocatedTSA_ServesRFC3161OverHTTPAndHTTPSAndRespectsAccessList()

        [Test]
        [CancelAfter(30000)]
        public async Task CoLocatedTSA_ServesRFC3161OverHTTPAndHTTPSAndRespectsAccessList(CancellationToken CancellationToken)
        {

            var tsaPort = TestPorts.Free();

            var node    = await Started(
                              new JObject(
                                  new JProperty("tsa", new JObject(
                                      new JProperty("port",             tsaPort.ToUInt16()),
                                      new JProperty("path",             "/tsa"),
                                      new JProperty("ordering",         true),
                                      new JProperty("policy",           "1.3.6.1.4.1.99999.7.1"),
                                      new JProperty("acceptedPolicies", new JArray("1.3.6.1.4.1.99999.7.2"))
                                  ))
                              )
                          );

            Assert.Multiple(() => {
                Assert.That(node.Host.IsServingTSA,     Is.True);
                Assert.That(node.Host.TSAIdentity,      Is.Not.Null);
                Assert.That(node.StatusJSON()["tsa"]?["served"]?.Value<Boolean>(), Is.True);
                Assert.That(node.StatusJSON()["tsa"]?["certificate"]?["pem"]?.Value<String>(), Does.Contain("BEGIN CERTIFICATE"));
                Assert.That(node.ConfigurationJSON()["ntsServer"]?["settings"]?["tsa"]?["port"]?.Value<Int32>(), Is.EqualTo(tsaPort.ToInt32()));
            });

            // 1. Query over HTTP with SHA-256 and SHA-384, verifying against the node's TSA signing cert.
            using (var client = new TSAClient(
                                    $"http://127.0.0.1:{tsaPort}/tsa",
                                    node.Host.TSAIdentity!.Certificate,
                                    DNSClient: null))
            {
                var payload = "nts-server-tsa-test"u8.ToArray();
                var r1 = await client.GetTimestamp(payload, UrdrAlgorithmIdentifier.Sha256, CancellationToken: CancellationToken);
                var r2 = await client.GetTimestamp(payload, UrdrAlgorithmIdentifier.Sha384, Policy: "1.3.6.1.4.1.99999.7.2", CancellationToken: CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(r1.TstInfo.Policy,    Is.EqualTo("1.3.6.1.4.1.99999.7.1"));
                    Assert.That(r2.TstInfo.Policy,    Is.EqualTo("1.3.6.1.4.1.99999.7.2"));
                    Assert.That(r1.TstInfo.Ordering,  Is.True);
                    Assert.That(r2.TstInfo.GenTime,   Is.GreaterThan(r1.TstInfo.GenTime));
                    Assert.That(node.Host.TSATokensGranted, Is.EqualTo(2));
                });
            }

            // 2. Access list denies 127.0.0.0/8 on the TSA endpoint as well.
            var denied = await node.ChangeSettingsAsync(
                             new JObject(new JProperty("access", new JObject(new JProperty("deny", new JArray("127.0.0.0/8"))))),
                             "tester"
                         );
            Assert.That(denied.IsDone, Is.True, denied.Refused ?? denied.NotApplied ?? denied.NotSaved);

            using (var client = new TSAClient(
                                    $"http://127.0.0.1:{tsaPort}/tsa",
                                    node.Host.TSAIdentity!.Certificate,
                                    DNSClient: null))
            {
                await Assert.ThatAsync(
                    async () => await client.GetTimestamp([1, 2, 3], CancellationToken: CancellationToken),
                    Throws.InstanceOf<HttpRequestException>());
                Assert.That(node.Host.TSARequestsDenied, Is.GreaterThanOrEqualTo(1));
            }

            // 3. Re-allow access and switch TSA to HTTPS (TLS) live.
            var tlsEnabled = await node.ChangeSettingsAsync(
                                 new JObject(
                                     new JProperty("access", JValue.CreateNull()),
                                     new JProperty("tsa",    new JObject(new JProperty("tls", true)))
                                 ),
                                 "tester"
                             );
            Assert.That(tlsEnabled.IsDone, Is.True, tlsEnabled.Refused ?? tlsEnabled.NotApplied ?? tlsEnabled.NotSaved);

            using (var httpsClient = new TSAClient(
                                         $"https://localhost:{tsaPort}/tsa",
                                         node.Host.TSAIdentity!.Certificate,
                                         DNSClient:                  null,
                                         RemoteCertificateValidator: (_, _, _, _, _) => TLSValidationResult.Success()))
            {
                var r3 = await httpsClient.GetTimestamp("https-tsa"u8.ToArray(), UrdrAlgorithmIdentifier.Sha512, CancellationToken: CancellationToken);
                Assert.That(r3.TstInfo.MessageImprint.HashAlgorithm.Algorithm, Is.EqualTo(OIDMap.Sha512));
                Assert.That(node.Host.TSATokensGranted, Is.EqualTo(3));
            }

            // 4. Turning TSA off via port=null stops the TSA listener cleanly.
            var turnedOff = await node.ChangeSettingsAsync(
                                new JObject(new JProperty("tsa", new JObject(new JProperty("port", JValue.CreateNull())))),
                                "tester"
                            );
            Assert.That(turnedOff.IsDone, Is.True, turnedOff.Refused ?? turnedOff.NotApplied ?? turnedOff.NotSaved);
            Assert.That(node.Host.IsServingTSA, Is.False);

        }

        #endregion

        #region CoLocatedTSA_CertificateDownload_CAChainImport_Persistence_AndSelfSignedRotation()

        [Test]
        [CancelAfter(30000)]
        public async Task CoLocatedTSA_CertificateDownload_CAChainImport_Persistence_AndSelfSignedRotation(CancellationToken CancellationToken)
        {

            var tsaPort = TestPorts.Free();
            var node    = await Started(
                              new JObject(
                                  new JProperty("tsa", new JObject(
                                      new JProperty("port", tsaPort.ToUInt16()),
                                      new JProperty("path", "/tsa")
                                  ))
                              )
                          );

            var initialFingerprint = node.Host.TSAIdentity!.Fingerprint;
            Assert.That(node.StatusJSON()["tsa"]?["certificateUrl"]?.Value<String>(), Does.EndWith($":{tsaPort}/tsa/certificate.pem"));

            using var anon  = new HttpClient();
            using var admin = new HttpClient();
            admin.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                            "Basic",
                                                            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{WWCPNode.DefaultAdminUser}:{node.GeneratedPassword}"))
                                                        );

            // 1. Trust anchor download works directly at <tsaPath>/certificate.pem and via authenticated API.
            var directPemResp = await anon.GetAsync($"http://127.0.0.1:{tsaPort}/tsa/certificate.pem", CancellationToken);
            var directPem     = await directPemResp.Content.ReadAsStringAsync(CancellationToken);
            Assert.Multiple(() => {
                Assert.That((Int32) directPemResp.StatusCode, Is.EqualTo(200));
                Assert.That(directPemResp.Content.Headers.ContentType?.MediaType, Is.EqualTo("application/x-pem-file"));
                Assert.That(directPem, Is.EqualTo(node.Host.TSAIdentity!.CertificatePEM));
            });

            var unauthApiPem = await anon.GetAsync($"{node.APIURL}v1/ntsServer/tsa/certificate.pem", CancellationToken);
            Assert.That((Int32) unauthApiPem.StatusCode, Is.EqualTo(401));

            var apiPemResp = await admin.GetAsync($"{node.APIURL}v1/ntsServer/tsa/certificate.pem", CancellationToken);
            var apiPem     = await apiPemResp.Content.ReadAsStringAsync(CancellationToken);
            Assert.Multiple(() => {
                Assert.That((Int32) apiPemResp.StatusCode, Is.EqualTo(200));
                Assert.That(apiPemResp.Content.Headers.ContentType?.MediaType, Is.EqualTo("application/x-pem-file"));
                Assert.That(apiPem, Is.EqualTo(directPem));
            });

            // 2. Build a 3-tier CA chain (Root CA -> Intermediate CA -> TSA Leaf with critical id-kp-timeStamping EKU).
            var now = DateTimeOffset.UtcNow;

            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootReq = new CertificateRequest("CN=Test CPO Root CA, O=OpenChargingCloud", rootKey, HashAlgorithmName.SHA256);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
            using var rootCert = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddYears(10));

            using var interKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var interReq = new CertificateRequest("CN=Test CPO TSA Intermediate CA, O=OpenChargingCloud", interKey, HashAlgorithmName.SHA256);
            interReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            interReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            interReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(interReq.PublicKey, false));
            using var interCert = interReq.Create(rootCert, now.AddDays(-1), now.AddYears(5), [ 1, 2, 3, 4 ]);
            using var interCertWithKey = interCert.CopyWithPrivateKey(interKey);

            // 2a. Certificate WITHOUT critical id-kp-timeStamping EKU must be rejected (400 Bad Request).
            using var badLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var badReq = new CertificateRequest("CN=Not A TSA, O=OpenChargingCloud", badLeafKey, HashAlgorithmName.SHA256);
            badReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            badReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], critical: false));
            using var badLeafCert = badReq.Create(interCertWithKey, now.AddHours(-1), now.AddYears(1), [ 9, 9, 1 ]);

            var badUpload = await admin.PutAsync(
                                $"{node.APIURL}v1/ntsServer/tsa/certificate",
                                new StringContent(
                                    new JObject(
                                        new JProperty("pem",        PemEncoding.WriteString("CERTIFICATE", badLeafCert.RawData)),
                                        new JProperty("privateKey", PemEncoding.WriteString("PRIVATE KEY", badLeafKey.ExportPkcs8PrivateKey()))
                                    ).ToString(),
                                    Encoding.UTF8,
                                    "application/json"),
                                CancellationToken);
            Assert.That((Int32) badUpload.StatusCode, Is.EqualTo(400));
            Assert.That(await badUpload.Content.ReadAsStringAsync(CancellationToken), Does.Contain("critical"));
            Assert.That(node.Host.TSAIdentity!.Fingerprint, Is.EqualTo(initialFingerprint));

            // 2b. Valid ECDSA TSA leaf + intermediate chain, first tested with mismatched private key -> 400.
            using var tsaLeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var tsaReq = new CertificateRequest("CN=CPO Legal TSA 1, O=OpenChargingCloud", tsaLeafKey, HashAlgorithmName.SHA256);
            tsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            tsaReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
            tsaReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(OIDMap.EkuTimeStamping) ], critical: true));
            tsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(tsaReq.PublicKey, false));
            using var tsaLeafCert = tsaReq.Create(interCertWithKey, now.AddHours(-1), now.AddYears(2), [ 10, 20, 30 ]);
            var expectedEcFingerprint = Convert.ToHexString(SHA256.HashData(tsaLeafCert.RawData));

            var chainPem = PemEncoding.WriteString("CERTIFICATE", tsaLeafCert.RawData) + "\n" +
                           PemEncoding.WriteString("CERTIFICATE", interCert.RawData)   + "\n";

            var wrongKeyUpload = await admin.PutAsync(
                                     $"{node.APIURL}v1/ntsServer/tsa/certificate",
                                     new StringContent(
                                         new JObject(
                                             new JProperty("pem",        chainPem),
                                             new JProperty("privateKey", PemEncoding.WriteString("PRIVATE KEY", badLeafKey.ExportPkcs8PrivateKey()))
                                         ).ToString(),
                                         Encoding.UTF8,
                                         "application/json"),
                                     CancellationToken);
            Assert.That((Int32) wrongKeyUpload.StatusCode, Is.EqualTo(400));
            Assert.That(await wrongKeyUpload.Content.ReadAsStringAsync(CancellationToken), Does.Contain("does not match"));

            // 3. Install valid PEM chain + key live (must NOT recreate NTP/NTS-KE generations).
            var generationsBefore = node.Host.Generations;
            var pemInstall = await admin.PutAsync(
                                 $"{node.APIURL}v1/ntsServer/tsa/certificate",
                                 new StringContent(
                                     new JObject(
                                         new JProperty("pem",        chainPem),
                                         new JProperty("privateKey", PemEncoding.WriteString("PRIVATE KEY", tsaLeafKey.ExportPkcs8PrivateKey()))
                                     ).ToString(),
                                     Encoding.UTF8,
                                     "application/json"),
                                 CancellationToken);
            var pemInstallDoc = JObject.Parse(await pemInstall.Content.ReadAsStringAsync(CancellationToken));
            Assert.Multiple(() => {
                Assert.That((Int32) pemInstall.StatusCode, Is.EqualTo(200), pemInstallDoc.ToString());
                Assert.That(pemInstallDoc["certificate"]?["fingerprint"]?.Value<String>(),   Is.EqualTo(expectedEcFingerprint));
                Assert.That(pemInstallDoc["certificate"]?["selfSigned"]?.Value<Boolean>(),   Is.False);
                Assert.That(pemInstallDoc["certificate"]?["intermediates"]?.Value<Int32>(),  Is.EqualTo(1));
                Assert.That(pemInstallDoc["certificate"]?["issuer"]?.Value<String>(),        Does.Contain("Test CPO TSA Intermediate CA"));
                Assert.That(node.Host.Generations, Is.EqualTo(generationsBefore), "Replacing TSA cert must not recreate NTP/NTS-KE");
            });

            // Verify the client trusting ONLY the Root CA verifies a freshly issued RFC 3161 token using the embedded intermediate!
            using (var rootClient = new TSAClient(
                                        $"http://127.0.0.1:{tsaPort}/tsa",
                                        TrustedRootCertificates: new X509Certificate2Collection { rootCert },
                                        DNSClient:               null))
            {
                var token = await rootClient.GetTimestamp("ca-chain-pem-test"u8.ToArray(), CancellationToken: CancellationToken);
                Assert.That(token.TstInfo.GenTime, Is.GreaterThan(now.AddMinutes(-5).UtcDateTime));
            }

            // Direct /tsa/certificate.pem now serves both leaf and intermediate certificates.
            var updatedDirectPem = await anon.GetStringAsync($"http://127.0.0.1:{tsaPort}/tsa/certificate.pem", CancellationToken);
            Assert.That(updatedDirectPem.Split("-----BEGIN CERTIFICATE-----").Length - 1, Is.EqualTo(2));

            // Persistence: reloading tsa-signing.pfx from disk preserves leaf fingerprint and intermediate chain!
            using (var reloaded = TSASigningIdentity.LoadOrCreate(node.Directory, node.Settings.Hostname, node.Clock))
            {
                Assert.Multiple(() => {
                    Assert.That(reloaded.Fingerprint, Is.EqualTo(expectedEcFingerprint));
                    Assert.That(reloaded.Chain.Count, Is.EqualTo(1));
                    Assert.That(reloaded.IsSelfSigned, Is.False);
                });
            }

            // 4. Install a password-protected PKCS#12 (.pfx) bundle with an RSA-2048 TSA leaf + intermediate.
            using var rsaKey = RSA.Create(2048);
            var rsaReq = new CertificateRequest("CN=CPO Legal TSA RSA, O=OpenChargingCloud", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rsaReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            rsaReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
            rsaReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(OIDMap.EkuTimeStamping) ], critical: true));
            rsaReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rsaReq.PublicKey, false));
            using var rsaLeafCert        = rsaReq.Create(interCert.SubjectName, X509SignatureGenerator.CreateForECDsa(interKey), now.AddHours(-1), now.AddYears(2), [ 40, 50, 60 ]);
            using var rsaLeafCertWithKey = rsaLeafCert.CopyWithPrivateKey(rsaKey);
            var expectedRsaFingerprint   = Convert.ToHexString(SHA256.HashData(rsaLeafCert.RawData));

            var pfxCollection = new X509Certificate2Collection { rsaLeafCertWithKey, interCert };
            var pfxBytes      = pfxCollection.Export(X509ContentType.Pkcs12, "secret123")!;
            var pfxBase64     = Convert.ToBase64String(pfxBytes);

            var wrongPwdResp = await admin.PutAsync(
                                   $"{node.APIURL}v1/ntsServer/tsa/certificate",
                                   new StringContent(
                                       new JObject(
                                           new JProperty("pkcs12",   pfxBase64),
                                           new JProperty("password", "wrong-password")
                                       ).ToString(),
                                       Encoding.UTF8,
                                       "application/json"),
                                   CancellationToken);
            Assert.That((Int32) wrongPwdResp.StatusCode, Is.EqualTo(400));

            var pfxInstall = await admin.PutAsync(
                                 $"{node.APIURL}v1/ntsServer/tsa/certificate",
                                 new StringContent(
                                     new JObject(
                                         new JProperty("pkcs12",   pfxBase64),
                                         new JProperty("password", "secret123")
                                     ).ToString(),
                                     Encoding.UTF8,
                                     "application/json"),
                                 CancellationToken);
            var pfxInstallDoc = JObject.Parse(await pfxInstall.Content.ReadAsStringAsync(CancellationToken));
            Assert.Multiple(() => {
                Assert.That((Int32) pfxInstall.StatusCode, Is.EqualTo(200), pfxInstallDoc.ToString());
                Assert.That(pfxInstallDoc["certificate"]?["fingerprint"]?.Value<String>(),  Is.EqualTo(expectedRsaFingerprint));
                Assert.That(pfxInstallDoc["certificate"]?["intermediates"]?.Value<Int32>(), Is.EqualTo(1));
            });

            using (var rootClient = new TSAClient(
                                        $"http://127.0.0.1:{tsaPort}/tsa",
                                        TrustedRootCertificates: new X509Certificate2Collection { rootCert },
                                        DNSClient:               null))
            {
                var token = await rootClient.GetTimestamp("ca-chain-pfx-rsa-test"u8.ToArray(), CancellationToken: CancellationToken);
                Assert.That(token.TstInfo.GenTime, Is.GreaterThan(now.AddMinutes(-5).UtcDateTime));
            }

            // 5. Regenerate a fresh self-signed certificate via POST /api/v1/ntsServer/tsa/certificate/self-signed.
            var regenResp = await admin.PostAsync($"{node.APIURL}v1/ntsServer/tsa/certificate/self-signed", content: null, CancellationToken);
            var regenDoc  = JObject.Parse(await regenResp.Content.ReadAsStringAsync(CancellationToken));
            var regenFp   = regenDoc["certificate"]?["fingerprint"]?.Value<String>();
            Assert.Multiple(() => {
                Assert.That((Int32) regenResp.StatusCode, Is.EqualTo(200), regenDoc.ToString());
                Assert.That(regenDoc["certificate"]?["selfSigned"]?.Value<Boolean>(),  Is.True);
                Assert.That(regenDoc["certificate"]?["intermediates"]?.Value<Int32>(), Is.EqualTo(0));
                Assert.That(regenFp, Is.Not.EqualTo(expectedRsaFingerprint));
                Assert.That(regenFp, Is.Not.EqualTo(initialFingerprint));
            });

            var freshPem = await anon.GetStringAsync($"http://127.0.0.1:{tsaPort}/tsa/certificate.pem", CancellationToken);
            using var freshCert = X509Certificate2.CreateFromPem(freshPem);
            using (var selfSignedClient = new TSAClient(
                                              $"http://127.0.0.1:{tsaPort}/tsa",
                                              freshCert,
                                              DNSClient: null))
            {
                var token = await selfSignedClient.GetTimestamp("self-signed-rotated"u8.ToArray(), CancellationToken: CancellationToken);
                Assert.That(token.TstInfo.GenTime, Is.GreaterThan(now.AddMinutes(-5).UtcDateTime));
            }

        }

        #endregion

    }

}
