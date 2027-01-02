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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace cloud.charging.open.NTSServer.Tests
{

    /// <summary>
    /// The "ntsServer" section of the configuration file: what it says, and
    /// what it is refused for.
    /// </summary>
    [TestFixture]
    public class SettingsTests
    {

        [Test]
        public void NoSectionIsTheDefaults()
        {

            Assert.That(TimeServerSettings.TryParse(null, out var settings, out var error), Is.True, error);

            Assert.That(settings!.TimeSource,          Is.EqualTo(TimeSource.Local));
            Assert.That(settings.NTSKEOverTLS,         Is.True);
            Assert.That(settings.NTSKEPort.ToUInt16(), Is.EqualTo(4460));
            Assert.That(settings.TLS.IsStore,          Is.True);
            Assert.That(settings.NTPPort.  ToUInt16(), Is.EqualTo(123));
            Assert.That(settings.PlainNTP,             Is.True);
            Assert.That(settings.NTPv5,                Is.False);
            Assert.That(settings.InterleavedMode,      Is.EqualTo(InterleavedModePolicy.Everyone));
            Assert.That(settings.Access.IsEveryone,    Is.True);
            Assert.That(settings.NTPOverTLS.IsEnabled, Is.False);
            Assert.That(settings.SSHEnabled,           Is.True);
            Assert.That(settings.SSHPort.  ToUInt16(), Is.EqualTo(4462));
            Assert.That(settings.SSHNTP,               Is.False);
            Assert.That(settings.SSHClients,           Is.Empty);
            Assert.That(settings.Upstream.Group,       Is.EqualTo("legal"));
            Assert.That(settings.Upstream.Poll,        Is.EqualTo(TimeSpan.FromSeconds(64)));

        }

        [Test]
        public void EverythingIsRead()
        {

            var key = SshPublicKey.FromHostKey(SshHostKey.GenerateEd25519(), "cs001").ToAuthorizedKeyLine();

            var json = JObject.Parse($$"""
                {
                  "listen":          "127.0.0.1",
                  "ntsKEOverTLS":    false,
                  "ntsKEPort":       14460,
                  "tls":             { "fullchain": "/etc/ntsservercli/fullchain.pem", "privateKey": "/etc/ntsservercli/privkey.pem" },
                  "ntpPort":         11123,
                  "plainNTP":        false,
                  "ntpv5":           true,
                  "interleavedMode": "authenticatedOnly",
                  "hostname":        "time.lan",
                  "ntpServer":       "ntp.lan:1123",
                  "timeSource":      "upstream",
                  "local":           { "stratum": 3, "referenceId": "GPS", "rootDispersionMs": 2.5 },
                  "upstream":        { "group": "ptb", "pollSeconds": 128, "stepThresholdMs": 50, "maxSlewPPM": 100, "holdoverMinutes": 30 },
                  "rateLimit":       true,
                  "rateLimiter":     { "minimumIntervalSeconds": 1.5, "burst": 12, "kissIntervalSeconds": 45, "maxKissesPerSecond": 6.5 },
                  "access":          { "allow": [ "192.168.1.0/24", "fd00::/64" ], "deny": [ "0.0.0.0/0", "::/0" ] },
                  "ntpOverTLS":      { "port": 14461, "clientCertificates": true, "idleTimeoutSeconds": 45 },
                  "ssh":             { "enabled": false, "port": 14462, "ntp": true, "clients": [ { "name": "cs001", "keys": [ "{{key}}" ] } ] }
                }
                """);

            Assert.That(TimeServerSettings.TryParse(json, out var settings, out var error), Is.True, error);

            Assert.That(settings!.Listen.ToString(),                    Is.EqualTo("127.0.0.1"));
            Assert.That(settings.NTSKEOverTLS,                          Is.False);
            Assert.That(settings.NTSKEPort.ToUInt16(),                  Is.EqualTo(14460));
            Assert.That(settings.TLS.IsStore,                           Is.False);
            Assert.That(settings.TLS.FullChain,                         Is.EqualTo("/etc/ntsservercli/fullchain.pem"));
            Assert.That(settings.TLS.PrivateKey,                        Is.EqualTo("/etc/ntsservercli/privkey.pem"));
            Assert.That(settings.NTPPort.  ToUInt16(),                  Is.EqualTo(11123));
            Assert.That(settings.PlainNTP,                              Is.False);
            Assert.That(settings.NTPv5,                                 Is.True);
            Assert.That(settings.InterleavedMode,                       Is.EqualTo(InterleavedModePolicy.AuthenticatedOnly));
            Assert.That(settings.Hostname,                              Is.EqualTo("time.lan"));
            Assert.That(settings.NTPServer,                             Is.EqualTo("ntp.lan:1123"));
            Assert.That(settings.TimeSource,                            Is.EqualTo(TimeSource.Upstream));
            Assert.That(settings.Local.Stratum,                         Is.EqualTo(3));
            Assert.That(settings.Local.ReferenceId,                     Is.EqualTo("GPS"));
            Assert.That(settings.Local.RootDispersion,                  Is.EqualTo(TimeSpan.FromMilliseconds(2.5)));
            Assert.That(settings.Upstream.Group,                        Is.EqualTo("ptb"));
            Assert.That(settings.Upstream.Poll,                         Is.EqualTo(TimeSpan.FromSeconds(128)));
            Assert.That(settings.Upstream.Step,                         Is.EqualTo(TimeSpan.FromMilliseconds(50)));
            Assert.That(settings.Upstream.Slew,                         Is.EqualTo(100e-6).Within(1e-12));
            Assert.That(settings.Upstream.HoldoverTime,                 Is.EqualTo(TimeSpan.FromMinutes(30)));
            Assert.That(settings.RateLimit,                             Is.True);
            Assert.That(settings.RateLimiter.Interval,                  Is.EqualTo(TimeSpan.FromSeconds(1.5)));
            Assert.That(settings.RateLimiter.EffectiveBurst,            Is.EqualTo(12));
            Assert.That(settings.RateLimiter.Kiss,                      Is.EqualTo(TimeSpan.FromSeconds(45)));
            Assert.That(settings.RateLimiter.EffectiveMaxKissesPerSecond, Is.EqualTo(6.5).Within(1e-9));
            Assert.That(settings.Access.Allow.Select(n => n.ToString()), Is.EqualTo(new[] { "192.168.1.0/24", "fd00::/64" }));
            Assert.That(settings.Access.Deny. Select(n => n.ToString()), Is.EqualTo(new[] { "0.0.0.0/0", "::/0" }));
            Assert.That(settings.NTPOverTLS.Port?.ToUInt16(),           Is.EqualTo(14461));
            Assert.That(settings.NTPOverTLS.ClientCertificates,         Is.True);
            Assert.That(settings.NTPOverTLS.EffectiveIdleTimeout,       Is.EqualTo(TimeSpan.FromSeconds(45)));
            Assert.That(settings.SSHEnabled,                            Is.False);
            Assert.That(settings.SSHPort.ToUInt16(),                    Is.EqualTo(14462));
            Assert.That(settings.SSHNTP,                                Is.True);
            Assert.That(settings.SSHClients.Single().Name,              Is.EqualTo("cs001"));

            // And back: what is written is read as the same.
            Assert.That(TimeServerSettings.TryParse(settings.ToJSON(), out var again, out error), Is.True, error);
            Assert.That(again!.ToJSON().ToString(), Is.EqualTo(settings.ToJSON().ToString()));

        }

        [TestCase("""{ "timeSourc": "upstream" }""",                                      "nobody knows")]
        [TestCase("""{ "local": { "stratu": 2 } }""",                                     "nobody knows")]
        [TestCase("""{ "upstream": { "grp": "legal" } }""",                               "nobody knows")]
        [TestCase("""{ "rateLimiter": { "burstSize": 8 } }""",                            "nobody knows")]
        [TestCase("""{ "access": { "permit": [] } }""",                                   "nobody knows")]
        [TestCase("""{ "ntpOverTLS": { "tlsPort": 4461 } }""",                            "nobody knows")]
        [TestCase("""{ "tls": { "cert": "a.pem" } }""",                                   "nobody knows")]
        [TestCase("""{ "tls": "files" }""",                                               "store")]
        [TestCase("""{ "tls": 123 }""",                                                   "store")]
        [TestCase("""{ "tls": { "fullchain": 42 } }""",                                   "is text")]
        [TestCase("""{ "tls": { "privateKey": "privkey.pem" } }""",                       "fullchain")]
        [TestCase("""{ "ssh": { "enable": true } }""",                                    "nobody knows")]
        [TestCase("""{ "ssh": { "clients": [ { "name": "cs001", "keys": [], "active": true } ] } }""", "nobody knows")]
        [TestCase("""{ "timeSource": "gps" }""",                                          "\"local\" or \"upstream\"")]
        [TestCase("""{ "interleavedMode": "maybe" }""",                                   "interleavedMode")]
        [TestCase("""{ "ntpPort": 0 }""",                                                 "a port")]
        [TestCase("""{ "ntsKEPort": "4460" }""",                                          "a port")]
        [TestCase("""{ "listen": "nowhere" }""",                                          "no address")]
        [TestCase("""{ "local": { "stratum": 16 } }""",                                   "1 to 15")]
        [TestCase("""{ "local": { "stratum": "abc" } }""",                                "whole number")]
        [TestCase("""{ "local": { "referenceId": "TOOLONG" } }""",                        "four")]
        [TestCase("""{ "local": { "referenceId": 123 } }""",                              "is text")]
        [TestCase("""{ "local": { "rootDispersionMs": 0 } }""",                           "never 0")]
        [TestCase("""{ "local": { "rootDispersionMs": "none" } }""",                      "is a number")]
        [TestCase("""{ "upstream": { "pollSeconds": 1 } }""",                             "pollSeconds")]
        [TestCase("""{ "upstream": { "pollSeconds": "fast" } }""",                        "is a number")]
        [TestCase("""{ "upstream": { "maxSlewPPM": 1000 } }""",                           "maxSlewPPM")]
        [TestCase("""{ "rateLimit": "yes" }""",                                           "true or false")]
        [TestCase("""{ "plainNTP": 1 }""",                                                "true or false")]
        [TestCase("""{ "ntpv5": "true" }""",                                              "true or false")]
        [TestCase("""{ "ntsKEOverTLS": 0 }""",                                            "true or false")]
        [TestCase("""{ "rateLimiter": { "minimumIntervalSeconds": 0 } }""",               "minimumIntervalSeconds")]
        [TestCase("""{ "rateLimiter": { "burst": "eight" } }""",                          "whole number")]
        [TestCase("""{ "access": { "allow": "10.0.0.0/8" } }""",                          "a list")]
        [TestCase("""{ "access": { "allow": [ "10.0.0.1/8" ] } }""",                      "no bits set past its prefix")]
        [TestCase("""{ "access": { "deny": [ "::ffff:10.0.0.0/104" ] } }""",              "IPv4 written as IPv6")]
        [TestCase("""{ "ntpOverTLS": { "port": "4461" } }""",                             "a port")]
        [TestCase("""{ "ntpOverTLS": { "port": 4460 } }""",                               "cannot share the same TCP port")]
        [TestCase("""{ "ntpOverTLS": { "idleTimeoutSeconds": 0 } }""",                    "idleTimeoutSeconds")]
        [TestCase("""{ "ntpServer": "a:b:c:d" }""",                                       "ntpServer")]
        [TestCase("""{ "ssh": { "ntp": "on" } }""",                                       "true or false")]
        [TestCase("""{ "ssh": { "port": "4462" } }""",                                    "a port")]
        [TestCase("""{ "ssh": { "port": 0 } }""",                                         "a port")]
        [TestCase("""{ "ssh": { "port": 4460 } }""",                                      "cannot share the same TCP port")]
        [TestCase("""{ "ntpOverTLS": { "port": 4462 } }""",                               "cannot share the same TCP port")]
        [TestCase("""{ "tsa": { "unknownKey": true } }""",                                "nobody knows")]
        [TestCase("""{ "tsa": { "port": "4464" } }""",                                    "a port")]
        [TestCase("""{ "tsa": { "port": 4460 } }""",                                      "cannot share the same TCP port")]
        [TestCase("""{ "tsa": { "port": 4462 } }""",                                      "cannot share the same TCP port")]
        [TestCase("""{ "tsa": { "path": "tsa" } }""",                                     "must start with '/'")]
        [TestCase("""{ "tsa": { "policy": "not-an-oid" } }""",                            "no valid OID")]
        [TestCase("""{ "tsa": { "acceptedPolicies": [ "bad" ] } }""",                     "invalid OID")]
        [TestCase("""{ "tsa": { "acceptedHashAlgorithms": [] } }""",                      "at least one hash algorithm")]
        [TestCase("""{ "tsa": { "acceptedHashAlgorithms": [ "SHA1" ] } }""",              "not supported")]
        [TestCase("""{ "tsa": { "accuracyMs": 0 } }""",                                   "accuracyMs")]
        [TestCase("""{ "tsa": { "maxRequestBytes": 100 } }""",                            "maxRequestBytes")]
        [TestCase("""{ "ssh": { "clients": [ { "name": ".x", "keys": [] } ] } }""",       "can not name")]
        [TestCase("""{ "ssh": { "clients": [ { "name": "cs001", "keys": [ "no key at all" ] } ] } }""", "authorized_keys")]
        public void WhatCannotBeFollowedIsRefused(String JSON, String Says)
        {

            Boolean parsed = true;
            String? error  = null;

            Assert.DoesNotThrow(() => parsed = TimeServerSettings.TryParse(JObject.Parse(JSON), out _, out error));
            Assert.That(parsed, Is.False);
            Assert.That(error,  Does.Contain(Says));

        }

        [Test]
        public void TLSStoreStringAndCombinedBundleAreAccepted()
        {

            Assert.That(TimeServerSettings.TryParse(JObject.Parse("""{ "tls": "store" }"""), out var storeSettings, out var storeError), Is.True, storeError);
            Assert.That(storeSettings!.TLS.IsStore, Is.True);

            Assert.That(TimeServerSettings.TryParse(JObject.Parse("""{ "tls": { "fullchain": "certs/bundle.pem" } }"""), out var bundleSettings, out var bundleError), Is.True, bundleError);
            Assert.That(bundleSettings!.TLS.IsStore,    Is.False);
            Assert.That(bundleSettings.TLS.FullChain,   Is.EqualTo("certs/bundle.pem"));
            Assert.That(bundleSettings.TLS.PrivateKey,  Is.Null);

        }

        [Test]
        public void NTPOverTLSMayUseTheNTSKEPortWhenNTSKEOverTLSIsOff()
        {

            var json = JObject.Parse("""
                {
                  "ntsKEOverTLS": false,
                  "ntsKEPort":    4460,
                  "ntpOverTLS":   { "port": 4460 }
                }
                """);

            Assert.That(TimeServerSettings.TryParse(json, out var settings, out var error), Is.True, error);
            Assert.That(settings!.NTSKEOverTLS,               Is.False);
            Assert.That(settings.NTPOverTLS.Port?.ToUInt16(), Is.EqualTo(4460));

        }

        [Test]
        public void TheSameClientTwiceIsRefused()
        {

            var key  = SshPublicKey.FromHostKey(SshHostKey.GenerateEd25519()).ToAuthorizedKeyLine();
            var json = new JObject(new JProperty("ssh", new JObject(new JProperty("clients", new JArray(
                           new JObject(new JProperty("name", "cs001"), new JProperty("keys", new JArray(key))),
                           new JObject(new JProperty("name", "CS001"), new JProperty("keys", new JArray(key)))
                       )))));

            Assert.That(TimeServerSettings.TryParse(json, out _, out var error), Is.False);
            Assert.That(error, Does.Contain("twice"));

        }

        [Test]
        public void TSASettingsRoundTripAndValidateCleanly()
        {

            var json = JObject.Parse("""
                {
                  "tsa": {
                    "port":                   14464,
                    "path":                   "/rfc3161",
                    "tls":                    true,
                    "policy":                 "1.3.6.1.4.1.99999.2.1",
                    "acceptedPolicies":       [ "1.3.6.1.4.1.99999.2.2" ],
                    "acceptedHashAlgorithms": [ "sha256", "SHA-512" ],
                    "ordering":               true,
                    "accuracyMs":             500,
                    "maxRequestBytes":        8192
                  }
                }
                """);

            Assert.That(TimeServerSettings.TryParse(json, out var settings, out var error), Is.True, error);
            Assert.Multiple(() => {
                Assert.That(settings!.TSA.IsEnabled,                       Is.True);
                Assert.That(settings.TSA.Port?.ToUInt16(),                 Is.EqualTo(14464));
                Assert.That(settings.TSA.EffectivePath,                    Is.EqualTo("/rfc3161"));
                Assert.That(settings.TSA.TLS,                              Is.True);
                Assert.That(settings.TSA.EffectivePolicy,                  Is.EqualTo("1.3.6.1.4.1.99999.2.1"));
                Assert.That(settings.TSA.EffectiveAcceptedPolicies,        Is.EqualTo(new[] { "1.3.6.1.4.1.99999.2.2" }));
                Assert.That(settings.TSA.EffectiveAcceptedHashAlgorithms,  Is.EqualTo(new[] { "SHA256", "SHA512" }));
                Assert.That(settings.TSA.Ordering,                         Is.True);
                Assert.That(settings.TSA.AccuracyMs,                       Is.EqualTo(500));
                Assert.That(settings.TSA.EffectiveMaxRequestBytes,         Is.EqualTo(8192));
            });

            var roundTripped = settings!.ToJSON();
            Assert.That(TimeServerSettings.TryParse(roundTripped, out var again, out var againError), Is.True, againError);
            Assert.That(TimeServerSettings.Differences(settings, again!), Is.Empty);

        }

        [TestCase(null,            123,   null,         null)]
        [TestCase("time.lan",      123,   null,         null)]
        [TestCase("time.lan",      1123,  null,         "udp://time.lan:1123")]
        [TestCase(null,            1123,  "ntp.lan",    "udp://ntp.lan:1123")]
        [TestCase("time.lan",      123,   "ntp.lan:99", "udp://ntp.lan:99")]
        public void TheKeyExchangeNamesNTPWhereAClientCouldNotGuessIt(String?  Hostname,
                                                                      IPPort   NTPPort,
                                                                      String?  NTPServer,
                                                                      String?  Named)
        {

            var settings = TimeServerSettings.Default with {
                               Hostname   = Hostname,
                               NTPPort    = NTPPort,
                               NTPServer  = NTPServer
                           };

            Assert.That(TimeServerHost.AdvertisedNTPOf(settings)?.ToString().TrimEnd('/'), Is.EqualTo(Named));

        }

    }

}
