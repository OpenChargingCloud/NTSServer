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

using Newtonsoft.Json.Linq;

using cloud.charging.open.protocols.WWCP.Node.Systemd;

#endregion

namespace cloud.charging.open.NTSServer.Tests
{

    /// <summary>
    /// The sockets of a .socket unit: NTP and NTS-KE are answered on what
    /// systemd handed over for their ports - nothing of their own is bound,
    /// which these held ports would refuse -, by every server made, and no
    /// socket is said to be left untaken.
    /// </summary>
    public partial class NTSServerNodeTests
    {

        #region SocketActivation_NTSKEAndNTP_AreAnsweredOnTheSocketsSystemdHandedOver()

        [Test]
        public async Task SocketActivation_NTSKEAndNTP_AreAnsweredOnTheSocketsSystemdHandedOver()
        {

            using var udp  = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp);
            using var tcp  = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            tcp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            tcp.Listen(16);

            var sockets    = new SystemdSockets([ new HandedOverSocket("ntp",   udp),
                                                  new HandedOverSocket("ntske", tcp) ]);

            var node       = await Started(new JObject(
                                               new JProperty("ntpPort",    ((IPEndPoint) udp.LocalEndPoint!).Port),
                                               new JProperty("ntsKEPort",  ((IPEndPoint) tcp.LocalEndPoint!).Port)
                                           ),
                                           BeforeStart: node => node.HandedOverSockets = sockets);

            Assert.That(node.Host.IsServing,  Is.True);
            Assert.That(sockets.Untaken,      Is.Empty, "a socket of the time server was said to be taken by nobody");

            var client      = ClientOf(node);
            var keyExchange = await client.GetNTSKERecords();

            Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage?.ToString());

            var query       = await client.QueryTime(NTSKEResponse: keyExchange.Response,
                                                     Timeout:       TimeSpan.FromSeconds(10));

            Assert.That(query.Success, Is.True, query.ErrorMessage);

            // Made anew - as for another certificate -, on the same sockets.
            Assert.That(await node.Host.ReconfigureAsync(node.Host.Settings), Is.Null);

            var again       = ClientOf(node);
            var exchanged   = await again.GetNTSKERecords();

            Assert.That(exchanged.Success, Is.True, exchanged.ErrorMessage?.ToString());

            var answered    = await again.QueryTime(NTSKEResponse: exchanged.Response,
                                                    Timeout:       TimeSpan.FromSeconds(10));

            Assert.That(answered.Success, Is.True, answered.ErrorMessage);

            // Not closed by a server that stopped: systemd's, as long as it runs.
            await node.Host.StopAsync();

            Assert.That(udp.LocalEndPoint, Is.Not.Null);
            Assert.That(tcp.LocalEndPoint, Is.Not.Null);

        }

        #endregion

    }

}
