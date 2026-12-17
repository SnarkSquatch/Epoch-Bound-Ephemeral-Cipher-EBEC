using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// TEST-NET placeholder IPs (RFC 5737) for early scaffolding
const string PlaceholderRelayIp = "198.51.100.10";
const int LobbyPort = 7070;
TimeSpan PresenceTtl = TimeSpan.FromSeconds(45);

var activePeers = new ConcurrentDictionary<string, PeerEntry>(StringComparer.OrdinalIgnoreCase);
int nextPort = 40000;

// Seed two placeholder online peers so you can test clicking a buddy right away
activePeers["dave"] = new PeerEntry("Dave", "/peer/dave", PlaceholderRelayIp, nextPort++, DateTime.UtcNow);
activePeers["yuki"] = new PeerEntry("Yuki", "/peer/yuki", PlaceholderRelayIp, nextPort++, DateTime.UtcNow);

// Swap in a real PFX once your server is up; for local dev you can generate a self-signed cert
var serverCert = X509CertificateLoader.LoadPkcs12FromFile("dev-lobby.pfx", "dev-password");

var listener = new TcpListener(IPAddress.Any, LobbyPort);
listener.Start();
Console.WriteLine($"[Lobby] Listening on TLS :{LobbyPort} (placeholder mode)");

// Background sweeper so crashed clients drop off the active-only roster
_ = Task.Run(async () =>
{
    while (true)
    {
        await Task.Delay(TimeSpan.FromSeconds(15));
        DateTime cutoff = DateTime.UtcNow - PresenceTtl;
        foreach (var kvp in activePeers)
        {
            if (kvp.Value.LastSeenUtc < cutoff)
            {
                activePeers.TryRemove(kvp.Key, out _);
            }
        }
    }
});

while (true)
{
    TcpClient client = await listener.AcceptTcpClientAsync();
    _ = Task.Run(() => HandleClientAsync(client, serverCert, activePeers, PresenceTtl, () => Interlocked.Increment(ref nextPort)));
}

static async Task HandleClientAsync(
    TcpClient client,
    X509Certificate2 cert,
    ConcurrentDictionary<string, PeerEntry> peers,
    TimeSpan ttl,
    Func<int> allocatePort)
{
    using (client)
    using (var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
    {
        try
        {
            await ssl.AuthenticateAsServerAsync(
                cert,
                clientCertificateRequired: false,
                enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
                checkCertificateRevocation: false);

            using var reader = new StreamReader(ssl, Encoding.UTF8);
            using var writer = new StreamWriter(ssl, new UTF8Encoding(false)) { NewLine = "\r\n" };

            string? line = await reader.ReadLineAsync();
            if (string.IsNullOrWhiteSpace(line)) return;

            string command = line.Trim();
            DateTime cutoff = DateTime.UtcNow - ttl;

            // Prune expired peers before serving
            foreach (var kvp in peers)
            {
                if (kvp.Value.LastSeenUtc < cutoff)
                    peers.TryRemove(kvp.Key, out _);
            }

            string payload;
            if (command is "" or "/" or "/roster")
            {
                // Active-only roster: no offline entries, no raw protocol exposure in UI
                var sb = new StringBuilder();
                foreach (var peer in peers.Values.OrderBy(p => p.DisplayName))
                {
                    // Type '0' routes through the lobby selector so the client gets a clean EBEC handoff card
                    sb.Append($"0\t{peer.DisplayName}\t{peer.Selector}\t203.0.113.50\t{LobbyPort}\r\n");
                }
                sb.Append(".\r\n");
                payload = sb.ToString();
            }
            else if (command.StartsWith("/join ", StringComparison.OrdinalIgnoreCase))
            {
                string rawName = command[6..].Trim();
                if (string.IsNullOrWhiteSpace(rawName))
                {
                    payload = "ERR Display name required\r\n.\r\n";
                }
                else
                {
                    string key = rawName.ToLowerInvariant();
                    var entry = peers.AddOrUpdate(
                        key,
                        _ => new PeerEntry(rawName, $"/peer/{Uri.EscapeDataString(key)}", PlaceholderRelayIp, allocatePort(), DateTime.UtcNow),
                        (_, existing) => existing with { DisplayName = rawName, LastSeenUtc = DateTime.UtcNow });

                    payload = $"OK Joined as {entry.DisplayName}\r\n.\r\n";
                }
            }
            else if (command.StartsWith("/leave ", StringComparison.OrdinalIgnoreCase))
            {
                string key = command[7..].Trim().ToLowerInvariant();
                peers.TryRemove(key, out _);
                payload = "OK Left\r\n.\r\n";
            }
            else if (command.StartsWith("/heartbeat ", StringComparison.OrdinalIgnoreCase))
            {
                string key = command[11..].Trim().ToLowerInvariant();
                if (peers.TryGetValue(key, out var existing))
                {
                    peers[key] = existing with { LastSeenUtc = DateTime.UtcNow };
                    payload = "OK Alive\r\n.\r\n";
                }
                else
                {
                    payload = "ERR Not registered\r\n.\r\n";
                }
            }
            else if (command.StartsWith("/peer/", StringComparison.OrdinalIgnoreCase))
            {
                string key = Uri.UnescapeDataString(command[6..]).Trim().ToLowerInvariant();
                if (peers.TryGetValue(key, out var target))
                {
                    // Placeholder handoff block; MaxBytes: 0 keeps long chats alive
                    payload =
                        "EBEC session ready\r\n" +
                        $"Peer: {target.DisplayName}\r\n" +
                        $"Relay: {target.RelayIp}\r\n" +
                        $"Port: {target.SessionPort}\r\n" +
                        "Role: initiator\r\n" +
                        "Epoch: 60\r\n" +
                        "MaxBytes: 0\r\n" +
                        ".\r\n";
                }
                else
                {
                    payload = "EBEC session unavailable\r\nReason: peer offline\r\n.\r\n";
                }
            }
            else
            {
                payload = "ERR Unknown selector\r\n.\r\n";
            }

            await writer.WriteAsync(payload);
            await writer.FlushAsync();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[Lobby] Connection error: {ex.Message}");
        }
    }
}

record PeerEntry(string DisplayName, string Selector, string RelayIp, int SessionPort, DateTime LastSeenUtc);
