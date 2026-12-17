using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

public sealed class LobbyPhonebookClient
{
    private readonly string _host;
    private readonly int _port;
    private readonly bool _allowSelfSignedForDev;

    public LobbyPhonebookClient(string host = "203.0.113.50", int port = 7070, bool allowSelfSignedForDev = true)
    {
        _host = host;
        _port = port;
        _allowSelfSignedForDev = allowSelfSignedForDev;
    }

    public async Task<bool> JoinAsync(string displayName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            throw new ArgumentException("Display name is required.", nameof(displayName));

        var lines = await QueryAsync($"/join {displayName.Trim()}", ct);
        return lines.Count > 0 && lines[0].StartsWith("OK ", StringComparison.Ordinal);
    }

    public async Task LeaveAsync(string displayName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(displayName)) return;
        await QueryAsync($"/leave {displayName.Trim()}", ct);
    }

    public async Task HeartbeatAsync(string displayName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(displayName)) return;
        await QueryAsync($"/heartbeat {displayName.Trim()}", ct);
    }

    public async Task<IReadOnlyList<BuddySummary>> GetActiveBuddiesAsync(CancellationToken ct = default)
    {
        var lines = await QueryAsync("/roster", ct);
        var buddies = new List<BuddySummary>();

        foreach (string line in lines)
        {
            if (line.Length < 2) continue;
            // Hidden GopherS wire format: <Type><Display>\t<Selector>\t<Host>\t<Port>
            string[] parts = line[1..].Split('\t');
            if (parts.Length >= 2 && !string.IsNullOrWhiteSpace(parts[0]))
            {
                buddies.Add(new BuddySummary(parts[0], parts[1]));
            }
        }

        return buddies;
    }

    public async Task<EbecSessionHandoff?> RequestSessionAsync(string selector, CancellationToken ct = default)
    {
        var lines = await QueryAsync(selector, ct);
        if (lines.Count == 0 || !lines[0].Equals("EBEC session ready", StringComparison.OrdinalIgnoreCase))
            return null;

        string? peer = null, relay = null, role = null;
        int port = 0, epoch = 60;
        long maxBytes = 0;

        foreach (string line in lines.Skip(1))
        {
            int idx = line.IndexOf(':');
            if (idx <= 0) continue;

            string key = line[..idx].Trim();
            string val = line[(idx + 1)..].Trim();

            switch (key.ToLowerInvariant())
            {
                case "peer": peer = val; break;
                case "relay": relay = val; break;
                case "port": int.TryParse(val, out port); break;
                case "role": role = val; break;
                case "epoch": int.TryParse(val, out epoch); break;
                case "maxbytes": long.TryParse(val, out maxBytes); break;
            }
        }

        if (string.IsNullOrWhiteSpace(relay) || port <= 0)
            return null;

        return new EbecSessionHandoff(
            PeerName: peer ?? "Peer",
            RelayHost: relay,
            Port: port,
            Role: string.IsNullOrWhiteSpace(role) ? "initiator" : role,
            EpochSeconds: epoch,
            MaxBytes: maxBytes);
    }

    private async Task<List<string>> QueryAsync(string selector, CancellationToken ct)
    {
        var results = new List<string>();

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(_host, _port, ct);

        await using var ssl = new SslStream(
            tcp.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: _allowSelfSignedForDev
                ? (_, _, _, _) => true // Replace with cert/thumbprint pinning before production
                : null);

        await ssl.AuthenticateAsClientAsync(
            _host,
            clientCertificates: null,
            enabledSslProtocols: SslProtocols.Tls12 | SslProtocols.Tls13,
            checkCertificateRevocation: false);

        using var reader = new StreamReader(ssl, Encoding.UTF8);
        await using var writer = new StreamWriter(ssl, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };

        await writer.WriteLineAsync(selector);

        while (!ct.IsCancellationRequested)
        {
            string? line = await reader.ReadLineAsync(ct);
            if (line == null || line == ".") break;
            results.Add(line);
        }

        return results;
    }
}

public sealed record BuddySummary(string DisplayName, string HandoffSelector);

public sealed record EbecSessionHandoff(
    string PeerName,
    string RelayHost,
    int Port,
    string Role,
    int EpochSeconds,
    long MaxBytes);
