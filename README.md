# twice: A fast, secure VPN

twice is built for fast, encrypted connections on Linux, macOS, and BSD.
Each server supports one client at a time.

## Get connected

**1. Build twice on both machines.** Run `make` from the project directory with a C compiler installed.
On Linux, you'll also need `ip` and `iptables`.

**2. Create a key on the server.**

```sh
./twice genkey vpn.key
```

Copy `vpn.key` to the client over SSH or another secure channel, and keep it private.
**Use the same key with `-k` on both machines. Without `-k`, your traffic is not encrypted.**

**3. Start the server.** Allow incoming traffic on UDP port `41194` in the server's firewall.
If the server is behind a router, forward that port to it.

```sh
sudo ./twice -k vpn.key server auto
```

**4. Connect from the client.** Replace `vpn.example.com` with your server's hostname or IP address.

```sh
sudo ./twice -k vpn.key client vpn.example.com
```

Leave both running. To check the connection, open another terminal on the client and run `ping -c 3 192.168.193.254`.
If you get no reply, double-check the server address, the firewall, and that both machines use the same key file.

For more options, run `./twice --help`.

Based on [DSVPN](https://github.com/jedisct1/dsvpn).
