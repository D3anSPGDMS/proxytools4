# proxytool4 — LD_PRELOAD SOCKS5 proxy library

A minimal LD_PRELOAD library that redirects application TCP and UDP
sockets through a SOCKS5 server. It's a small proof-of-concept intended
for experimentation and learning rather than production use.

**Key points**
- Intercepts: `socket()`, `connect()`, `sendto()`, `recvfrom()`, and `close()`.
- Sends TCP via SOCKS5 `CONNECT` and proxies UDP via `UDP_ASSOCIATE`.
- Single SOCKS5 server configured via a config file (not an env var).
- No authentication, no DNS-over-proxy for domain names, basic error handling.

## Build

Build the shared library (produces `libproxy.so`):

```sh
make
```

## Configuration

The library reads configuration from the first readable file found in this
order:

- `./proxytool4.conf`
- `/etc/proxytool4.conf`

Config file format (plain text, simple assignments):

```
socks5_server = 127.0.0.1:1080
debug = yes
```

- `socks5_server` — required for proxying; format `host:port` (host should be
   an IP address, not a domain name).
- `debug` — optional; set to `1`, `yes`, or `true` to enable logging to stderr.

The code expects an IP address for the destination (IPv4 or IPv6). Domain
names are not proxied by this implementation.

## Usage

Run an application with the library preloaded:

```sh
LD_PRELOAD=$PWD/libproxy.so curl https://example.com
```

Behavior summary:
- TCP: when `connect()` is called on a `SOCK_STREAM` socket and a
   `socks5_server` is configured, the library opens a TCP connection to the
   SOCKS5 server, performs the SOCKS5 handshake and `CONNECT` for the target,
   and returns success to the application. Application data is forwarded to
   the proxy socket.
- UDP: when `sendto()` is used on a `SOCK_DGRAM` socket, the library creates
   a TCP control connection to the SOCKS5 server and performs `UDP_ASSOCIATE`.
   It then creates a local UDP socket connected to the server-provided bind
   address and sends packed UDP datagrams according to SOCKS5 UDP framing.

## Supported / Limitations

- Addressing: IPv4 and IPv6 numeric addresses are supported for destinations.
   Domain name destination types are not implemented.
- Authentication: only "no authentication" (method 0x00) is supported.
- Only one SOCKS5 server is supported (the one from the config file).
- UDP fragmentation and advanced corner cases are not handled.
- Concurrency/scale: the fd mapping is a simple fixed-size table
   (`MAX_FD = 1024`) and lacks advanced synchronization.

## Internals (for maintainers)

- Config files checked: `./proxytool4.conf`, `/etc/proxytool4.conf`.
- Config keys: `socks5_server = <ip>:<port>`, `debug = yes|1|true`.
- Interposed functions: `socket`, `connect`, `sendto`, `recvfrom`, `close`.
- Build target: `libproxy.so` (produced by `make`). See [Makefile](Makefile).

## Extending

To improve or harden this project, consider:

- Adding SOCKS5 username/password or other authentication methods.
- Supporting destination domain names (SOCKS5 ATYP = 0x03) and DNS-over-proxy.
- Replacing the fixed fd table with a dynamic, thread-safe mapping.
- Better error propagation so calling applications receive real errno.

---

This project is a demonstration. Use and adapt at your own risk.
