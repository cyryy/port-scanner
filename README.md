# port-scanner

A multithreaded TCP connect port scanner in pure Python (standard library only). I wrote it to learn how scanners like Nmap work under the hood: sockets, timeouts, how a refused connection differs from a filtered one, and banner grabbing.

> ⚠️ **Authorised use only.** Scan only systems you own or have written permission to test. `scanme.nmap.org` is a host the Nmap project explicitly allows for testing.

## Features

- **Concurrent scanning** with a thread pool (100 workers by default)
- **Flexible port specs:** `22,80,443`, `1-1024`, mixed lists, or `top` for 32 common service ports
- **Open / closed / filtered states:** a refused connection (RST) is reported as *closed*; a timeout or other error as *filtered*
- **Service names** from the system services database
- **Banner grabbing** (`--banner`): reads the first line a service sends (SSH, FTP, SMTP…) and sends `HEAD /` to HTTP servers
- **JSON output** (`--json`) for piping into other tools
- **IPv4 and IPv6** targets
- **Unit tests** for port parsing and against a local test server

## Usage

Requires Python 3.8+. No dependencies.

```bash
git clone https://github.com/cyryy/port-scanner.git
cd port-scanner

python3 port_scanner.py scanme.nmap.org                # top 32 ports
python3 port_scanner.py 192.168.1.10 -p 1-1024 --banner
python3 port_scanner.py 10.0.0.5 -p 22,80,443 --json > result.json
python3 port_scanner.py --help
```

Example output:

```
$ python3 port_scanner.py scanme.nmap.org -p 22,80 --banner
Scanning scanme.nmap.org (45.33.32.156): 2 ports, 100 threads
PORT    STATE     SERVICE       BANNER
80/tcp  open      http          HTTP/1.1 200 OK

Done in 1.40s: 1 open, 1 closed/filtered.
```

| Option | Meaning |
|---|---|
| `-p, --ports` | Ports to scan (default `top`) |
| `-t, --timeout` | Per-port timeout in seconds (default 1.0) |
| `-w, --workers` | Number of concurrent threads (default 100) |
| `-b, --banner` | Grab service banners from open ports |
| `-a, --all` | Also list closed and filtered ports |
| `--json` | Print results as JSON |

## Tests

```bash
python3 -m unittest -v
```

## How it works

For each port, the scanner calls `connect_ex()` to attempt a full TCP three-way handshake.
- `0` means the handshake completed, so the port is **open**.
- `ECONNREFUSED` means the host replied with RST, so the port is **closed**.
- A timeout or any other error usually means a firewall dropped the packets, so the port is **filtered**.

A full connect scan is easy to detect and gets logged by the target. Nmap's SYN scan (`-sS`) is stealthier because it never completes the handshake, but it needs raw sockets and root privileges.

## Limitations and ideas

- TCP only, no UDP scanning
- One target per run (no CIDR ranges yet)
- On Windows, closed ports on loopback can show as *filtered*, because Windows retries refused connections for longer than the default timeout
- Possible next steps: CIDR targets, a SYN scan with Scapy, and service version fingerprinting

## License

MIT
