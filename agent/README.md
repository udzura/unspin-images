# unspin-agent

`unspin-agent stats` reads Linux procfs once as the regular guest user,
writes one JSON object followed by a newline and exits. It needs no network,
special device, eBPF or writable state.

The controller compares two samples from the same guest. Version 1 uses
integer values throughout.

| Field | Meaning |
| --- | --- |
| `version` | Protocol version, currently 1 |
| `time_ns` | Guest monotonic time in nanoseconds at the start of collection |
| `cpu_busy_ticks`, `cpu_total_ticks` | Aggregate CPU ticks. Busy includes user, nice, system, irq and softirq. Total adds idle, iowait and steal. |
| `memory_total_bytes`, `memory_available_bytes` | MemTotal and MemAvailable converted from KiB |
| `processes` | Numeric process directories in /proc, excluding this invocation |
| `interfaces`, `rx_bytes`, `tx_bytes` | Count and cumulative bytes for interfaces other than lo |
| `block_read_bytes`, `block_write_bytes` | Completed sectors × 512 for whole kwblk disks (wda, wdb, …), excluding partitions and zram |

An absent network or disk source omits its counters. Zero interfaces means
only loopback was visible. A missing MemAvailable omits that field.
Consumers should report unavailable metrics separately from measured zeros.

Run `ruby test/agent.rb` from the repository root for the procfs fixtures.

## TCP listeners

`unspin-agent ports` reads `/proc/net/tcp` once as the same unprivileged user.
It reports local IPv4 TCP sockets in LISTEN state, including loopback and
wildcard binds. It does not open a connection or need a network adapter.

```json
{"version":1,"listeners":[{"address":"127.0.0.1","port":8080}]}
```

An empty array means the table had no IPv4 listeners. An unreadable or
invalid table fails the command. The host knows which ports it forwards
and matches this snapshot against its live bindings.

Run `ruby test/ports.rb` for the parser fixtures and `script/smoke --stock --agent`
for a compiled-agent check on Alpine.

## Resident collector

`unspin-agent serve` is a controller entry point. Run it as the ordinary
guest user, with a fresh 32-byte identifier on stdin. It binds a guest
AF_VSOCK stream socket on an ephemeral port and prints the decimal port
to stdout. The detached process blocks between requests. It refuses root
startup and accepts only host CID 2. It opens no TCP listener.

Each connection starts with `USA1` followed by the identifier. The host
checks both before sending any data. This identifies a listener across
snapshot restore and port reuse within the same trusted guest. It does
not isolate processes that share a guest UID. Changing the passwd or
group file retires the listener on the next connection, before dispatch.

Send one byte, `S` for stats or `P` for ports. The reply is `J`, an unsigned
32-bit little-endian byte count and the corresponding JSON document.
Unknown requests close the stream. A fresh connection reuses the same
Spinel process. The one-shot commands above remain available.

### Guest commands

After the greeting, send `E`, then the argv block size and stdin size
(two little-endian uint32 values). The argv block contains one or more
NUL-terminated strings, including the command. The first string must be
nonempty. The input bytes follow immediately. The limits are 65,535 bytes
for argv and 4,096 for stdin. This lets the agent fill a pipe before
launching the child. The controller uses kwtty for larger transfers.

The agent spawns the program directly with the same user, groups, home
and environment as the collector. Requests cannot change credentials.
Each child has its own pipes and session. The agent multiplexes up to
64 children, drains both output streams and reaps them. A command has a
180-second deadline. On snapshot restore an inherited command continues
to run even if its original output consumer is gone.

All reply frames use the same five-byte header as samples. `O` and `R`
carry binary stdout and stderr. A final `X` carries two bytes, either
`0, exit_status` or `1, signal_number`. A `!` frame reports a request or
launch error. A host that loses the connection after sending a command
must report the uncertainty to the caller without resending the command.

### Network relay

The controller runs this separate Spinel subcommand as root before
provisioning a restricted guest. The existing `serve` process continues
to run as the ordinary guest user.

```sh
unspin-agent network CONTROL [VIRTUAL_IP PORT ...]
unspin-agent network-stop CONTROL
```

Create a private root-owned directory for the absolute Unix socket path
`CONTROL`. Set up the virtual addresses on `lo` first. The launch command
returns after binding all listeners and detaching. Stop waits for the relay
to close every listener and active connection. The controller can then
remove its temporary addresses and save the guest. Start a new relay after
resuming, with only the endpoints for that phase.

- Loopback DNS listens on `127.0.0.53:53` over UDP and TCP. Forward queries
  to host CID 2, vsock port 1053. TCP passes through with DNS length framing.
  Each UDP datagram gets a separate stream with a two-byte big-endian
  length in each direction. The host parses the questions and owns all
  DNS answers. The limit is 4096 bytes per message.
- Optional TCP listeners use `10.0.2.32` through `10.0.2.254`. Each accepted
  stream opens CID 2, port 1054. The first six bytes are the virtual IPv4
  address and TCP port in network byte order. The host must independently
  authorize that pair. The remaining bytes are the unmodified TCP payload.
  With restricted slirp, omit the pairs so only DNS runs in the guest.

The Linux socket functions in `network.c` use one poll loop with bounded
buffers, at most 256 TCP endpoints and 24 simultaneous clients. Four slots
are reserved for DNS. The inactivity limits are 5 seconds for datagrams
and 300 seconds for streams. Run `script/smoke --stock --agent` to check
listener startup and shutdown on the stock guest.
