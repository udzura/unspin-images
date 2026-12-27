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
