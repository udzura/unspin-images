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
