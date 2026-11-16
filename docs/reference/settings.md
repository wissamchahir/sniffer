# Settings

Every setting Sniffer keeps, with its name, what it takes, its default and what it does.
`sniffer settings` prints each one's value and whether it is the default or yours, and `sniffer set NAME VALUE` changes one, as [command-line.md](command-line.md) says.
A setting's name never changes, and a new version adds settings and never renames or removes one.

| Setting | Takes | Default | Does |
| ------- | ----- | ------- | ---- |
| `capture.adapter` | an ID from sniffer adapters, or automatic | `automatic` | The adapter that status, watch and record capture on |
| `capture.device` | a hardware address, or all | `all` | The device whose packets count, or every device |
| `line.target` | an IPv4 or IPv6 address | `1.1.1.1` | The address your line pings once a second while a capture runs |
| `lookups.enabled` | on or off | `on` | Whether Sniffer asks RDAP and reverse DNS about a peer's address |

## Where each one is kept

All four live in `Sniffer.sqlite`, which [storage.md](storage.md) names.
`sniffer choose --adapter` and `--device` set the first two, as `sniffer set` does.
`sniffer choose` and `sniffer alerts` save everything one command names in one go, so a command that can't save one value saves none of them.
A setting's source is `you` once its value differs from the default, and `default` while it equals it.

## What a change reaches

A change applies to the next command that starts the engine, such as `watch`, `record` or `details`, and never to one that is running.
With `lookups.enabled` off, Sniffer sends no RDAP request, no reverse DNS query and no check of the name that comes back, and `sniffer details` says that lookups are off and exits with 1.
