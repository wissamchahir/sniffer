# JSON output

With `--json`, a command prints the JSON in the samples below.
A command that takes `--json` needs a sample here that parses.
At least one test runs each such command with `--json` and checks that every key it prints is in its sample.
It checks through `assert_documented`, or through `assert_documented_with_rows` for rows that hold the saved columns.

## Errors

With `--json`, a failure writes `{"error":{"code":"...","message":"..."}}` and a line break to the error output, and the exit code stays the one the failure has.
When Sniffer then can't stop its services cleanly, it writes a second such line, with the code `unable`, that says why.
A test fails when this table and the failures in `CommandFailure` differ.

| Code               | Exit code | Means                                                                              |
| ------------------ | --------- | ---------------------------------------------------------------------------------- |
| `usage`            | 2         | The command line was wrong, and the message ends with the command's usage          |
| `unable`           | 1         | Sniffer couldn't do it, and the message says why                                   |
| `service_stopped`  | 1         | A service Sniffer waited for stopped, such as the capture service                  |
| `notebook_problem` | 1         | Sniffer couldn't read your labels, notes and lists                                 |
| `late`             | 1         | A service didn't answer in time, such as a capture that didn't start in 30 seconds |
| `ambiguous_peer`   | 3         | `--peer` named a label that more than one peer has, and the message lists them     |
| `interrupted`      | 1         | You pressed Ctrl+C or closed the window before Sniffer was ready                   |
| `reported`         | 1         | Sniffer couldn't do all of it, and the message names what fell short               |

## Samples

### `sniffer help`

From a test run of `sniffer help --json`, cut to one command:

```json
{
  "commands": [
    {
      "name": "help",
      "usage": "sniffer help [COMMAND] [--json]",
      "summary": "Lists every command with its usage, or prints one command's options and examples"
    }
  ]
}
```

From a test run of `sniffer help watch --json`, cut to one option and one example:

```json
{
  "name": "watch",
  "usage": "sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]",
  "summary": "Captures on an adapter and prints the peer table each time it changes",
  "options": [
    {
      "option": "--for",
      "takes": "N",
      "default": null,
      "does": "Stops after this many whole seconds, and runs until you press Ctrl+C without it"
    }
  ],
  "examples": ["sniffer watch"]
}
```

### `sniffer about`

From a test run of `sniffer about --json`, cut to the first credit:

```json
{
  "version": "0.1.0",
  "copyright": "Copyright (C) 2026 Wissam Chahir",
  "license": "GPL-3.0-only",
  "license_url": "https://www.gnu.org/licenses/gpl-3.0.html",
  "credits": [
    {
      "owner": "DB-IP",
      "credit": "IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/."
    }
  ]
}
```

### `sniffer adapters`

From a test run of `sniffer adapters --json`:

```json
{
  "adapters": [
    {
      "id": "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}",
      "name": "Intel(R) Wi-Fi 6 AX201 160MHz",
      "addresses": ["192.168.1.17/24"],
      "is_automatic": false
    },
    {
      "id": "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}",
      "name": "Microsoft Wi-Fi Direct Virtual Adapter #2",
      "addresses": ["192.168.137.1/24"],
      "is_automatic": true
    }
  ],
  "automatic": {
    "id": "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}",
    "name": "Microsoft Wi-Fi Direct Virtual Adapter #2",
    "network": "192.168.137.0/24",
    "origin": "mobile-hotspot"
  },
  "capture": {
    "npcap": "ready",
    "npcap_version": "1.86",
    "npcap_access": "standard_user",
    "adapter": {
      "id": "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}",
      "name": "Microsoft Wi-Fi Direct Virtual Adapter #2",
      "network": "192.168.137.0/24",
      "origin": "mobile-hotspot"
    },
    "mirroring": "off",
    "device": "all",
    "process": null,
    "state": "stopped",
    "peers": 0,
    "other_devices": 0,
    "other_processes": 0,
    "packets_before_console_sent": 0,
    "addresses_before_console_sent": 0,
    "left_out": 0,
    "unread_ipv6": 0,
    "unread_teredo": 0,
    "lines": [
      "Npcap 1.86, captures as a standard user",
      "Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile hotspot, 192.168.137.0/24",
      "Stopped",
      "0 peers"
    ]
  }
}
```

### `sniffer devices`

From a test run of `sniffer devices --json`:

```json
{
  "devices": [
    {
      "hardware": "28:6F:B9:01:02:03",
      "addresses": ["192.168.137.23"],
      "maker": "Nokia Shanghai Bell Co., Ltd.",
      "maker_source": "IEEE ieee-oui",
      "maker_source_date": "2026-11-07T12:00:00Z",
      "is_neighbour_table": true,
      "is_mobile_hotspot": true,
      "is_captured": false
    }
  ],
  "problems": [],
  "capture": {
    "npcap": "ready",
    "npcap_version": "1.86",
    "npcap_access": "standard_user",
    "adapter": {
      "id": "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}",
      "name": "Intel(R) Wi-Fi 6 AX201 160MHz",
      "network": "192.168.1.0/24",
      "origin": "this-pc"
    },
    "mirroring": "off",
    "device": "all",
    "process": null,
    "state": "stopped",
    "peers": 0,
    "other_devices": 0,
    "other_processes": 0,
    "packets_before_console_sent": 0,
    "addresses_before_console_sent": 0,
    "left_out": 0,
    "unread_ipv6": 0,
    "unread_teredo": 0,
    "lines": [
      "Npcap 1.86, captures as a standard user",
      "Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24",
      "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile hotspot or Internet Connection Sharing in Windows for a console.",
      "Stopped",
      "0 peers"
    ]
  }
}
```

### `sniffer status`

From a test run of `sniffer status --json` on a PC whose Mobile hotspot is on:

```json
{
  "npcap": "ready",
  "npcap_version": "1.86",
  "npcap_access": "standard_user",
  "adapter": {
    "id": "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}",
    "name": "Microsoft Wi-Fi Direct Virtual Adapter #2",
    "network": "192.168.137.0/24",
    "origin": "mobile-hotspot"
  },
  "mirroring": "off",
  "device": "all",
  "process": null,
  "state": "stopped",
  "peers": 0,
  "other_devices": 0,
  "other_processes": 0,
  "packets_before_console_sent": 0,
  "addresses_before_console_sent": 0,
  "left_out": 0,
  "unread_ipv6": 0,
  "unread_teredo": 0,
  "lines": [
    "Npcap 1.86, captures as a standard user",
    "Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile hotspot, 192.168.137.0/24",
    "Stopped",
    "0 peers"
  ]
}
```

`npcap` is `checking`, `ready`, `missing`, `broken` or `outdated`, and `npcap_access` is `standard_user` or `administrators`.
`state` is `stopped`, `capturing`, `paused` or `failed`.
The adapter's `origin` is `this-pc`, `mobile-hotspot`, `internet-connection-sharing` or `chosen`.

### `sniffer check`

From a test run of `sniffer check --json` on a PC with console sharing off:

```json
{
  "capture_seconds": null,
  "peers_shown": null,
  "wifi_signal": null,
  "problems": [
    {
      "kind": "sharing_off",
      "title": "Console sharing is off",
      "why": "Windows reports no Mobile hotspot or Internet Connection Sharing adapter, so Sniffer would capture this PC's own traffic, never a console's.",
      "what_to_do": "for a console on Wi-Fi, turn on Mobile hotspot in Windows: Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot); for a console on a cable, turn on Internet Connection Sharing in Windows: Network Connections, the adapter with internet, Properties, Sharing. Sniffer never changes either."
    }
  ]
}
```

From a test run of `sniffer check --json` where Windows reported a Wi-Fi signal of 72% and nothing was wrong:

```json
{
  "capture_seconds": null,
  "peers_shown": null,
  "wifi_signal": {
    "percent": 72,
    "source": "Windows' Native Wi-Fi API (WlanQueryInterface)",
    "problem": null
  },
  "problems": []
}
```

A problem's `kind` is `npcap`, `adapters_unlisted`, `sharing_off`, `wrong_adapter`, `adapter_went_away`, `capture_failed`, `no_console_seen`, `unread_traffic`, `device_filter`, `every_peer_hidden` or `only_servers`.

### `sniffer watch`

From a test run of `sniffer watch --for 3 --json`, cut to its first line, before a peer is heard:

```jsonl
{"revision":1,"time":"2026-11-07T12:00:00Z","capture":{"npcap":"ready","npcap_version":"1.86","npcap_access":"standard_user","adapter":{"id":"{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}","name":"Intel(R) Wi-Fi 6 AX201 160MHz","network":"192.168.1.0/24","origin":"this-pc"},"mirroring":"off","device":"all","process":null,"state":"capturing","peers":0,"other_devices":0,"other_processes":0,"packets_before_console_sent":0,"addresses_before_console_sent":0,"left_out":0,"unread_ipv6":0,"unread_teredo":0,"lines":["Npcap 1.86, captures as a standard user","Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24","No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile hotspot or Internet Connection Sharing in Windows for a console.","Capturing, run 1","0 peers"]},"line":{"target":"1.1.1.1","sent":1,"lost":0,"delay":0.014,"jitter":0},"lobby":null,"peers":[]}
```

With `--numbers REPORT`, once players joined, the `lobby` reads like this:

```json
{ "lobby": { "since": "2026-11-17T22:25:58.84Z", "players": 24, "no_direct_link": 0 } }
```

### `sniffer label`

From a test run of `sniffer label --peer 203.0.113.7 --text Friend --json`:

```json
{ "peer": "203.0.113.7", "label": "Friend" }
```

### `sniffer note`

From a test run of `sniffer note --peer 203.0.113.7 --json`:

```json
{ "peer": "203.0.113.7", "note": null }
```

### `sniffer list`

From a test run of `sniffer list --peer 203.0.113.7 --add Friends --json`:

```json
{ "peer": "203.0.113.7", "list": "Friends", "is_listed": true }
```

From a test run of `sniffer list --add Friends --from addresses.txt --check --json`, on a file whose second line isn't an address:

```json
{
  "list": "Friends",
  "is_check": true,
  "added": 0,
  "kept": 0,
  "replaced": 0,
  "refused_lines": [2]
}
```

### `sniffer choose`

From a test run of `sniffer choose --adapter automatic --mirror on --json`:

```json
{ "adapter": "automatic", "device": null, "mirroring": "on" }
```

### `sniffer alerts`

From a test run of `sniffer alerts --json` after `sniffer alerts --line-loss on`:

```json
{
  "alerts": [
    { "name": "new-peer", "is_on": false },
    { "name": "listed-peer", "is_on": false },
    { "name": "listed-rejoin", "is_on": false },
    { "name": "new-device", "is_on": false },
    { "name": "line-loss", "is_on": true }
  ]
}
```

### `sniffer settings`

From a test run of `sniffer settings --json` after `sniffer set line.target 9.9.9.9`:

```json
{
  "settings": [
    {
      "name": "capture.adapter",
      "value": "automatic",
      "default": "automatic",
      "source": "default"
    },
    {
      "name": "capture.device",
      "value": "all",
      "default": "all",
      "source": "default"
    },
    {
      "name": "line.target",
      "value": "9.9.9.9",
      "default": "1.1.1.1",
      "source": "you"
    },
    {
      "name": "lookups.enabled",
      "value": "on",
      "default": "on",
      "source": "default"
    },
    {
      "name": "columns.city",
      "value": "off",
      "default": "off",
      "source": "default"
    },
    {
      "name": "columns.region",
      "value": "off",
      "default": "off",
      "source": "default"
    },
    {
      "name": "columns.zone",
      "value": "off",
      "default": "off",
      "source": "default"
    },
    {
      "name": "formats.clock",
      "value": "windows",
      "default": "windows",
      "source": "default"
    },
    {
      "name": "formats.dates",
      "value": "windows-short",
      "default": "windows-short",
      "source": "default"
    },
    {
      "name": "formats.numbers",
      "value": "windows",
      "default": "windows",
      "source": "default"
    },
    {
      "name": "formats.zone",
      "value": "local",
      "default": "local",
      "source": "default"
    },
    {
      "name": "privacy.addresses",
      "value": "shown",
      "default": "shown",
      "source": "default"
    },
    {
      "name": "privacy.own-addresses",
      "value": "shown",
      "default": "shown",
      "source": "default"
    }
  ]
}
```

### `sniffer set`

From a test run of `sniffer set line.target 1.1.1.1 --json`:

```json
{ "name": "line.target", "value": "1.1.1.1" }
```

### `sniffer peer`

From a test run of `sniffer peer --peer 74.125.250.129 --json` after a capture, with `sighting` cut to eight of its columns:

```json
{
  "address": "74.125.250.129",
  "label": "Google",
  "note": null,
  "lists": [],
  "time_zone": null,
  "time_zone_source": null,
  "time_zone_source_date": null,
  "sighting": {
    "address": "74.125.250.129",
    "country": "US",
    "country_source": "DB-IP dbip-country-lite",
    "country_source_date": "2026-11-16T00:00:00Z",
    "network_number": 15169,
    "network_name": "Google LLC",
    "label": "Google",
    "owner": "unlisted"
  },
  "history": {
    "first_seen": "2025-11-07T14:16:25Z",
    "last_seen": "2025-11-07T14:16:25Z",
    "sniffs": 1,
    "joins": 1,
    "rejoins": 0,
    "seen_day": 0,
    "seen_week": 0,
    "seen_month": 0,
    "seen_year": 1,
    "seen_all_time": 1,
    "sessions": [
      {
        "sniff": 1,
        "session_first_seen": "2025-11-07T14:16:25Z",
        "session_last_seen": "2025-11-07T14:16:25Z",
        "sent_bytes": 48,
        "sent_packets": 1,
        "sent_smallest_packet": 48,
        "sent_largest_packet": 48,
        "sent_packets_peak": 1,
        "sent_packets_peak_bytes": 48,
        "sent_packets_peak_at": "2025-11-07T14:16:25Z",
        "sent_bytes_peak_packets": 1,
        "sent_bytes_peak": 48,
        "sent_bytes_peak_at": "2025-11-07T14:16:25Z",
        "received_bytes": 60,
        "received_packets": 1,
        "received_smallest_packet": 60,
        "received_largest_packet": 60,
        "received_packets_peak": 1,
        "received_packets_peak_bytes": 60,
        "received_packets_peak_at": "2025-11-07T14:16:25Z",
        "received_bytes_peak_packets": 1,
        "received_bytes_peak": 60,
        "received_bytes_peak_at": "2025-11-07T14:16:25Z",
        "remote_ports_first": 3074,
        "remote_ports_last": 3074,
        "remote_ports_between": "",
        "remote_ports_has_more": false,
        "remote_ports_changes": 0,
        "local_ports_first": 3074,
        "local_ports_last": 3074,
        "local_ports_between": "",
        "local_ports_has_more": false,
        "local_ports_changes": 0,
        "received_gap_count": null,
        "received_gap_smallest": null,
        "received_gap_lower_quartile": null,
        "received_gap_median": null,
        "received_gap_upper_quartile": null,
        "received_gap_largest": null
      }
    ]
  }
}
```

### `sniffer history`

From a test run of `sniffer history --json`:

```json
{
  "peers": [
    {
      "row": 1,
      "address": "74.125.250.129",
      "first_seen": "2025-11-07T14:16:25Z",
      "last_seen": "2025-11-07T14:16:25Z",
      "sniffs": 1,
      "joins": 1,
      "rejoins": 0
    }
  ]
}
```

### `sniffer export`

From a test run of `sniffer export notebook.json --json`, with the test folder left out of the path:

```json
{ "file": "notebook.json", "labels": 1, "notes": 0, "lists": 1, "list_entries": 1 }
```

### `sniffer import`

From a test run of `sniffer import notebook.json --check --json`:

```json
{
  "is_check": true,
  "is_replace": false,
  "labels": { "added": 0, "kept": 1, "replaced": 0 },
  "notes": { "added": 0, "kept": 0, "replaced": 0 },
  "lists": { "added": 0, "kept": 1, "replaced": 0 },
  "list_entries": { "added": 0, "kept": 1, "replaced": 0 }
}
```

### `sniffer analyse`

From a test run of `sniffer analyse test.recording --json` on a recording paused once, with `report` and `numbers` cut to their first lines:

```json
{
  "recording": "test.recording",
  "observed_seconds": 2.7,
  "runs": 2,
  "packets": 2,
  "ending": "ended",
  "kernel": [],
  "pauses": [{ "at_seconds": 2, "length_seconds": 20.3 }],
  "notes": [{ "at_seconds": 1, "text": "home" }],
  "peers": [
    {
      "address": "81.2.0.1",
      "country": "RU",
      "network_number": 12389,
      "network_name": "PJSC Rostelecom",
      "owner": "unlisted",
      "sent_packets": 1,
      "sent_bytes": 60,
      "received_packets": 1,
      "received_bytes": 60
    }
  ],
  "lobbies": null,
  "report": "# Recording test.recording\n\n## Recording\n\n- Observed for 2.700000 s, in 2 runs, 2 packets, ended\n",
  "numbers": "## Session numbers\n\n- Recording: test.recording, 2.700000 s, 2 packets\n"
}
```

`ending` is `ended`, `cut` or `unended`.
Each item of `kernel` holds a `run` and the `received` and `dropped` counts the kernel last reported for that run, as in `{"run":1,"received":530,"dropped":2}`.

From a test recording whose numbers run the session model, `lobbies` reads like this:

```json
{
  "lobbies": [
    { "since_seconds": 5, "players": 2, "typed_counts": [] },
    {
      "since_seconds": 13,
      "players": 2,
      "typed_counts": [
        { "at_seconds": 30, "typed": 2, "players": 2, "no_direct_link": 0 }
      ]
    }
  ]
}
```

### `sniffer details`

From a test run of `sniffer details 2001:4860:4860::8888 --json`:

```json
{
  "address": "2001:4860:4860::8888",
  "registration": "found",
  "registration_problem": null,
  "organization": "Google LLC",
  "first_address": "2001:4860::",
  "last_address": "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff",
  "block_name": "GOOGLE",
  "country": null,
  "abuse": "network-abuse@google.com",
  "region": null,
  "city": null,
  "time_zone": null,
  "time_zone_source": null,
  "time_zone_source_date": null,
  "hostname_lookup": "found",
  "hostname_problem": null,
  "hostname": "dns.google",
  "is_hostname_verified": true,
  "owner": "unlisted",
  "lookups_problem": null
}
```

`registration` and `hostname_lookup` are each `found`, `nothing`, `pending`, `offline` or `failed`.

### `sniffer type`

From a test run of `sniffer type 173.245.48.1 --json`, with the row cut to its network and type columns:

```json
{
  "peers": [
    {
      "address": "173.245.48.1",
      "network_number": 13335,
      "network_name": "Cloudflare, Inc.",
      "network_source": "ip-location-db origin-asn",
      "network_source_date": "2026-11-16T00:00:00Z",
      "type": "hosting",
      "matched_kind": "list",
      "matched_name": "Cloudflare",
      "is_provisional": false,
      "classification_source": "Cloudflare cloudflare",
      "classification_source_date": "2026-11-07T12:00:00Z",
      "owner": "unlisted"
    }
  ]
}
```

### `sniffer types`

From a test run of `sniffer types --for 1 --json`, with the row cut to its network and type columns:

```json
{
  "capture": {
    "npcap": "ready",
    "npcap_version": "1.86",
    "npcap_access": "standard_user",
    "adapter": {
      "id": "{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}",
      "name": "Intel(R) Wi-Fi 6 AX201 160MHz",
      "network": "192.168.1.0/24",
      "origin": "this-pc"
    },
    "mirroring": "off",
    "device": "all",
    "process": null,
    "state": "capturing",
    "peers": 1,
    "other_devices": 0,
    "other_processes": 0,
    "packets_before_console_sent": 0,
    "addresses_before_console_sent": 0,
    "left_out": 0,
    "unread_ipv6": 0,
    "unread_teredo": 0,
    "lines": [
      "Npcap 1.86, captures as a standard user",
      "Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24",
      "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile hotspot or Internet Connection Sharing in Windows for a console.",
      "Capturing, run 1",
      "1 peer"
    ]
  },
  "peers": [
    {
      "address": "173.245.48.1",
      "network_number": 13335,
      "network_name": "Cloudflare, Inc.",
      "network_source": "ip-location-db origin-asn",
      "network_source_date": "2026-11-16T00:00:00Z",
      "type": "hosting",
      "matched_kind": "list",
      "matched_name": "Cloudflare",
      "is_provisional": false,
      "classification_source": "Cloudflare cloudflare",
      "classification_source_date": "2026-11-07T12:00:00Z",
      "owner": "unlisted"
    }
  ]
}
```

### `sniffer rules`

From a test run of `sniffer rules --json`:

```json
{
  "rules": [
    { "rule": 1, "kind": "country", "pattern": "FI", "is_on": true },
    { "rule": 2, "kind": "port", "pattern": "3074/udp", "is_on": true }
  ]
}
```

### `sniffer unhide`

From a test run of `sniffer unhide port 3074/udp --json`:

```json
{ "kind": "port", "pattern": "3074/udp" }
```

### `sniffer lists`

From a test run of `sniffer lists --try cloudflare --from https://example.com/page --json`, cut to two lists:

```json
{
  "lists": [
    {
      "key": "cloudflare",
      "owner": "Cloudflare",
      "age": "updated",
      "updated": "2026-11-07T12:00:00Z",
      "is_stale": false,
      "is_fetching": false,
      "records": 4,
      "error": null
    },
    {
      "key": "nordvpn",
      "owner": "NordVPN",
      "age": "not_downloaded",
      "updated": null,
      "is_stale": false,
      "is_fetching": false,
      "records": null,
      "error": "the server answered 404"
    }
  ],
  "problem": null,
  "trial": {
    "key": "cloudflare",
    "from": "https://example.com/page",
    "records": null,
    "error": "the download isn't the list: not JSON at byte 0"
  }
}
```

A list's `age` is `not_downloaded`, `built_in`, `updated` or `unknown`.

### `sniffer ping`

From a test run of `sniffer ping 203.0.113.7 --json`:

```jsonl
{"kind":"start","target":"203.0.113.7","count":4,"timeout_seconds":4,"is_peer":false,"label":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0.011,"unreachable":null,"code":null}
{"kind":"reply","reply":"timed_out","from":null,"delay_seconds":null,"unreachable":null,"code":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0.013,"unreachable":null,"code":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0,"unreachable":null,"code":null}
{"kind":"tally","sent":4,"answered":3,"lost":1,"smallest_seconds":0,"average_seconds":0.008,"largest_seconds":0.013,"is_interrupted":false}
```

A `reply` is `answered`, `hop_limit_exceeded`, `unreachable`, `timed_out` or `failed`.
An `unreachable` is `network`, `host`, `protocol` or `port`.

### `sniffer traceroute`

From a test run of `sniffer traceroute 203.0.113.7 --json` that a router stopped at hop 2:

```jsonl
{"kind":"start","target":"203.0.113.7","hops":30,"timeout_seconds":4}
{"kind":"hop","hop":1,"replies":[{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null},{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null},{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null}]}
{"kind":"hop","hop":2,"replies":[{"reply":"unreachable","from":"198.51.100.9","delay_seconds":0.006,"unreachable":"network","code":null},{"reply":"unreachable","from":"198.51.100.9","delay_seconds":0.006,"unreachable":"network","code":null},{"reply":"timed_out","from":null,"delay_seconds":null,"unreachable":null,"code":null}]}
{"kind":"end","ending":"unreachable","last_hop":2,"from":"198.51.100.9","unreachable":"network","code":null}
```

The `ending` is `reached`, `unreachable`, `failed`, `out_of_hops` or `interrupted`.

### `sniffer logs`

From a test run of `sniffer logs --json`:

```jsonl
{"time":"2026-11-16T10:00:00Z","event":"capture 1 started"}
{"time":"2026-11-16T10:00:01Z","event":"capture 1 closed"}
```

## Saved columns

Each row of `peers` in `watch` and `types`, of `peers` in `type` and of `sighting` in `peer` has these columns as its keys, and so does each row `watch --save` writes to a .json file.
The header of the .csv file `watch --save` writes, whose columns a test compares with the engine's:

```text
address,country,country_source,country_source_date,sent_bytes,sent_packets,sent_smallest_packet,sent_largest_packet,sent_rate_packets,sent_rate_bytes,sent_packets_peak,sent_packets_peak_bytes,sent_packets_peak_at,sent_bytes_peak_packets,sent_bytes_peak,sent_bytes_peak_at,received_bytes,received_packets,received_smallest_packet,received_largest_packet,received_rate_packets,received_rate_bytes,received_packets_peak,received_packets_peak_bytes,received_packets_peak_at,received_bytes_peak_packets,received_bytes_peak,received_bytes_peak_at,remote_ports_first,remote_ports_last,remote_ports_between,remote_ports_has_more,remote_ports_changes,local_ports_first,local_ports_last,local_ports_between,local_ports_has_more,local_ports_changes,received_gap_count,received_gap_smallest,received_gap_lower_quartile,received_gap_median,received_gap_upper_quartile,received_gap_largest,hop_limit,hops,hops_changes,last_packet,region,city,place_source,place_source_date,network_number,network_name,network_source,network_source_date,type,matched_kind,matched_name,matched_network,is_type_stale,is_provisional,classification_source,classification_source_date,organization,organization_source,organization_source_date,hostname,is_hostname_verified,hostname_source,hostname_source_date,label,owner,process,session_kind,session_state,session_rejoins,session_first_seen,session_last_seen,session_last_rejoin,session_stayed_seconds,note,seen_before
```
