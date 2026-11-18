# Command line

Every command of `sniffer.exe`, its options, and what it prints.
On any system but Windows, every command prints `Sniffer runs on Windows 11.` and exits with 1.

## Commands

| Command                                                                                                                             | Does                                                                                                                                                                                                               |
| ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sniffer help [COMMAND] [--json]`                                                                                                   | Lists every command with its usage, or prints one command's usage, options and examples                                                                                                                            |
| `sniffer about [--json]`                                                                                                            | Prints Sniffer's version, its copyright holder and license, and credits the data it reads                                                                                                                          |
| `sniffer adapters [--json]`                                                                                                         | Lists every adapter Npcap can capture on, and the one Automatic picks                                                                                                                                              |
| `sniffer devices [--adapter ID] [--json]`                                                                                           | Lists each device on the adapter's network, with its maker and the sources that named it                                                                                                                           |
| `sniffer status [--adapter ID] [--json]`                                                                                            | Prints Npcap's state, and the adapter Sniffer would capture on and why                                                                                                                                             |
| `sniffer check [--adapter ID] [--for N] [--json]`                                                                                   | Checks Npcap, the adapters and console sharing, and with `--for N` a capture of N seconds, and says what to do about each problem                                                                                  |
| `sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players \| all)] [--save FILE] [--process NAME] [--json]`    | Captures, prints the peer table each time it changes, pauses or resumes when you type it, keeps peers your hide rules hide out of it, or every device but the one you chose, or every process but the one you name |
| `sniffer label --peer PEER [--text TEXT] [--json]`                                                                                  | Saves a peer's label, or clears it without `--text`                                                                                                                                                                |
| `sniffer note --peer PEER [--text TEXT] [--json]`                                                                                   | Saves a peer's note, or clears it without `--text`                                                                                                                                                                 |
| `sniffer list (--peer PEER --add LIST \| --peer PEER --remove LIST \| --add LIST --from FILE [--check]) [--json]`                   | Adds a peer to one of your lists, takes it off, adds every address in a plain text file, or checks what it would add and skip with `--check`                                                                       |
| `sniffer choose (--adapter (ID \| automatic) \| --device (HARDWARE \| all) \| --mirror (on \| off)) [--json]`                       | Remembers the adapter that `status`, `watch` and `record` capture on, the device whose packets count, and whether the adapter opens in promiscuous mode for a switch's mirror port                                 |
| `sniffer alerts [--new-peer (on \| off)] [--listed-peer (on \| off)] [--new-device (on \| off)] [--line-loss (on \| off)] [--json]` | Lists your four alerts and whether each is on, or turns the ones you name on or off                                                                                                                                |
| `sniffer settings [--json]`                                                                                                         | Lists every setting with its value, its default and whether you set it                                                                                                                                             |
| `sniffer set NAME VALUE [--json]`                                                                                                   | Changes one setting that `sniffer settings` lists, and refuses a value of the wrong kind                                                                                                                           |
| `sniffer peer --peer PEER [--json]`                                                                                                 | Prints a peer's label, note, lists, source-dated details, history, ports, packet sizes and time between packets                                                                                                    |
| `sniffer history [--json]`                                                                                                          | Lists every peer in your history                                                                                                                                                                                   |
| `sniffer export FILE [--json]`                                                                                                      | Writes your labels, notes and lists to one new file                                                                                                                                                                |
| `sniffer import FILE [--replace] [--check] [--json]`                                                                                | Merges a notebook file into yours, lets the file win where both marked an address with `--replace`, or checks what it would do with `--check`                                                                      |
| `sniffer record FILE [--adapter ID] [--for N] [--process NAME]`                                                                     | Captures as `watch` does, saves each packet to a new file, and takes notes, `pause` and `resume` that you type                                                                                                     |
| `sniffer analyse FILE [--save NEW] [--json]`                                                                                        | Prints a recording's report, and saves its session numbers alone to a new file                                                                                                                                     |
| `sniffer details ADDRESS [--json]`                                                                                                  | Looks up one public IP address through RDAP and reverse DNS                                                                                                                                                        |
| `sniffer lists [--for N] [--try LIST --from ADDRESS] [--json]`                                                                      | Refreshes the lists that are due, and prints each one's age, records and last error                                                                                                                                |
| `sniffer rules [--json]`                                                                                                            | Lists each kept hide rule with its number, and whether it is off                                                                                                                                                   |
| `sniffer unhide KIND RULE [--json]`                                                                                                 | Removes the kept hide rule for that address, block, network, organization, type, country or port, as a hidden peer's rule names it                                                                                 |
| `sniffer type ADDRESS... [--json]`                                                                                                  | Prints each IPv4 or IPv6 address's IP type, and whose list matched                                                                                                                                                 |
| `sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...] [--json]`                         | Captures for N seconds, then prints each peer's IP type, hiding peers by your rules                                                                                                                                |
| `sniffer ping (ADDRESS \| --peer ADDRESS) [--count N] [--timeout MILLISECONDS] [--json]`                                            | Sends ICMP echoes to an IPv4 or IPv6 address, or to a peer in your history, one a second, and prints each answer and the times                                                                                     |
| `sniffer traceroute ADDRESS [--hops N] [--timeout MILLISECONDS] [--json]`                                                           | Sends ICMP echoes to an IPv4 or IPv6 address with a hop limit that rises one hop at a time, and prints each hop's address and times                                                                                |
| `sniffer logs [--follow] [--json]`                                                                                                  | Prints Sniffer's log of when its parts started, stopped or failed, and keeps printing new lines with `--follow` until Ctrl+C                                                                                       |
| `sniffer completion powershell`                                                                                                     | Prints a PowerShell script that completes sniffer's commands, options and known values                                                                                                                             |

With no command, Sniffer prints the help.

## Every command

- An option is its name, a space, and its value, such as `--for 60`, and `--for=60` is refused.
- A value can't start with `--`, and an option given twice is refused.
- `--for N` takes whole seconds, `--for 0` stops after the first frame, and a number too long for Sniffer's clock is refused.
- `watch --save FILE` takes a path ending in `.csv` or `.json`, in any case, and any other ending is refused before capturing, while `analyse --save NEW` takes any new name.
- `adapters`, `status`, `watch` and `record` stop with an error when the capture service doesn't start within 30 seconds.
- Without `--for`, `watch` and `record` run until you press Ctrl+C.
- Closing the console window stops `watch` and `record` through the same shutdown, so they save what they hold.
- In `watch` and `record`, typing `pause` or `resume` and pressing Enter pauses or resumes the capture, and any other line is a note in `record`.
- `--adapter ID` takes an ID from `sniffer adapters`, in any case, with or without Npcap's `\Device\NPF_` prefix, or `automatic` for Automatic.
- `--device HARDWARE` takes a hardware address in any common form, such as `A4:FC:77:01:02:03`, `a4-fc-77-01-02-03`, `a4fc.7701.0203` or `a4fc77010203`, in any case, or `all` for every device.
- `--process NAME` takes a program's file name as Task Manager's Details tab shows it, such as `cs2.exe`, in any case, with or without `.exe`, and a name of spaces alone is refused.
- An argument that isn't text is refused, so Sniffer never opens a file under a name other than the one you gave.
- Without `--adapter`, `devices`, `status`, `watch` and `record` use the adapter `sniffer choose` remembered, or Automatic, while `types` always uses Automatic.
- `--peer PEER`, in `label`, `note`, `list` and `peer`, takes an IPv4 or IPv6 address, one of your labels, in any case, or a row number from `sniffer history`, counting from 1.
  Sniffer tries an address first, then a label, then a row number, so a label that is a number names its peer, not that row.
  A label two peers share stops the command with nothing changed, names both addresses, and exits with 3.
- `--peer ADDRESS`, in `ping`, takes an IPv4 or IPv6 address.
- `--count N` takes a whole number of 1 or more, and `--timeout MILLISECONDS` a whole number of milliseconds, 1 or more.
- `--hops N` takes a whole number from 1 to 255, the largest a hop limit can be.
- A value with spaces goes in quotes, such as `--text "Friend from GTA"`.
- `--replace`, `--check` and `--follow` take no value, and `--from FILE` takes a path to a text file.
- `--json` takes no value, and a command whose usage names it prints one JSON object on one line instead of its text, or, for `ping`, `traceroute`, `logs` and `watch`, one JSON object per line as they go.
- `record` doesn't take `--json`, and refuses it as an unknown option.
- In JSON, keys are the names `watch --save FILE.json` uses for the same values, and values are raw as there: numbers for bytes and packets, RFC 3339 UTC for times, decimal numbers for seconds, and `null` for a value Sniffer doesn't hold.
- A new version of Sniffer adds keys and never renames or removes one, so a reader ignores keys it doesn't know.
- The JSON samples on this page come from tests, spread over lines for reading.

## Exit codes

| Code | Means                                                     |
| ---- | --------------------------------------------------------- |
| 0    | The command did what it says                              |
| 1    | It couldn't, and said why                                 |
| 2    | The command line was wrong, and Sniffer printed its usage |
| 3    | A label names more than one peer, and nothing changed     |

A wrong command line and a failure print to the error output.
With `--json` anywhere on the command line, that error is one JSON object, as the next section says.
A problem with Npcap, the adapter or the capture shows in the frame, on the normal output.
What each message means is in [troubleshooting.md](../help/troubleshooting.md).

## Errors in JSON

With `--json`, a failure writes `{"error":{"code":"...","message":"..."}}` and a line break to the error output, and the exit code stays the one above.
The message is the sentence Sniffer prints without `--json`, and the code is one of these stable names:

| Code               | Exit code | Means                                                                              |
| ------------------ | --------- | ---------------------------------------------------------------------------------- |
| `usage`            | 2         | The command line was wrong, and the message ends with the command's usage          |
| `unable`           | 1         | Sniffer couldn't do it, and the message says why                                   |
| `service_stopped`  | 1         | A service Sniffer waited for stopped, such as the capture service                  |
| `notebook_problem` | 1         | Sniffer couldn't read your labels, notes and lists                                 |
| `late`             | 1         | A service didn't answer in time, such as a capture that didn't start in 30 seconds |
| `ambiguous_peer`   | 3         | `--peer` named a label that more than one peer has, and the message lists them     |
| `interrupted`      | 1         | You pressed Ctrl+C or closed the window before Sniffer was ready                   |
| `reported`         | 1         | Sniffer couldn't do all of it, and the JSON on the normal output says why          |

A test fails when this table and Sniffer's failures differ.

From a test run of `sniffer help --for 10 --json`:

```text
{"error":{"code":"usage","message":"Unknown option --for.\u000aUsage: sniffer help [COMMAND] [--json]"}}
```

## Help

### `sniffer help`

Usage: `sniffer help [COMMAND] [--json]`

With no command, it lists every command with its usage and what it does.
With a command's name, it prints that command's usage, what it does, an options table with the columns Option, Takes, Default and Does, and its examples.
A name that isn't a command is refused with 2, with the list of commands.
A test fails when this page's Commands table, usage lines, Options tables or Examples blocks differ from what the commands hold.
With `--json`, it prints `commands`, each with its `name`, `usage` and `summary`, or with a command's name, that command's `name`, `usage`, `summary`, `options`, each with its `option`, `takes`, `default` and `does`, and `examples`.

From a test run of `sniffer help watch`:

```text
sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]

Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state

Options:
  Option     Takes           Default                                         Does
  --adapter  ID              The adapter sniffer choose saved, or Automatic  Uses this adapter, an ID from sniffer adapters in any case, or automatic
  --for      N               none                                            Stops after this many whole seconds, and runs until you press Ctrl+C without it
  --numbers  REPORT          none                                            Shows each peer's session kind, state and time stayed from this analyser report
  --columns  players or all  players                                         Shows the players' columns, or every column the table holds
  --save     FILE            none                                            Writes the table to this .csv or .json file each time it prints a frame
  --process  NAME            none                                            Counts only this program's packets, named as Task Manager's Details tab shows it

Examples:
  sniffer watch
  sniffer watch --for 60 --save peers.csv
  sniffer watch --columns all
  sniffer watch --process cs2.exe
```

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer help
sniffer help watch
sniffer help watch --json
```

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
  "summary": "Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state",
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

Usage: `sniffer about [--json]`

Prints Sniffer's version, its copyright holder and license, and credits the data it reads, and starts no capture.
With `--json`, the license is its SPDX name.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer about
sniffer about --json
```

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

## Capture

### `sniffer adapters`

Usage: `sniffer adapters [--json]`

From a real run, with some rows left out:

```text
ID                                      Name                                       IPv4 addresses      Automatic
{64573AB2-8F09-4D1C-9149-54BCD87CF97D}  Hyper-V Virtual Ethernet Adapter           172.22.160.1/20
{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}  Intel(R) Wi-Fi 6 AX201 160MHz              192.168.1.17/24     This PC
{5F6D7EB5-C054-4B7F-BDE6-06AD4C77DA12}  Microsoft Wi-Fi Direct Virtual Adapter     169.254.217.144/16
LOOPBACK                                Adapter for loopback traffic capture       127.0.0.1/8
```

The Automatic column names why Automatic picks that adapter: `This PC`, `Mobile Hotspot` or `Internet Connection Sharing`.
It captures nothing.
With `--json`, it prints `adapters`, each with its `id`, `name`, IPv4 `addresses` and `is_automatic`, the `automatic` adapter or `null`, and `capture`, the object `sniffer status --json` prints.
When Npcap can't list the adapters, `adapters` is empty, and it exits with 1 and writes the error `reported`.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer adapters
sniffer adapters --json
```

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
      "Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile Hotspot, 192.168.137.0/24",
      "Stopped",
      "0 peers"
    ]
  }
}
```

### `sniffer devices`

Usage: `sniffer devices [--adapter ID] [--json]`

From a real run, with made-up addresses:

```text
Hardware address   Address               Maker    Seen by
02:00:00:00:00:01  192.168.1.1, fe80::1  Unknown  neighbour table
02:00:00:00:00:02  192.168.1.61          Unknown  neighbour table
```

It reads Windows' neighbour table for the adapter's interface, the Mobile Hotspot client list while a hotspot runs, and the devices a capture saw send, and merges them by hardware address.
It sends no ARP request, ping or scan, starts no capture, and works while no capture runs.
The Seen by column names `Mobile Hotspot`, `neighbour table` and `captured packets`, in the order they named the device.
`Unknown` stands in for an address no source named, and for a maker the IEEE list does not name; `sniffer lists` downloads that list.
A known maker prints with its source, as `Nokia Shanghai Bell Co., Ltd., from IEEE ieee-oui, 2026-11-09`.
When it has no adapter to read, it prints the frame's reason and exits with 1.
A row from the neighbour table stays while Windows keeps it, so a device that has not exchanged a packet with this PC recently may be missing.
With `--json`, it prints `devices`, each with its `hardware` address, `addresses`, `maker` with its source, and whether the neighbour table, Mobile Hotspot or captured packets named it, the `problems` it met reading them, and `capture`, the object `sniffer status --json` prints.
With no adapter to read, `devices` is empty and it exits with 1.

#### Options

| Option      | Takes | Default                                        | Does                                                                     |
| ----------- | ----- | ---------------------------------------------- | ------------------------------------------------------------------------ |
| `--adapter` | `ID`  | The adapter sniffer choose saved, or Automatic | Uses this adapter, an ID from sniffer adapters in any case, or automatic |
| `--json`    | none  | none                                           | Prints one JSON object instead of text                                   |

#### Examples

```text
sniffer devices
sniffer devices --adapter automatic
sniffer devices --json
```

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
      "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.",
      "Stopped",
      "0 peers"
    ]
  }
}
```

### `sniffer status`

Usage: `sniffer status [--adapter ID] [--json]`

Prints one frame with the state `Stopped`, and exits with 0 when Sniffer can capture, or 1 when it can't.
With `--json`, it prints the frame's values: `npcap`, one of `checking`, `ready`, `missing`, `broken` and `outdated`, with its `npcap_version` and `npcap_access`, the `adapter` with its `id`, `name`, `network` and `origin`, or `null`, `mirroring`, `device`, `process`, `state`, one of `stopped`, `capturing`, `paused` and `failed`, the counts of the summary line, and `lines`, the frame's sentences.
When Sniffer can't capture, it prints the same object, exits with 1, and writes the error `reported`.

#### Options

| Option      | Takes | Default                                        | Does                                                                     |
| ----------- | ----- | ---------------------------------------------- | ------------------------------------------------------------------------ |
| `--adapter` | `ID`  | The adapter sniffer choose saved, or Automatic | Uses this adapter, an ID from sniffer adapters in any case, or automatic |
| `--json`    | none  | none                                           | Prints one JSON object instead of text                                   |

#### Examples

```text
sniffer status
sniffer status --adapter automatic
sniffer status --json
```

From a test run of `sniffer status --json` on a PC whose Mobile Hotspot is on:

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
    "Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile Hotspot, 192.168.137.0/24",
    "Stopped",
    "0 peers"
  ]
}
```

### `sniffer check`

Usage: `sniffer check [--adapter ID] [--for N] [--json]`

Checks the setup from real state and prints each problem with what to do about it, then exits with 0 when it found nothing wrong, and with 1 when it found one problem or more.
Without `--for`, it starts no capture: it reads Npcap, the adapter list, the adapter Automatic picks or `--adapter` names, and, for a console adapter, the devices Windows names on its network.
With `--for N`, it also captures for N seconds on that adapter, then checks the console and the peers the capture kept.
It also reads the Wi-Fi signal of the adapter that reaches the internet, and prints it on its own line when that adapter is Wi-Fi.
It changes nothing in Windows, and a problem that points to a Windows setting names its page, which you open yourself.

From a test run on a PC whose only adapter is its Wi-Fi:

```text
Checked Npcap, the adapters and console sharing.
1 problem found.
Add --for N to capture N seconds and check the console and the peers too.

1. Console sharing is off
   Windows reports no Mobile Hotspot or Internet Connection Sharing adapter, so Sniffer would capture this PC's own traffic, never a console's.
   What to do: for a console on Wi-Fi, turn on Mobile Hotspot in Windows: Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot); for a console on a cable, turn on Internet Connection Sharing in Windows: Network Connections, the adapter with internet, Properties, Sharing. Sniffer never changes either.
```

With nothing wrong and no `--for`, it prints the first line, `Nothing wrong found.` and the line that adds `--for N`.

From a test run of `sniffer check --for 1`, where Windows names the console's hardware address but the console sent no packet:

```text
Checked Npcap, the adapters and console sharing, and a capture of 1 second.
1 problem found.
No players show.

1. No console sent a packet Sniffer keeps
   No device on Microsoft Wi-Fi Direct Virtual Adapter #2 (Mobile Hotspot) sent a game packet while Sniffer captured. Windows names 1 device: 28:6F:B9:01:02:03.
   What to do: start an online game on the console, then run sniffer check --for N again.
```

| Problem                                       | Found from                                                                                                           |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Npcap is missing, too old or can't load       | Npcap's state, as `sniffer status` reads it                                                                          |
| The adapters can't be listed                  | The adapter list, as `sniffer adapters` reads it                                                                     |
| Console sharing is off                        | No adapter holds Mobile Hotspot's or Internet Connection Sharing's address, with or without an internet connection, and what Windows says about starting Mobile Hotspot |
| The adapter you chose is wrong                | It isn't there, has no IPv4 address, or isn't the one the console joins while another adapter is                     |
| No device on the console's adapter            | Windows' neighbour table and Mobile Hotspot's client list name none; with `--for`, also that none sent a game packet |
| The adapter went away, or the capture stopped | The capture's state, with `--for`                                                                                    |
| Traffic Sniffer can't turn into a peer        | The IPv6 and Teredo packets Sniffer counts but can't name a peer for, when no player shows                           |
| One device only                               | `sniffer choose --device` left out every other device's packets, or the adapter's packets carry no hardware address  |
| Every peer hidden                             | Your hide rules hide every peer the capture kept                                                                     |
| Every peer a server                           | Every shown peer's settled IP type is Game server, Relay or Hosting                                                  |

With `--for`, the second line also says whether players show.
A peer shows as a player when no rule hides it and its IP type isn't a settled Game server, Relay or Hosting, as [ip-types.md](../concepts/ip-types.md) says, so a peer whose type is still provisional counts as one.
The last four problems are looked for only when no player shows.
When nothing is wrong and no player shows, it prints what the capture kept, as `watch` does, and tells you to start an online game on the console.
The capture time is yours, since no number in the source says how long a game takes to show its peers.
What each problem means and what fixes it is in [troubleshooting.md](../help/troubleshooting.md#the-setup-check).
With `--json`, it prints `capture_seconds`, `null` without `--for`, `peers_shown`, the peers that aren't known servers, `null` when no capture ran, and `problems`, each with its `title`, `why`, `what_to_do`, and its `kind`, one of `npcap`, `adapters_unlisted`, `sharing_off`, `wrong_adapter`, `adapter_went_away`, `capture_failed`, `no_console_seen`, `unread_traffic`, `device_filter`, `every_peer_hidden` and `only_servers`.
Each `why` is the same text the text output prints under its title, built once for both.
When packets arrived from internet addresses before any device sent to them, `No console sent a packet Sniffer keeps` adds to its `why` how many came, such as `26 packets came from internet addresses no device had sent to yet.`, and Sniffer leaves those packets out of the peers.
With a problem, it exits with 1 and writes the error `reported`.

When Mobile Hotspot is off and the PC has internet, `Console sharing is off` adds to its `why` what Windows says about starting it, from `NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile` for the connection that reaches the internet.
Each of Windows' eight capability values has its own sentence and its own next step, and a value this Sniffer doesn't know is quoted with its number.
When Windows allows Mobile Hotspot, the `why` also says whether Windows' no-connections timeout is on, read with `NetworkOperatorTetheringManager.IsNoConnectionsTimeoutEnabled`.
With the timeout on, Windows turns Mobile Hotspot off by itself 5 minutes after the last device leaves.

The Wi-Fi signal line shows the percentage in `wlanSignalQuality`, which Windows' Native Wi-Fi API gives through `WlanQueryInterface`.
A value of 0 means a signal of -100 dBm, and a value of 100 means -50 dBm.
The line comes from the Wi-Fi interface of the connection that reaches the internet, so a wired connection prints no line and has `null` for `wifi_signal`.
When location access is off, Windows refuses the read, and the line says so and names the Windows setting.
In `--json`, `wifi_signal` is `null` or an object with the `percent`, the `source` and the `problem`, where `percent` is `null` when Windows gave none and `problem` is `null` when it did.

#### Options

| Option      | Takes | Default                                        | Does                                                                         |
| ----------- | ----- | ---------------------------------------------- | ---------------------------------------------------------------------------- |
| `--adapter` | `ID`  | The adapter sniffer choose saved, or Automatic | Uses this adapter, an ID from sniffer adapters in any case, or automatic     |
| `--for`     | `N`   | none                                           | Also captures this many whole seconds, then checks the console and the peers |
| `--json`    | none  | none                                           | Prints one JSON object instead of text                                       |

#### Examples

```text
sniffer check
sniffer check --for 30
sniffer check --for 30 --json
```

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
      "why": "Windows reports no Mobile Hotspot or Internet Connection Sharing adapter, so Sniffer would capture this PC's own traffic, never a console's.",
      "what_to_do": "for a console on Wi-Fi, turn on Mobile Hotspot in Windows: Settings, Network and internet, Mobile hotspot (ms-settings:network-mobilehotspot); for a console on a cable, turn on Internet Connection Sharing in Windows: Network Connections, the adapter with internet, Properties, Sharing. Sniffer never changes either."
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

### `sniffer watch`

Usage: `sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]`

Prints the frame when something changed.
Sniffer checks the frame at most once a second, so a change shows in the next frame, at most a second later.
It checks on a one-second beat that the time it takes to print a frame doesn't push later, and after a pause longer than a second the beat starts again at the resume.
At a `--for` deadline above zero it takes one last snapshot, and prints that frame when the text changed.
A peer's row growing older on its own doesn't count as a change.
Before its first frame, `watch` reads the lists Sniffer cached, so a city, type or maker those lists know shows at once.
When someone on the network may be ARP spoofing, the frame that first sees it ends with a `Warning:` line for each case, and later frames leave it out, as [capture.md](../concepts/capture.md#the-arp-spoofing-warning) says.
When an alert you switched on with `sniffer alerts` happens, the frame that first sees it ends with an `Alert:` line for each, after any `Warning:` lines, and later frames leave it out, as [alerts.md](../guides/alerts.md) says.
Each such alert also raises a Windows notification, and when Windows won't show it, the frame says why in one sentence, once for each reason.

When standard output is a console, `watch` draws each frame over the last one, on the console's alternate screen.
When it ends, it switches back to the main screen and prints the last frame there, so the frame stays in the window.
A frame taller than the window scrolls on the alternate screen, so the window shows its last lines.
When you redirect the output to a file or a program, or add `--json`, `watch` prints each frame after the last one, with a blank line between frames.

```text
Npcap 1.88, captures as a standard user
Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24
No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.
Capturing, run 1, kernel drops 0
2 peers
Watching A4:FC:77:01:02:03, Sony Interactive Entertainment Inc.
Your line: 14 ms delay, 1.2 ms jitter, 3 of 600 lost, to 1.1.1.1
Device 192.168.1.17, Intel Corporate, from IEEE ieee-oui, 2026-11-09
State  Address         Country  Network           Packets/s      Last packet  Seen before
new    74.125.250.129  US       Google LLC        19 in, 19 out  1 s          Never
       162.159.207.0   US       Cloudflare, Inc.  19 in, 19 out  1 s          4
```

| Line      | Shows                                                                                                                                                                         |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Npcap     | Its version, and whether a capture asks for administrator approval                                                                                                            |
| Adapter   | Its name, why Sniffer picked it, and its network                                                                                                                              |
| Mirroring | `Mirroring: on`, only while `sniffer choose --mirror on` has the adapter open in promiscuous mode                                                                             |
| Notice    | Why Sniffer captures this PC, that a console adapter appeared, or that Windows doesn't report address changes                                                                 |
| State     | `Stopped`, `Capturing, run N`, with kernel drops once Npcap reports them, `Paused, run N`, `Paused by you, run N` or `Stopped, run N`                                         |
| Lobby     | With `--numbers REPORT`, when the current lobby started and how many players are in it, once a player joined                                                                  |
| Your line | Your own last delay and jitter, this session's lost echoes out of the ones sent, and the target, once an echo has run                                                         |
| Peers     | How many, with the packets and distinct addresses from before your console sent to them, those left out past 20000 peers, and those left out because another device sent them |
| Watching  | The chosen device and its maker, once `sniffer choose --device` names one, and the process `--process` names                                                                  |
| Devices   | Each device on the PC's side, in the order it first sent, with its maker when the IEEE list names one                                                                         |
| Table     | Each shown peer in the order it first appeared, in the columns `--columns` chooses                                                                                            |

With a device chosen, the Watching line names it and its maker, and the Peers line counts the packets from every other device only when there are some.
A chosen device counts in both directions, and a datagram with no hardware address never matches, so the frame adds the sentence `This adapter's packets carry no hardware address, so Sniffer can't tell the devices apart.`.
The Peers line also counts the IPv6 and Teredo packets Sniffer can't read, each only when it isn't 0.
The Your line line shows the last round-trip time and the RFC 3550 jitter over consecutive answers, with the session's lost echoes out of the echoes sent, and the target from `Sniffer.sqlite`, `1.1.1.1` by default.
No command changes the target yet.
Before the first answer it says `no answer yet`; while no echo has been lost it says `no echoes lost`, and after one is lost it keeps both counts, as `3 of 600 lost`.
A frame waits until the line has sent the echo a run's start or resume asks for, which waits up to 4 seconds for its answer, and the line appears only once an echo has run.
Sizes count 1,000 bytes to a kilobyte, and a country, city or network with no match says `Unknown`.
A device on the PC's side gets a line above the table, as `Device 192.168.1.17, Intel Corporate, from IEEE ieee-oui, 2026-11-09`, or the address alone when no maker is known; a peer never does, since its hardware address never crosses a router.
With `--numbers REPORT`, the Lobby line, such as `Lobby since 2026-11-17 22:25:58 UTC, 24 players`, counts the players that are joined, and its time is when the lobby's first player sent its first packet, as [peers.md](../concepts/peers.md#players-in-the-lobby) says.
When addresses of the lobby have no direct link, the line names them after the players, as `Lobby since 2026-11-18 10:57:53 UTC, 27 players and 2 with no direct link`.
Peers a kept hide rule hides stay out of the table, and `watch` prints how many they are and names each one's rule under it, as `types` does.

`watch` ends at its `--for` deadline with 0, and with 1 when the capture stops or fails, or when the last history save fails.
Ctrl+C stops it through the same shutdown, so it saves what it holds.
Type `pause` and press Enter to close the capture run and freeze the table and its timers, and type `resume` and press Enter to carry on in the same session with the same peers, counts and history.
Each takes effect as soon as you press Enter, not at the next frame.
While you paused it, the state line says `Paused by you, run N`, and an adapter that comes back does not resume it.
While it is paused, the table reads at the moment you paused, so each Last packet age and each rate stands still, and the frame prints once and then not again until you resume.
While the adapter is gone, it keeps waiting, and says `Paused, run N: the adapter went away, and Sniffer goes on when it comes back`.

#### Players columns

By default, and with `--columns players`, the table shows these columns:

| Column      | Shows                                                                                                                         |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------- |
| State       | `new` for a peer that appeared or joined since the last frame, `left` for one that left since it, or nothing                  |
| Address     | The peer's IPv4 or IPv6 address, never cut                                                                                    |
| Country     | The peer's country code, or `Unknown`                                                                                         |
| Network     | The network's name without its AS number, cut to 24 characters with `…`, or `Unknown`                                         |
| Packets/s   | The packets from the peer and to it in the last whole second, as `19 in, 18 out`                                              |
| Last packet | How long ago the peer's last packet passed, as `3 s`, `2 min`, `1 h` or `2 d`                                                 |
| Seen before | How many earlier sessions in `History.sqlite` the peer appeared in, `Never` for none, or `Unknown` when history can't be read |
| Label       | Your label for the peer, cut to 16 characters with `…`, a column shown only once one peer has a label                         |
| Process     | On this PC's own traffic, the program behind the peer, a column shown only once one peer has one                              |

A mark lasts one printed frame, with no timer, so the next frame leaves it out.
The table writes each unit as its symbol, so `3 s` means 3 seconds, and `sniffer peer` spells each value out.
On a console, the table fits the window's width, and when a line doesn't fit, it leaves out columns in this order: Label, Process, Seen before, Network and Last packet.
State, Address, Country and Packets/s always stay.
A lobby of 30 players with an IPv6 peer fits a window 120 characters wide without Label and Seen before.
A redirected run has no window, so it shows every column.

With `--numbers REPORT`, the rows form groups under the headings `Joined`, `Paused`, `New`, `Left` and `No direct link`, in that order, and each group keeps the order its peers first appeared in.
`New` holds the peers the session model hasn't seen yet, and the other headings are the states [peers.md](../concepts/peers.md) explains.
Services and relays leave the table for one line under it, such as `2 services and relays: 185.56.65.169, 185.56.65.171`, which names as many addresses as the width holds and counts the rest as `and 3 more`.
Without a report, Sniffer knows no session states, so the rows stay one list.
`sniffer peer` prints every other value Sniffer holds for a peer, with its source.

#### Every column

`sniffer watch --columns all` prints every column the table holds, in the order it first saw each peer, and a `Lookups` block under the frame.

```text
Country  City                       Address         Network                     Sent               Sent rate              Received            Received rate           Rate factor               Last packet   Hops  Type                     Owner     Organization      Label  Seen before  Note  Session     Stayed
US       Mountain View, California  74.125.250.129  Google LLC (AS15169)        912 B, 19 packets  19 packets/s, 912 B/s  1.1 kB, 19 packets  19 packets/s, 1.1 kB/s  1.0x packets, 1.0x bytes  1 second ago  14    Hosting, Google AS15169  Unlisted  Google LLC               Never              Unmeasured  Unknown
US       Toronto, Ontario           162.159.207.0   Cloudflare, Inc. (AS13335)  912 B, 19 packets  19 packets/s, 912 B/s  1.1 kB, 19 packets  19 packets/s, 1.1 kB/s  1.0x packets, 1.0x bytes  1 second ago  9     Hosting, Cloudflare      Unlisted  Cloudflare, Inc.         Never              Unmeasured  Unknown
```

Beyond the players columns, it adds each peer's city, totals, rates, rate factor, hops, IP type, owner, organization, note, session and time stayed.

The Sent rate and Received rate columns count the packets in the last whole second that ended, by each packet's own time, and say `0 packets/s, 0 B/s` when the peer was silent in that second.
The Rate factor column divides the peer's packets, and its bytes, in that same second, sent and received together, by the mean of the peers that spoke in it, and shows tenths as `4.0x packets, 4.1x bytes`, so `1.0x` is the session's own average.
A peer a hide rule hides is left out of the mean, and the column says `Unknown` when no peer spoke in that second.
Sniffer sets no cut-off for a high rate, since no source gives one, so the factor is always shown and you decide what is high.
When two or more players share one address, the Rate factor cell ends with `2 players`, since one address then carries every player's packets, and `sniffer peer` prints a `Players` line with the same count.
A cell with no factor shows `2 players` alone, and an address with one player shows nothing extra.
The Hops column counts the routers between the peer and you, from the hop limit, the IPv4 time to live or the IPv6 hop limit, of the packets the peer sent.
Each router lowers the limit by one, so Sniffer subtracts the limit from the nearest start value at or above it: 64, which IANA's IP Time to Live Parameter registry gives as the recommended default, 128, which Microsoft gives as the default of Windows' `DefaultTTL`, or 255, the largest the field holds.
A peer that sent with a limit of 50 is 14 hops away, and one that sent with 114 is 14 hops away from a start of 128.
The packets you send carry your own limit, so only the peer's count, and a peer that hasn't sent yet says `Unknown`.
The column keeps the last limit it saw, so when a later packet arrives with a different one it shows the new count and `, 1 change`, then `, 2 changes`, and so on, because a change means the route changed.
A limit also differs when the peer's own start value differs, so a count only says how far away a peer probably is, not the path it took.
`peer` prints the same count as a `Hops` line with the limit and start value behind it, and the saved table and `--json` carry `hop_limit`, `hops` and `hops_changes`.
The count lives in the session only, so `History.sqlite` doesn't keep it.
The Session column says `Unmeasured`, and with `--numbers REPORT`, an analyser's report, it shows each peer's kind and state, such as `Player, joined`, `Player, left, 1 rejoin`, `Unconfirmed, joined`, `Unconfirmed, no direct link`, `Service, joined` or `Relay, joined`, and `New` for a peer the model hasn't seen yet, as [peers.md](../concepts/peers.md) says.
With `--numbers REPORT`, the `Stayed` column adds the time the peer stayed this session, summed over its stays, so time away is left out; without a report it says `Unknown`.
The `Seen before` column counts the sessions in `History.sqlite` before the one being captured, read once when the peer first appears, so it does not change when the current session saves.
A peer in no earlier session says `Never`, and `Unknown` means history could not be read.
The `Note` column shows the note `sniffer note` saved for the peer, the same text `sniffer peer` prints after `Note:`, and stays empty without one.
Under the frame, `--columns all` adds a `Lookups` block with each peer's organization and hostname once RDAP and reverse DNS answer.

```text
Lookups
  1.1.1.1  APNIC Research and Development  one.one.one.one, verified
```

#### Watching one process

On this PC's own traffic, Sniffer names the program behind each peer: the Process column holds the file name Windows gives the process that owns the UDP port the peer's latest packet used, such as `cs2.exe`.
It reads Windows' table of UDP ports and their owners, and the list of running processes, once a second while the capture runs and at once when this PC sends from a port the last reading lacked.
A packet that only arrives never makes Sniffer read the tables again, so it waits for the next reading.
A console's traffic comes from the console, not from a process on the PC, so its peers have no process.

`sniffer watch --process NAME` and `sniffer record FILE --process NAME` count only that program's packets, and the Watching line says `Watching only NAME's traffic`.
While no process of that name runs, the capture pauses and the state line says `Paused, run N: NAME isn't running, and Sniffer goes on when it starts`; within a second of the program starting, a new run resumes the same session.
The Peers line counts the packets of every other process as `N packets from other processes left out`, only when there are some.
A pause you typed wins: the program starting doesn't resume it, as an adapter that comes back doesn't.
On a console adapter no packet has a process, so Sniffer counts every packet and says `Only this PC's own traffic names a process, so Sniffer counts every packet here, not only NAME's`.
When Windows refuses to list the ports or processes, the frame says `Sniffer couldn't read which process owns each port: REASON`, keeps capturing, and keeps the state it had until a reading works.

#### Streaming JSON

`sniffer watch --json` prints one line of JSON each time the frame would have changed, instead of the frame, so a program that reads the lines gets one for each `revision` and none for a second that changed nothing.
Each line is a whole view, never a change, so a reader that misses a line loses nothing.
A line holds the `revision`, which only rises, the `time` it was taken, the `capture`'s values as `sniffer status --json` prints them, the `line`, which is `null` until an echo has run, the `lobby`, and `peers`, the rows `--save FILE.json` writes.
The `lobby` holds its `since` time, its `players` and `no_direct_link`, the addresses of the lobby with no direct link, and is `null` without `--numbers` or before a player joined.
The `line` holds its `target`, the echoes it `sent` and `lost`, the last `delay` and the `jitter` in seconds, and `null` for a value it doesn't hold.
`--json` works with `--save` and `--for`, and typing `pause` and `resume` still works.
Warnings and alerts raise their Windows notifications and print no line of their own.

From a test run of `sniffer watch --for 3 --json`, cut to its first line, before a peer is heard:

```jsonl
{"revision":1,"time":"2026-11-07T12:00:00Z","capture":{"npcap":"ready","npcap_version":"1.86","npcap_access":"standard_user","adapter":{"id":"{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}","name":"Intel(R) Wi-Fi 6 AX201 160MHz","network":"192.168.1.0/24","origin":"this-pc"},"mirroring":"off","device":"all","process":null,"state":"capturing","peers":0,"other_devices":0,"other_processes":0,"packets_before_console_sent":0,"addresses_before_console_sent":0,"left_out":0,"unread_ipv6":0,"unread_teredo":0,"lines":["Npcap 1.86, captures as a standard user","Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24","No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.","Capturing, run 1","0 peers"]},"line":{"target":"1.1.1.1","sent":1,"lost":0,"delay":0.014,"jitter":0},"lobby":null,"peers":[]}
```

With `--numbers REPORT`, once players joined, the `lobby` reads like this:

```json
{ "lobby": { "since": "2026-11-17T22:25:58.84Z", "players": 24, "no_direct_link": 0 } }
```

#### Saving the table

`sniffer watch --save FILE` writes the same rows, in the same order, to `FILE` each time it prints a frame.
`.csv` writes RFC 4180 with CRLF line ends and a header row, and a field with a comma, quote or line break is quoted with its quotes doubled.
`.json` writes one array of objects with the same names as keys.
A CSV cell that starts with `=`, `+`, `-` or `@` gets a leading `'`, so a hostile hostname or label cannot run as a spreadsheet formula.
The `process` column names the process that sent or received the peer's latest packet when Sniffer captures this computer, as the Process column of `watch` does, and is empty in CSV and `null` in JSON for a console's peers.
A value the row does not hold is empty in CSV and `null` in JSON, and every value is raw: bytes and packets are numbers, and times, including each source's date, are RFC 3339 UTC, with a fraction only when the time has one.
A source is the list or lookup that gave a value, such as `DB-IP dbip-country-lite`, `RDAP` or `reverse DNS`.
Hidden peers stay out, as they do in the frame.
The file is replaced atomically, so it is whole when `watch` ends.
A save that fails stops `watch` with the file and the system's reason.
The header names every column the engine holds for a row, and [engine-api.md](../development/engine-api.md) explains each.

From a test capture of two peers:

```text
address,country,country_source,country_source_date,sent_bytes,sent_packets,sent_smallest_packet,sent_largest_packet,sent_rate_packets,sent_rate_bytes,sent_packets_peak,sent_packets_peak_bytes,sent_packets_peak_at,sent_bytes_peak_packets,sent_bytes_peak,sent_bytes_peak_at,received_bytes,received_packets,received_smallest_packet,received_largest_packet,received_rate_packets,received_rate_bytes,received_packets_peak,received_packets_peak_bytes,received_packets_peak_at,received_bytes_peak_packets,received_bytes_peak,received_bytes_peak_at,remote_ports_first,remote_ports_last,remote_ports_between,remote_ports_has_more,remote_ports_changes,local_ports_first,local_ports_last,local_ports_between,local_ports_has_more,local_ports_changes,received_gap_count,received_gap_smallest,received_gap_lower_quartile,received_gap_median,received_gap_upper_quartile,received_gap_largest,hop_limit,hops,hops_changes,last_packet,region,city,place_source,place_source_date,network_number,network_name,network_source,network_source_date,type,matched_kind,matched_name,matched_network,is_type_stale,is_provisional,classification_source,classification_source_date,organization,organization_source,organization_source_date,hostname,is_hostname_verified,hostname_source,hostname_source_date,label,owner,process,session_kind,session_state,session_rejoins,session_first_seen,session_last_seen,session_last_rejoin,session_stayed_seconds
81.2.69.160,GB,DB-IP dbip-country-lite,2026-11-11T00:00:00Z,100,1,100,100,0,0,1,100,2026-11-07T11:58:00Z,1,100,2026-11-07T11:58:00Z,0,0,,,0,0,,,,,,,6672,6672,,false,0,6672,6672,,false,0,,,,,,,2026-11-07T11:58:00Z,,,,,20712,Andrews & Arnold Ltd,ip-location-db origin-asn,2026-11-11T00:00:00Z,unknown,nothing,,,false,true,,,,,,,,,,,unlisted,,,,,,,,,
198.51.100.7,,,,100,1,100,100,0,0,1,100,2026-11-07T11:58:00Z,1,100,2026-11-07T11:58:00Z,0,0,,,0,0,,,,,,,6672,6672,,false,0,6672,6672,,false,0,,,,,,,2026-11-07T11:58:00Z,,,,,,,,,local,list,IANA,,false,false,IANA iana,2026-11-11T00:00:00Z,,,,,,,,,unlisted,,,,,,,,,
```

#### Options

| Option      | Takes            | Default                                        | Does                                                                             |
| ----------- | ---------------- | ---------------------------------------------- | -------------------------------------------------------------------------------- |
| `--adapter` | `ID`             | The adapter sniffer choose saved, or Automatic | Uses this adapter, an ID from sniffer adapters in any case, or automatic         |
| `--for`     | `N`              | none                                           | Stops after this many whole seconds, and runs until you press Ctrl+C without it  |
| `--numbers` | `REPORT`         | none                                           | Shows each peer's session kind, state and time stayed from this analyser report  |
| `--columns` | `players or all` | players                                        | Shows the players' columns, or every column the table holds                      |
| `--save`    | `FILE`           | none                                           | Writes the table to this .csv or .json file each time it prints a frame          |
| `--process` | `NAME`           | none                                           | Counts only this program's packets, named as Task Manager's Details tab shows it |
| `--json`    | none             | none                                           | Prints one JSON object per line instead of text                                  |

#### Examples

```text
sniffer watch
sniffer watch --for 60 --save peers.csv
sniffer watch --columns all
sniffer watch --process cs2.exe
sniffer watch --for 60 --json
```

## Your labels, lists and notes

### `sniffer label`

Usage: `sniffer label --peer PEER [--text TEXT] [--json]`

Saves a peer's label, or clears it when `--text` is missing or holds only whitespace.
`--peer` takes an address, one of your labels or a row number from `sniffer history`, as [Every command](#every-command) says.

```text
> sniffer label --peer 203.0.113.7 --text "Friend from GTA"
Saved 203.0.113.7's label, Friend from GTA.
```

With `--json`, it prints the `peer` and its `label`, `null` once cleared.

#### Options

| Option   | Takes  | Default | Does                                                                                              |
| -------- | ------ | ------- | ------------------------------------------------------------------------------------------------- |
| `--peer` | `PEER` | none    | Names the peer: an IPv4 or IPv6 address, one of your labels, or a row number from sniffer history |
| `--text` | `TEXT` | none    | Saves this text as the label, and clears the label without it                                     |
| `--json` | none   | none    | Prints one JSON object instead of text                                                            |

#### Examples

```text
sniffer label --peer 203.0.113.7 --text "Friend from GTA"
sniffer label --peer 203.0.113.7
sniffer label --peer "Friend from GTA" --text Pal
sniffer label --peer 203.0.113.7 --text Friend --json
```

From a test run of `sniffer label --peer 203.0.113.7 --text Friend --json`:

```json
{ "peer": "203.0.113.7", "label": "Friend" }
```

### `sniffer note`

Usage: `sniffer note --peer PEER [--text TEXT] [--json]`

Saves a peer's note, or clears it when `--text` is missing or holds only whitespace.

```text
> sniffer note --peer 203.0.113.7 --text "Met in a heist"
Saved 203.0.113.7's note.
```

With `--json`, it prints the `peer` and its `note`, `null` once cleared.

#### Options

| Option   | Takes  | Default | Does                                                                                              |
| -------- | ------ | ------- | ------------------------------------------------------------------------------------------------- |
| `--peer` | `PEER` | none    | Names the peer: an IPv4 or IPv6 address, one of your labels, or a row number from sniffer history |
| `--text` | `TEXT` | none    | Saves this text as the note, and clears the note without it                                       |
| `--json` | none   | none    | Prints one JSON object instead of text                                                            |

#### Examples

```text
sniffer note --peer 203.0.113.7 --text "Met in a heist"
sniffer note --peer 203.0.113.7
sniffer note --peer 203.0.113.7 --json
```

From a test run of `sniffer note --peer 203.0.113.7 --json`:

```json
{ "peer": "203.0.113.7", "note": null }
```

### `sniffer list`

Usage: `sniffer list (--peer PEER --add LIST | --peer PEER --remove LIST | --add LIST --from FILE [--check]) [--json]`

Adds a peer to one of your lists, and `--remove LIST` takes the peer off that list.
`sniffer list --add LIST --from FILE` reads one IPv4 or IPv6 address per line, skips blank lines, and refuses anything else with its line number.

```text
> sniffer list --peer 203.0.113.7 --add Friends
Added 203.0.113.7 to Friends.
> sniffer list --add Friends --from addresses.txt
Added to Friends: 2 added, 0 kept, 0 replaced.
```

With `--json`, adding or taking off one peer prints the `peer`, the `list` and `is_listed`, whether the peer is on it now.
With `--from`, it prints the `list`, `is_check`, the `added`, `kept` and `replaced` counts, and `refused_lines`, the number of each line it refused, and still exits with 1 when it refused one.

#### Options

| Option     | Takes  | Default | Does                                                                                                          |
| ---------- | ------ | ------- | ------------------------------------------------------------------------------------------------------------- |
| `--peer`   | `PEER` | none    | Names the peer: an IPv4 or IPv6 address, one of your labels, or a row number from sniffer history             |
| `--add`    | `LIST` | none    | Adds the peer, or every address in the --from file, to this list                                              |
| `--remove` | `LIST` | none    | Takes the peer off this list                                                                                  |
| `--from`   | `FILE` | none    | Reads one IPv4 or IPv6 address per line from this text file, to add to the --add list                         |
| `--check`  | none   | none    | Reads the file as the real command would, prints what it would do and every refused line, and changes nothing |
| `--json`   | none   | none    | Prints one JSON object instead of text                                                                        |

#### Examples

```text
sniffer list --peer 203.0.113.7 --add Friends
sniffer list --peer 203.0.113.7 --remove Friends
sniffer list --add Friends --from addresses.txt
sniffer list --add Friends --from addresses.txt --check
sniffer list --peer 203.0.113.7 --add Friends --json
```

From a test run of `sniffer list --peer 203.0.113.7 --add Friends --json`:

```json
{ "peer": "203.0.113.7", "list": "Friends", "is_listed": true }
```

From a test run of `sniffer list --add Friends --from addresses.txt --check --json`, on a file whose second line isn't an address:

```json
{
  "list": "Friends",
  "is_check": true,
  "added": 1,
  "kept": 1,
  "replaced": 0,
  "refused_lines": [2]
}
```

### `sniffer choose`

Usage: `sniffer choose (--adapter (ID | automatic) | --device (HARDWARE | all) | --mirror (on | off)) [--json]`

`sniffer choose --adapter automatic` goes back to Automatic, and `sniffer set capture.adapter automatic` does the same, and Sniffer doesn't check that a chosen adapter exists until `status`, `watch` or `record` uses it.

```text
> sniffer choose --device A4:FC:77:01:02:03
Sniffer will count only the packets of A4:FC:77:01:02:03.
> sniffer choose --device all
Sniffer will count every device's packets.
```

`sniffer choose --device` saves the device beside the adapter for `watch`, `record` and `types`, and Sniffer accepts any hardware address whether it has been seen or not.
The chosen device's packets count in both directions, while the packets from every other device never reach the table, the feed, history or a recording.
`sniffer choose --device all` goes back to counting every device.

```text
> sniffer choose --mirror on
Sniffer will open the adapter in promiscuous mode, to hear what a switch mirrors to it.
> sniffer choose --mirror off
Sniffer will open the adapter without promiscuous mode.
```

`sniffer choose --mirror` saves the choice for `status`, `watch`, `record` and `check`, which opens the adapter in promiscuous mode from the next capture start, and the default is off.
It takes `on` or `off` in any case and refuses any other word.
Promiscuous mode only makes the adapter keep frames the network sends to it for other devices, so Sniffer still only listens.
Changing the choice during a capture applies to the packets after it and doesn't clear the table.
A link layer with no hardware address can't tell devices apart, so a chosen device counts none of its packets and `watch` says so.
With `--json`, it prints the `adapter`, `device` and `mirroring` it remembered, each `null` when you didn't give it.

#### Options

| Option      | Takes       | Default   | Does                                                                                              |
| ----------- | ----------- | --------- | ------------------------------------------------------------------------------------------------- |
| `--adapter` | `ID`        | Automatic | Remembers this adapter, an ID from sniffer adapters in any case, or automatic                     |
| `--device`  | `HARDWARE`  | all       | Counts only this device's packets, a hardware address in any common form, or all for every device |
| `--mirror`  | `on or off` | off       | Opens the adapter in promiscuous mode, to hear what a switch mirrors to it                        |
| `--json`    | none        | none      | Prints one JSON object instead of text                                                            |

#### Examples

```text
sniffer choose --adapter automatic
sniffer choose --device A4:FC:77:01:02:03
sniffer choose --mirror on
sniffer choose --adapter automatic --json
```

From a test run of `sniffer choose --adapter automatic --mirror on --json`:

```json
{ "adapter": "automatic", "device": null, "mirroring": "on" }
```

### `sniffer alerts`

Usage: `sniffer alerts [--new-peer (on | off)] [--listed-peer (on | off)] [--new-device (on | off)] [--line-loss (on | off)] [--json]`

```text
> sniffer alerts
Alert        State  Tells you when
new-peer     off    a new peer appears
listed-peer  off    a peer on one of your lists joins
new-device   off    a new device appears on the console's network
line-loss    off    your line starts losing packets
> sniffer alerts --listed-peer on --line-loss on
Sniffer will tell you when a peer on one of your lists joins.
Sniffer will tell you when your line starts losing packets.
```

`sniffer alerts` with no option lists the four alerts, and each one is off until you turn it on.
Each option takes `on` or `off` in any case and refuses any other word, and a refused word saves nothing.
With options it saves each switch you name and prints one sentence for it, and it leaves the alerts you don't name as they are.
The switches belong to this PC: they sit in the notebook, and `export` and `import` leave them out.
Only one Sniffer at a time can use your storage, so while `watch` or `record` runs, these commands say `Another Sniffer is using your storage. Close it and try again.`
With `--json`, it prints `alerts`, every alert or the ones you switched, each with its `name` and `is_on`.

#### Options

| Option          | Takes       | Default | Does                                                         |
| --------------- | ----------- | ------- | ------------------------------------------------------------ |
| `--new-peer`    | `on or off` | off     | Tells you when a new peer appears                            |
| `--listed-peer` | `on or off` | off     | Tells you when a peer on one of your lists joins             |
| `--new-device`  | `on or off` | off     | Tells you when a new device appears on the console's network |
| `--line-loss`   | `on or off` | off     | Tells you when your line starts losing packets               |
| `--json`        | none        | none    | Prints one JSON object instead of text                       |

#### Examples

```text
sniffer alerts
sniffer alerts --listed-peer on --line-loss on
sniffer alerts --json
```

From a test run of `sniffer alerts --json` after `sniffer alerts --line-loss on`:

```json
{
  "alerts": [
    { "name": "new-peer", "is_on": false },
    { "name": "listed-peer", "is_on": false },
    { "name": "new-device", "is_on": false },
    { "name": "line-loss", "is_on": true }
  ]
}
```

### `sniffer settings`

Usage: `sniffer settings [--json]`

```text
> sniffer settings
Setting          Value      Default    Source   Does
capture.adapter  automatic  automatic  default  The adapter that status, watch and record capture on
capture.device   all        all        default  The device whose packets count, or every device
line.target      1.1.1.1    1.1.1.1    default  The address your line pings once a second while a capture runs
lookups.enabled  on         on         default  Whether Sniffer asks RDAP and reverse DNS about a peer's address
```

It lists every setting that [settings.md](settings.md) names, with its value now, its default, and its source, which is `you` once the value differs from the default and `default` while it equals it.
It takes `--json` alone.
Only one Sniffer at a time can use your storage, so while `watch` or `record` runs, it says `Another Sniffer is using your storage. Close it and try again.`
With `--json`, it prints `settings`, each with its `name`, `value`, `default` and `source`.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer settings
sniffer settings --json
```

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
    }
  ]
}
```

### `sniffer set`

Usage: `sniffer set NAME VALUE [--json]`

```text
> sniffer set line.target 9.9.9.9
line.target is now 9.9.9.9.
> sniffer set lookups.enabled off
lookups.enabled is now off.
```

`NAME` is a setting's name, written exactly as `sniffer settings` lists it, and `VALUE` is what that setting takes.
It refuses a name it doesn't know and a value of the wrong kind, says what the setting takes, exits with 2, and changes nothing.
`sniffer choose` stays as a short way to set `capture.adapter` and `capture.device`, and `sniffer alerts` and `sniffer choose --mirror` keep the alert switches and mirroring.
A change applies to the next command that starts Sniffer, and not to one that is running.
While `lookups.enabled` is off, Sniffer sends no RDAP request and no reverse DNS query, and `sniffer details` says that lookups are off and exits with 1.
Only one Sniffer at a time can use your storage, so while `watch` or `record` runs, it says `Another Sniffer is using your storage. Close it and try again.`
With `--json`, it prints the setting's `name` and its `value` now.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer set line.target 8.8.8.8
sniffer set lookups.enabled off
sniffer set lookups.enabled off --json
```

From a test run of `sniffer set line.target 1.1.1.1 --json`:

```json
{ "name": "line.target", "value": "1.1.1.1" }
```

### `sniffer peer`

Usage: `sniffer peer --peer PEER [--json]`

```text
> sniffer peer --peer 203.0.113.7
203.0.113.7
Label: Friend from GTA
Note: Met in a heist
Lists: Friends
IP type: Local, IANA, from IANA iana, 2026-11-11
Owner: Unlisted, from the AS list built into sniffer.exe
Never seen.
```

`sniffer peer` prints each value it knows with the list or lookup that gave it and the date of that data, such as `Country: US, from DB-IP dbip-country-lite, 2026-11-09`; a value no list or lookup matched prints no line.
Beside the IP type it prints the peer's owner as `Owner: Company, from the AS list built into sniffer.exe`, in the words of the `Owner` column of `watch`, `Unlisted`, `Company` or `Party host`, and prints no owner line where it prints no IP type.
It prints the peer's zone as `Time zone: America/Chicago, from GeoNames cities5000, 2026-11-15` and its clock as `Local time: Saturday 6:00 AM, UTC-6, from Windows' time zone rules`, the way `details` does, and prints neither line for a peer City Lite names no city for, nor the second for a zone Windows doesn't know.
`sniffer peer` prints each saved join's ports as `Peer ports: first 3074, last 61234, between 50000 50001, 3 changes` and `Console ports: first 3074, last 3074, between none, 0 changes`, with `none` for a join saved before Sniffer kept ports and `and more` after the kept eight when a side used more.
`sniffer peer` prints each saved join's highest whole second for packets and for bytes, with that second's start, such as `Highest sent: 19 packets/s at 2026-11-07 14:58:01 UTC, 912 B/s at 2026-11-07 14:58:01 UTC`, and `none` for a join that never held a whole second.
It also prints the time between packets the peer received, such as `Time between packets: 16.6 ms median, 15.9 to 17.2 ms middle half, 2.1 ms smallest, 240 ms largest, over the last 64`, and `none` for a join with fewer than two received packets.
The figures are exact over the join's latest 64 gaps, and a packet whose time is before the previous one's adds a gap of 0.
For a peer in your history, it also prints how many sessions it shared in the last 24 hours, the last 7 days, the last 30 days and the last 365 days, and in all time, such as `Seen in 1 session in the last 24 hours, 1 in 7 days, 1 in 30 days, 1 in 365 days, 1 in all`.
A session counts in a period when the peer's last packet in it falls inside that period, counted back from now, and a session with more than one join counts once.
Once a peer is in your history, `sniffer peer` adds two columns, `Last session` for its newest session and `All time` for every session, with its rejoins, first and last seen, last rejoin and time stayed.

```text
> sniffer peer --peer 74.125.250.129
74.125.250.129
Label: none
Note: none
Lists: none
Seen in 2 sniffs, 3 joins, 1 rejoin, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:18:15 UTC
Seen in 2 sessions in the last 24 hours, 2 in 7 days, 2 in 30 days, 2 in 365 days, 2 in all
             Last session             All time
Rejoins      0                        1
First seen   2025-11-07 14:18:05 UTC  2025-11-07 14:16:25 UTC
Last seen    2025-11-07 14:18:15 UTC  2025-11-07 14:18:15 UTC
Last rejoin  Never                    2025-11-07 14:17:35 UTC
Time stayed  10 seconds               30 seconds
```

`Last session` is the peer's newest session in `History.sqlite`, and `All time` adds every stay, so time away is left out.
A peer that never rejoined says `Never` in `Last rejoin`.
Its per-join lines are left out here.
A peer in your history shows each join, and under it each direction's packet sizes:

```text
> sniffer peer --peer 203.0.113.7
203.0.113.7
Label: none
Note: none
Lists: none
Seen in 1 sniff, 1 join, 0 rejoins, first 2026-11-07 14:58:00 UTC, last 2026-11-07 14:58:14 UTC
  Sniff 1, from 2026-11-07 14:58:00 UTC to 2026-11-07 14:58:14 UTC, sent 96 B, 2 packets, received 60 B, 1 packet
  Peer ports: first 3074, last 3074, between none, 0 changes
  Console ports: first 3074, last 3074, between none, 0 changes
    Sent packet sizes: 48 B smallest, 48.0 B average, 48 B largest
    Received packet sizes: 60 B smallest, 60.0 B average, 60 B largest
  Time between packets: none
```

A direction with no packet says `none`, and a join saved before Sniffer kept packet sizes says `not recorded`.
With `--json`, it prints the `address`, `label`, `note` and `lists`, the `time_zone` with its source, `sighting`, the peer's row as `watch --save FILE.json` writes it with every column under [Saving the table](#saving-the-table), and `history`.
`history` is `null` for a peer never seen, or holds its counts, the `seen_` counts for the last 24 hours, 7, 30 and 365 days and all time, and `sessions`, one per join with the names `watch --save` uses for the same values.

#### Options

| Option   | Takes  | Default | Does                                                                                              |
| -------- | ------ | ------- | ------------------------------------------------------------------------------------------------- |
| `--peer` | `PEER` | none    | Names the peer: an IPv4 or IPv6 address, one of your labels, or a row number from sniffer history |
| `--json` | none   | none    | Prints one JSON object instead of text                                                            |

#### Examples

```text
sniffer peer --peer 203.0.113.7
sniffer peer --peer 1
sniffer peer --peer 203.0.113.7 --json
```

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
        "received_gap_largest": null,
        "hop_limit": null,
        "hops": null,
        "hops_changes": null
      }
    ]
  }
}
```

### `sniffer history`

Usage: `sniffer history [--json]`

`sniffer history` prints one line per peer, the one seen last first, such as `1. 74.125.250.129 Seen in 1 sniff, 1 join, 0 rejoins, first 2026-11-07 14:58:00 UTC, last 2026-11-07 14:58:14 UTC`.
Peers are ordered by the millisecond each was last seen, newest first, and the text shows only whole seconds, so rows that show the same second still come in the order of the milliseconds the text leaves out.
Peers last seen in the same millisecond come in the order of their address as text, so `198.51.100.10` comes before `198.51.100.9`.
Row numbers follow that order, so `--peer 1` is always the peer seen last, and it changes when a new sniff moves a peer to the top.
The number is the peer's row, which `--peer` takes in `label`, `note`, `list` and `peer`.
With `--json`, it prints `peers`, each with its `row`, `address`, `first_seen`, `last_seen`, and its `sniffs`, `joins` and `rejoins` counts.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer history
sniffer history --json
```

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

Usage: `sniffer export FILE [--json]`

```text
> sniffer export notebook.json
Exported 2 labels, 1 note and 2 list entries to notebook.json.
```

`sniffer export` creates `FILE` and refuses a file that already exists.
It refuses a notebook that is larger than 67,108,864 bytes or holds a label, note or list name past its limit, since `sniffer import` would refuse that file.
The file is JSON, with `format` `sniffer-notebook` and `version` 1, then `labels`, `notes` and `lists` keyed by address as text; hide rules and the adapter choice stay out.
With `--json`, it prints the `file` and how many `labels`, `notes` and `list_entries` it wrote.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer export notebook.json
sniffer export notebook.json --json
```

From a test run of `sniffer export notebook.json --json`, with the test folder left out of the path:

```json
{ "file": "notebook.json", "labels": 1, "notes": 0, "list_entries": 1 }
```

### `sniffer import`

Usage: `sniffer import FILE [--replace] [--check] [--json]`

```text
> sniffer import notebook.json
Labels: 1 added, 1 kept, 0 replaced.
Notes: 0 added, 1 kept, 0 replaced.
List entries: 1 added, 1 kept, 0 replaced.
> sniffer import notebook.json --replace
Labels: 0 added, 1 kept, 1 replaced.
Notes: 0 added, 0 kept, 1 replaced.
List entries: 0 added, 2 kept, 0 replaced.
```

`sniffer import` merges: an address with no label, note or list entry gets the file's own, and where both have one the PC's own stays and counts as kept.
With `--replace` the file's own wins where both hold one and they differ, and counts as replaced, while an identical label or note counts as kept.
An import never removes an entry, and a list entry already present counts as kept.
An import is one transaction, so a file with an invalid entry changes nothing and names the entry.
A label and a list name hold at most 256 bytes, a note at most 16,384 bytes, and a file at most 67,108,864 bytes.
An import file also holds at most 2,097,152 values, so the tree it parses into takes no more memory than the file.
`sniffer import FILE [--replace] --check` and `sniffer list --add LIST --from FILE --check` read the file through the same reader, print what they would add, keep and replace, and for `list` every refused line with its number, and change nothing.
They exit with 1 when the real command would refuse the file, and with 0 when it would take it.
Unlike `sniffer check`, which checks the PC's setup, `--check` tries one file and changes nothing.
With `--check`, each line says what would happen, such as `Labels: would add 1, keep 1 and replace 0.`, and for `list` `For Friends: would add 1, keep 1 and replace 0.`, where the real command says `Labels: 1 added, 1 kept, 0 replaced.` and `Added to Friends: 2 added, 0 kept, 0 replaced.`.
With `--json`, it prints `is_check`, `is_replace`, and the `added`, `kept` and `replaced` counts for `labels`, `notes` and `list_entries`.

#### Options

| Option      | Takes | Default | Does                                                                                                          |
| ----------- | ----- | ------- | ------------------------------------------------------------------------------------------------------------- |
| `--replace` | none  | none    | Lets the file's label, note or list entry win where both hold one and they differ                             |
| `--check`   | none  | none    | Reads the file as the real command would, prints what it would do and every refused line, and changes nothing |
| `--json`    | none  | none    | Prints one JSON object instead of text                                                                        |

#### Examples

```text
sniffer import notebook.json
sniffer import notebook.json --replace
sniffer import notebook.json --check
sniffer import notebook.json --check --json
```

From a test run of `sniffer import notebook.json --check --json`:

```json
{
  "is_check": true,
  "is_replace": false,
  "labels": { "added": 0, "kept": 1, "replaced": 0 },
  "notes": { "added": 0, "kept": 0, "replaced": 0 },
  "list_entries": { "added": 0, "kept": 1, "replaced": 0 }
}
```

## Recording

### `sniffer record`

Usage: `sniffer record FILE [--adapter ID] [--for N] [--process NAME]`

`sniffer record FILE` creates `FILE`, and refuses a file that already exists.
It prints the frames `watch` prints with the players columns, and on a console it redraws them in place as `watch` does.
Each frame gains two lines, `Recording to FILE:` and the packet and note counts, such as `Recording to FILE: 12 packets, 3 notes.`, and the six notes to mark what you do; when a burst outruns the PC, the counts also name the packets Sniffer left behind.
Type `pause` or `resume` and press Enter to pause or resume the capture, and the recording gets a paused or resumed line for it.
Once capturing starts, it ends at its `--for` deadline or on Ctrl+C with `Saved` and the packet and note counts, such as `Saved 12 packets and 3 notes to FILE.`, and the file holds every packet and note up to that stop except any the counts name as left behind, with its paused, resumed, closed and ended lines.

#### Options

| Option      | Takes  | Default                                        | Does                                                                             |
| ----------- | ------ | ---------------------------------------------- | -------------------------------------------------------------------------------- |
| `--adapter` | `ID`   | The adapter sniffer choose saved, or Automatic | Uses this adapter, an ID from sniffer adapters in any case, or automatic         |
| `--for`     | `N`    | none                                           | Stops after this many whole seconds, and runs until you press Ctrl+C without it  |
| `--process` | `NAME` | none                                           | Counts only this program's packets, named as Task Manager's Details tab shows it |

#### Examples

```text
sniffer record evening.recording
sniffer record evening.recording --for 600
sniffer record evening.recording --process cs2.exe
```

### `sniffer analyse`

Usage: `sniffer analyse FILE [--save NEW] [--json]`

`sniffer analyse FILE` prints the report, and `--save NEW` saves its `## Session numbers` section alone to a new file, for `watch --numbers`.
Both are in [recording.md](../guides/recording.md), and the file is in [recording-format.md](recording-format.md).
With `--json`, it prints the `recording`'s name, `observed_seconds`, the `runs` and `packets` counts, the `ending`, one of `ended`, `cut` and `unended`, the `kernel` counts of each run, each of the `pauses` with the `at_seconds` it began since the first entry and its `length_seconds`, the `notes`, each `at_seconds` since the first entry, `peers`, each with the names `watch --save` uses for its address, place, network, owner and traffic, the `lobbies`, and the whole `report` and `numbers` as the text prints them, since `watch --numbers` reads the numbers as text.
Each lobby holds its `since_seconds`, the `players` it held longest, and its `typed_counts`, each with its `at_seconds`, the count you `typed`, Sniffer's `players` then, which is `null` while the capture was paused, and its `no_direct_link` then.
`lobbies` is `null` when the session numbers can't run the session model, and the report's `## Lobbies` section says why.
Then `--save` saves nothing, prints the report, and exits with 1 after a message that names the missing number, such as this one for a recording in which no player left:

```text
Sniffer didn't save the numbers to evening-numbers, because sniffer watch --numbers couldn't run them: Goodbye size was not measured: no one size is the packet the console sent most players after their longest silence. Record a session in which players leave the lobby, and then analyse that recording.
```

#### Options

| Option   | Takes | Default | Does                                                                  |
| -------- | ----- | ------- | --------------------------------------------------------------------- |
| `--save` | `NEW` | none    | Saves the session numbers alone to this new file, for watch --numbers |
| `--json` | none  | none    | Prints one JSON object instead of text                                |

#### Examples

```text
sniffer analyse evening.recording
sniffer analyse evening.recording --save evening-numbers
sniffer analyse evening.recording --json
```

From a test run of `sniffer analyse test.recording --json` on a recording paused once, with `report` and `numbers` cut to their first lines:

```json
{
  "recording": "test.recording",
  "observed_seconds": 2,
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
  "report": "# Recording test.recording\n\n## Recording\n\n- Observed for 2.000000 s, in 2 runs, 2 packets, ended\n",
  "numbers": "## Session numbers\n\n- Recording: test.recording, 2.000000 s, 2 packets\n"
}
```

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

## Lookups and IP types

### `sniffer details`

Usage: `sniffer details ADDRESS [--json]`

```text
8.8.8.8
  Organization        Google LLC
  Address block       8.8.8.0 - 8.8.8.255 (GOGL)
  Registered country  Not listed
  Region and city     Mountain View, California
  Time zone           America/Los_Angeles, from GeoNames cities5000, 2026-11-15
  Local time          Saturday 4:00 AM, UTC-8, from Windows' time zone rules
  Abuse contact       network-abuse@google.com
  Hostname            dns.google, verified
  Owner               Unlisted
```

It exits with 0 once RDAP and reverse DNS both answered, and with 1 when one couldn't, such as `Not looked up, offline`.
The Owner line is `Unlisted`, `Company` or `Party host`, the class `sniffer analyse` gives the address from the AS list built into `sniffer.exe`, so it needs no lookup.
Before it names a place, `details` reads the lists Sniffer cached.
`Time zone` is the zone of the GeoNames place nearest to the point DB-IP City Lite gives the address, and `Local time` is what Windows' own time zone rules read for that zone at that moment, each with its source; both read `Unknown` where City Lite names no city for the address, and `Local time` alone reads `Unknown` for a zone Windows doesn't know.
When RDAP lists no organization, the Organization line names the address block, and `--hide-organization` matches that name.
A lookup that failed and will try again puts `, trying again` after its reason.
When Sniffer can't use its folder for kept answers, it prints `Sniffer couldn't keep lookup answers: REASON` above the details.
With `--json`, it prints the `address`, `registration` and `hostname_lookup`, each one of `found`, `nothing`, `pending`, `offline` and `failed` with its sentence in `registration_problem` or `hostname_problem` when it wasn't answered, the registration's `organization`, `first_address`, `last_address`, `block_name`, `country` and `abuse` contact, the `region`, `city` and `time_zone`, the `hostname` and `is_hostname_verified`, the `owner`, and `lookups_problem`, a sentence when Sniffer couldn't keep its answers.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer details 8.8.8.8
sniffer details 8.8.8.8 --json
```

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

### `sniffer type`

Usage: `sniffer type ADDRESS... [--json]`

```text
155.133.248.36  Game server, Valve
104.255.104.10  Game server, Rockstar AS46555
89.35.28.131    VPN, NordVPN
9.161.65.1      Satellite, Starlink
```

`(stale)` marks a match from a list that is stale, and `(provisional)` a type that RDAP or reverse DNS could still change.
`(tunnel)` marks a 6to4 or Teredo address, and `(location unreliable)` a Mobile or Relay type, both beside the type, as [ip-types.md](../concepts/ip-types.md) says.
`type` asks RDAP and reverse DNS about each public address and waits for both lookups to finish before it decides a type, so `(provisional)` stays only while a lookup still waits or will retry after no answer at all, such as offline.
A reverse DNS question a server answered with a failure counts as finished with no name, so it doesn't keep a type provisional.
`types` decides a type from the lists and from the RDAP and reverse DNS answers that have arrived during its capture.
With `--json`, it prints `peers`, each address's row as `watch --save FILE.json` writes it, with every column under [Saving the table](#saving-the-table), where `type`, `matched_kind`, `matched_name` and `is_provisional` hold its IP type.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer type 155.133.248.36 89.35.28.131
sniffer type 155.133.248.36 --json
```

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

Usage: `sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...] [--json]`

Captures like `watch` for N seconds, prints its last frame, then one type line per peer it shows.

A type is one of `local`, `game-server`, `relay`, `vpn`, `satellite`, `hosting`, `mobile`, `education`, `isp` or `unknown`, and the name Sniffer shows, such as `Hosting`, reads too.
Each option comes once, and Sniffer keeps each rule in `Sniffer.sqlite` with the number it was given, so a removed rule leaves the other numbers as they are and later runs of `types` and `watch` hide by it too, until `sniffer unhide KIND RULE` removes it.

```text
162.159.207.0   Hosting, Cloudflare
1 hidden
74.125.250.129  Hosting, Google AS15169, hidden by rule 1: network AS15169
```

A rule that would hide a Game server network, or the Game server type, stops the command with 2 before it captures, and runs only with `--confirm`, such as `--confirm network:AS46555`, with several rules separated by commas.
With `--json`, it prints `capture`, the object `sniffer status --json` prints, and `peers`, the rows `watch --save FILE.json` writes, without the hidden ones.

#### Options

| Option                | Takes           | Default   | Does                                                                                         |
| --------------------- | --------------- | --------- | -------------------------------------------------------------------------------------------- |
| `--adapter`           | `ID`            | Automatic | Captures on this adapter, an ID from sniffer adapters in any case, or automatic              |
| `--for`               | `N`             | none      | Captures this many whole seconds, and is needed                                              |
| `--confirm`           | `KIND:RULE,...` | none      | Lets rules that would hide a Game server network or the Game server type run                 |
| `--hide-address`      | `ADDRESS`       | none      | Hides every peer with that address                                                           |
| `--hide-block`        | `BLOCK`         | none      | Hides every peer in that block, such as 203.0.113.0/24                                       |
| `--hide-network`      | `NETWORK`       | none      | Hides every peer in that network, such as AS15169                                            |
| `--hide-organization` | `NAME`          | none      | Hides every peer whose RDAP answer names that organization, or that block when it lists none |
| `--hide-type`         | `TYPE`          | none      | Hides every peer of that type, such as hosting                                               |
| `--hide-country`      | `COUNTRY`       | none      | Hides every peer in that country, by its two-letter code                                     |
| `--hide-port`         | `PORT`          | none      | Hides every peer that used that port, with /udp or /tcp to name the protocol                 |
| `--json`              | none            | none      | Prints one JSON object instead of text                                                       |

#### Examples

```text
sniffer types --for 60
sniffer types --for 60 --hide-country FI --hide-port 3074/udp
sniffer types --for 60 --hide-network AS46555 --confirm network:AS46555
sniffer types --for 60 --json
```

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
      "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.",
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

Usage: `sniffer rules [--json]`

Prints each kept hide rule on its own line with its number, and `(off)` after a rule that is off, or `No hide rules are kept.` when there are none.

```text
rule 1: country FI
rule 2: port 3074/udp (off)
```

With `--json`, it prints `rules`, each with its `rule` number, its `kind`, its `pattern`, which `sniffer unhide KIND RULE` takes back, and `is_on`.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer rules
sniffer rules --json
```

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

Usage: `sniffer unhide KIND RULE [--json]`

Removes the kept rule a hidden peer's line names, by its kind and rule, such as `sniffer unhide organization "Google LLC"`, `sniffer unhide country fi` or `sniffer unhide port 3074/udp`.

```text
The rule for organization Google LLC hides no peer from now on.
```

With no such rule, it says `No kept hide rule hides organization Google LLC.`, and exits with 1.
How hiding works is in [hiding-peers.md](../guides/hiding-peers.md).
With `--json`, it prints the removed rule's `kind` and `pattern`.

#### Options

| Option   | Takes | Default | Does                                   |
| -------- | ----- | ------- | -------------------------------------- |
| `--json` | none  | none    | Prints one JSON object instead of text |

#### Examples

```text
sniffer unhide organization "Google LLC"
sniffer unhide port 3074/udp
sniffer unhide port 3074/udp --json
```

From a test run of `sniffer unhide port 3074/udp --json`:

```json
{ "kind": "port", "pattern": "3074/udp" }
```

### `sniffer lists`

Usage: `sniffer lists [--for N] [--try LIST --from ADDRESS] [--json]`

Refreshes the lists that are due, waits for Windows to report the network, then until none is downloading or `--for` ends, and prints one row per list, `List`, `Owner`, `Age`, `Records` and `Last error`, then the credits.
The `Records` column counts the rows a list holds after duplicate keys and overlapping ranges collapse.
The `network-tables` list isn't downloaded while its address serves no file, so its row reads `Built in` with the record count of the copy built into `sniffer.exe` and no error.
An age reads `Not downloaded yet`, `Built in`, `Updated 3 hours ago` or `Downloaded, age unknown`, with `, stale` or `, refreshing` after it.
The first run downloads every list, which takes about a minute.
Beside a running `sniffer watch` or `sniffer record`, it downloads nothing and says the other Sniffer keeps the lists current.
`--try LIST --from ADDRESS` fetches one list once from another HTTPS address, says how many records it read, and keeps nothing.
A trial that can't start, or whose thread stops before it answers, says why instead of waiting.
A trial that is refused, or that hadn't finished when Sniffer stopped waiting, exits with 1.
A trial that read its records exits with 0.
With `--json`, it prints `lists`, each with its `key`, `owner`, `age`, one of `not_downloaded`, `built_in`, `updated` and `unknown`, the time it was `updated`, `is_stale`, `is_fetching`, its `records` and its last `error`, then the lists' `problem` and the `trial`, with its `key`, `from`, `records` and `error`, each `null` when there is none.
The credits stay out, since `sniffer about --json` prints them.

#### Options

| Option   | Takes     | Default | Does                                                              |
| -------- | --------- | ------- | ----------------------------------------------------------------- |
| `--for`  | `N`       | none    | Stops waiting for downloads after this many whole seconds         |
| `--try`  | `LIST`    | none    | Fetches this list once from the --from address, and keeps nothing |
| `--from` | `ADDRESS` | none    | Names the HTTPS address to fetch the --try list from              |
| `--json` | none      | none    | Prints one JSON object instead of text                            |

#### Examples

```text
sniffer lists
sniffer lists --for 120
sniffer lists --try ieee-oui --from https://example.org/oui.csv
sniffer lists --json
```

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

## Pinging

### `sniffer ping`

Usage: `sniffer ping (ADDRESS | --peer ADDRESS) [--count N] [--timeout MILLISECONDS] [--json]`

Sends ICMP echo requests to one IPv4 or IPv6 address, one a second, and prints each answer as it arrives, then how many were answered and the times.
It starts no capture and needs neither Npcap nor administrator rights, and it sends only the echoes you ask for: 4 by default or `--count N`, each waiting up to 4000 milliseconds for its answer or `--timeout MILLISECONDS`, as Microsoft's `ping` does.

From a run on a PC with a home connection:

```text
Pinging 1.1.1.1 with 4 echoes, waiting up to 4000 ms for each.
Reply from 1.1.1.1: time 8 ms
Reply from 1.1.1.1: time 8 ms
Reply from 1.1.1.1: time 7 ms
Reply from 1.1.1.1: time 7 ms

Sent 4 echoes to 1.1.1.1: 4 answered, 0 lost (0%).
Time: smallest 7 ms, average 8 ms, largest 8 ms.
```

Windows measures a reply in whole milliseconds, so `time under 1 ms` is a measured 0.
Microsoft's `IcmpSendEcho2` and `Icmp6SendEcho2` name no shortest timeout, and Windows can hand back an answer that took longer than a very short one, so Sniffer counts an answer whose time is more than `--timeout` as lost, and `--timeout 1` counts only answers of 1 ms or less.
Only the target's own answer counts as answered: a router that can't deliver the echo answers with its own address, as `Reply from 192.168.1.1: the host is unreachable.`, and the echo counts as lost.
A line that says `No answer` doesn't prove the address is down, since a router or a console may ignore echoes.
It exits with 0 when at least one echo was answered, and with 1 when none was, as Linux's `ping` does, so a script can ask whether an address answers.
Ctrl+C stops it before the next echo and prints what it has.
It refuses an address that isn't one host's, `0.0.0.0`, `::`, a multicast address and `255.255.255.255`, and sends nothing.
It takes an address, not a name.

`sniffer ping --peer ADDRESS` pings a peer Sniffer has listed, one in your history, to see whether it is still there.

From a run on a PC whose history holds a Cloudflare STUN server from an earlier `sniffer watch`:

```text
Pinging peer 162.159.207.0 with 3 echoes, waiting up to 4000 ms for each.
Seen in 2 sniffs, 2 joins, 0 rejoins, first 2026-11-15 20:53:17 UTC, last 2026-11-15 21:48:15 UTC
Reply from 162.159.207.0: time 7 ms
Reply from 162.159.207.0: time 15 ms
Reply from 162.159.207.0: time 7 ms

Sent 3 echoes to 162.159.207.0: 3 answered, 0 lost (0%).
Time: smallest 7 ms, average 10 ms, largest 15 ms.
162.159.207.0 answered, so it is still there.
```

It names the peer first with its label, if you gave it one, and the history line `sniffer peer` prints, and an address that isn't in your history is refused, so `--peer` never pings a stranger by mistake.
After the times it says `ADDRESS answered, so it is still there.`, and when nothing answered it says that doesn't mean the peer left, since a peer's router or console often ignores echoes and only an answer proves it is up.
Sniffer sends a peer's own address nothing but these echoes, and only when you run this command, as [privacy.md](../concepts/privacy.md) says.
With `--json`, it prints one JSON object per line as it goes, each with its `kind`: `start`, with the `target`, `count`, `timeout_seconds`, `is_peer` and the peer's `label`, then a `reply` for each echo, then the `tally`.
A `reply` is one of `answered`, `hop_limit_exceeded`, `unreachable`, `timed_out` and `failed`, with the address it came `from`, its `delay_seconds`, what was `unreachable`, one of `network`, `host`, `protocol` and `port`, and Windows' `code` for a failure.
The `tally` holds the `sent`, `answered` and `lost` counts, the `smallest_seconds`, `average_seconds` and `largest_seconds`, and `is_interrupted`.

#### Options

| Option      | Takes          | Default | Does                                                                                  |
| ----------- | -------------- | ------- | ------------------------------------------------------------------------------------- |
| `--peer`    | `ADDRESS`      | none    | Pings a peer in your history by its address, and refuses an address that is not in it |
| `--count`   | `N`            | 4       | Sends this many echoes, a whole number of 1 or more                                   |
| `--timeout` | `MILLISECONDS` | 4000    | Waits up to this many milliseconds for each answer, a whole number of 1 or more       |
| `--json`    | none           | none    | Prints one JSON object per line instead of text                                       |

#### Examples

```text
sniffer ping 1.1.1.1
sniffer ping 1.1.1.1 --count 10 --timeout 1000
sniffer ping --peer 162.159.207.0
sniffer ping 1.1.1.1 --json
```

From a test run of `sniffer ping 203.0.113.7 --json`:

```jsonl
{"kind":"start","target":"203.0.113.7","count":4,"timeout_seconds":4,"is_peer":false,"label":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0.011,"unreachable":null,"code":null}
{"kind":"reply","reply":"timed_out","from":null,"delay_seconds":null,"unreachable":null,"code":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0.013,"unreachable":null,"code":null}
{"kind":"reply","reply":"answered","from":"203.0.113.7","delay_seconds":0,"unreachable":null,"code":null}
{"kind":"tally","sent":4,"answered":3,"lost":1,"smallest_seconds":0,"average_seconds":0.008,"largest_seconds":0.013,"is_interrupted":false}
```

### `sniffer traceroute`

Usage: `sniffer traceroute ADDRESS [--hops N] [--timeout MILLISECONDS] [--json]`

Sends ICMP echoes to one IPv4 or IPv6 address with a hop limit that starts at 1 and rises by one for each hop, and prints one line for each hop: its number, the three times of its three probes, and the address of the router that answered.
A router that has used up an echo's hop limit answers with its own address, so each hop's line names the next router on the way, and the trace ends when the target itself answers.
It starts no capture and needs neither Npcap nor administrator rights, tries at most 30 hops or `--hops N`, and waits up to 4000 milliseconds for each probe or `--timeout MILLISECONDS`, as Microsoft's `tracert` does.
It names each hop by its address only, as `tracert -d` does, and never looks a router's name up.

From a run on a PC with a home connection, and Windows' own `tracert -d 1.1.1.1` named the same seven addresses:

```text
Tracing the route to 1.1.1.1 over at most 30 hops, waiting up to 4000 ms for each probe.
 1    1 ms    2 ms    1 ms  192.168.1.1
 2   15 ms    7 ms    6 ms  198.51.100.65
 3    8 ms    7 ms    7 ms  10.83.40.1
 4   10 ms    8 ms    7 ms  10.14.0.26
 5   30 ms       *       *  188.114.108.16
 6   10 ms    8 ms    7 ms  188.114.108.21
 7    8 ms    8 ms    8 ms  1.1.1.1

Reached 1.1.1.1 at hop 7.
```

A probe answered later than `--timeout` counts as unanswered, as `sniffer ping` says.
An asterisk is a probe nobody answered, and `No answer.` a hop where none was, since many routers never answer an echo whose hop limit ran out, as Microsoft's page says of `tracert`.
A router that says the destination is unreachable ends the trace there, and so does a hop where Windows can send nothing, such as an IPv6 address the PC has no route to.
It exits with 0 once the target answered, and with 1 when it ended any other way: out of hops, stopped by a router, or by Ctrl+C.
It refuses the addresses `ping` refuses, and takes an address, not a name.
With `--json`, it prints one JSON object per line as it goes, each with its `kind`: `start`, with the `target`, `hops` and `timeout_seconds`, then a `hop` for each hop, with its number and its `replies`, each as `sniffer ping --json` writes a reply, then `end`, with the `ending`, one of `reached`, `unreachable`, `failed`, `out_of_hops` and `interrupted`, the `last_hop`, and the `from`, `unreachable` and `code` of an ending that has them.

#### Options

| Option      | Takes          | Default | Does                                                                           |
| ----------- | -------------- | ------- | ------------------------------------------------------------------------------ |
| `--hops`    | `N`            | 30      | Tries at most this many hops, a whole number from 1 to 255                     |
| `--timeout` | `MILLISECONDS` | 4000    | Waits up to this many milliseconds for each probe, a whole number of 1 or more |
| `--json`    | none           | none    | Prints one JSON object per line instead of text                                |

#### Examples

```text
sniffer traceroute 1.1.1.1
sniffer traceroute 1.1.1.1 --hops 15 --timeout 1000
sniffer traceroute 1.1.1.1 --json
```

From a test run of `sniffer traceroute 203.0.113.7 --json` that a router stopped at hop 2:

```jsonl
{"kind":"start","target":"203.0.113.7","hops":30,"timeout_seconds":4}
{"kind":"hop","hop":1,"replies":[{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null},{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null},{"reply":"hop_limit_exceeded","from":"192.0.2.1","delay_seconds":0.001,"unreachable":null,"code":null}]}
{"kind":"hop","hop":2,"replies":[{"reply":"unreachable","from":"198.51.100.9","delay_seconds":0.006,"unreachable":"network","code":null},{"reply":"unreachable","from":"198.51.100.9","delay_seconds":0.006,"unreachable":"network","code":null},{"reply":"timed_out","from":null,"delay_seconds":null,"unreachable":null,"code":null}]}
{"kind":"end","ending":"unreachable","last_hop":2,"from":"198.51.100.9","unreachable":"network","code":null}
```

## The log

### `sniffer logs`

Usage: `sniffer logs [--follow] [--json]`

```text
> sniffer logs
2026-11-16T10:00:00.25Z service capturing started
2026-11-16T10:00:00.31Z capture 1 started
2026-11-16T10:01:00.4Z capture 1 closed
2026-11-16T10:01:00.42Z service capturing stopped
```

`sniffer logs` prints every whole line of `Sniffer.log`, which [storage.md](storage.md#log) describes, and prints nothing when there is no log yet.
It starts no service, so it runs while `watch` or `record` holds the storage.
`--follow` prints the log, then reads it again each second and prints each new line until you press Ctrl+C, and a line it printed before the oldest half went is not printed again.
With `--json`, it prints one JSON object per log line, with the line's `time` and its `event`, and with `--follow` it keeps printing one per new line.

#### Options

| Option     | Takes | Default | Does                                                                    |
| ---------- | ----- | ------- | ----------------------------------------------------------------------- |
| `--follow` | none  | none    | Keeps reading the log each second and prints each new line until Ctrl+C |
| `--json`   | none  | none    | Prints one JSON object per line instead of text                         |

#### Examples

```text
sniffer logs
sniffer logs --follow
sniffer logs --follow --json
```

From a test run of `sniffer logs --json`:

```jsonl
{"time":"2026-11-16T10:00:00Z","event":"capture 1 started"}
{"time":"2026-11-16T10:00:01Z","event":"capture 1 closed"}
```

## Shell completion

### `sniffer completion`

Usage: `sniffer completion powershell`

Prints a PowerShell script that registers a native argument completer for `sniffer` and `sniffer.exe` with [`Register-ArgumentCompleter -Native`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/register-argumentcompleter).
The script is built from the same command table as `sniffer help`, so it holds every command, each command's options, and the values Sniffer knows without asking anything, such as `automatic` for `--adapter`, `all` for `--device` and `on` or `off` for `--mirror` and each alert.
An option that takes a value Sniffer can't list offline, such as `--for N` or `--save FILE`, offers nothing after it, and PowerShell completes file names instead.
Each completion is a [`CompletionResult`](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.completionresult.-ctor) of type `Command`, `ParameterName` or `ParameterValue`.
Any other shell name, or none, is refused with exit code 2.

#### Adding it to your profile

[`$PROFILE`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles) is the path of the profile PowerShell runs when it starts, and it doesn't exist until you create it.
Create it if it is missing, then add the script's line to it:

```powershell
if (!(Test-Path -Path $PROFILE)) { New-Item -ItemType File -Path $PROFILE -Force }
Add-Content -Path $PROFILE -Value 'sniffer completion powershell | Out-String | Invoke-Expression'
```

Open a new PowerShell window, and `sniffer wa` followed by Tab completes to `sniffer watch`.
Windows PowerShell and PowerShell 7 each have their own profile, so run both lines in each one you use.
`sniffer.exe` must be on your `PATH` for the profile line to find it.

#### Examples

```text
sniffer completion powershell
sniffer completion powershell | Out-String | Invoke-Expression
```
