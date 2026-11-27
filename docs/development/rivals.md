# Rivals

Sniffer was measured beside Wireshark and Session Sniffer on one Windows 11 PC from 2026-11-19 to 2026-11-27, with the same traffic and method for each tool, as [Method](#method) describes.
OctoSniff is paid, so it isn't measured.
Each timing, processor and memory cell gives the median of five runs, with the worst run in brackets, and bold marks the best value of each column.
`crates/benchmark/rivals.ps1` runs every table but [Size](#size) again with one command, as [Testing](testing.md#the-rivals) describes.

## Packets dropped

Each cell is the share of sent packets the tool never counted, as a percent, over 30 seconds at a steady rate:

| Tool | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- |
| Sniffer | **0.0 (0.0)** | **0.0 (0.0)** | **0.0 (0.0)** |
| Wireshark (tshark and dumpcap) | **0.0 (0.0)** | **0.0 (0.0)** | **0.0 (0.0)** |
| Session Sniffer | **0.0 (0.0)** | **0.0 (0.0)** | 72.2 (72.8) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid |

Sniffer and tshark were also measured the same way at rates above 50,000 a second, stepping each tool's rate up until it dropped.
On 2026-11-20, both dropped 0.0 (0.0) at 100,000 a second.
A run counts only when the PC's total processor stayed under 30%.
The 110,000 and 122,000 rows give the median of 4 runs, because other builds loaded the PC during the rest:

| Tool | Rate asked | Dropped % | Sent a second |
| --- | --- | --- | --- |
| Wireshark (tshark and dumpcap) | 110,000 | 0.66 (5.20) | 109,998 to 110,000 |
| Wireshark (tshark and dumpcap) | 122,000 | 0.0 (0.0) | 121,951 to 122,000 |
| Wireshark (tshark and dumpcap) | 135,000 | 5.66 (36.69) | 134,458 to 135,000 |
| Sniffer | 200,000 | 0.0 (0.0) | 194,586 to 199,636 |
| Sniffer | 230,000 | 0.0 (1.3) | 207,066 to 227,910 |
| Sniffer | 260,000 | 6.21 (9.2) | 206,406 to 258,431 |

tshark dropped packets in 2 of 4 runs at 110,000 a second, in none at 122,000 and in 4 of 5 at 135,000.
Sniffer drops nothing up to 221,646 a second and first drops at 227,910 a second.
Its ceiling of about 222,000 a second is twice the 110,000 where tshark first drops.
Sniffer never counted more than 236,082 packets a second, and it used 25.0% (26.2) of one core at 230,000 a second.

Npcap, not Sniffer, sets that ceiling.
Packet Monitor counted every sent datagram crossing Npcap's filter driver to the adapter.
`dumpcap` capturing the same adapter beside Sniffer, with or without Sniffer's filter, received every datagram up to 313,335 a second.
In a diagnostic build at 224,358 and 364,216 a second, Sniffer's capture thread read every packet Npcap gave it, and its queue left none behind.
Npcap gave Sniffer at most about 221,000 a second in those runs and counted none of the rest as dropped.
A kernel buffer of 2 MB or 8 MB instead of libpcap's 1,000,000 bytes didn't raise it.

Both ceilings come from these commands:

```powershell
crates\benchmark\rivals.ps1 -Harness sniffer-rivals.exe -Sniffer sniffer.exe -Tshark tshark.exe -SessionSniffer Session_Sniffer.exe -Tools sniffer -Only rate -Rates 200000,230000,260000
crates\benchmark\rivals.ps1 -Harness sniffer-rivals.exe -Sniffer sniffer.exe -Tshark tshark.exe -SessionSniffer Session_Sniffer.exe -Tools tshark -Only rate -Rates 110000,122000,135000
```

## Processor

Each cell is the processor time of the tool and its child processes, as a percent of one core.
The idle column counts processor cycles, because the processor time Windows reports moves in steps of 15.6 ms, which is 0.039% of one core over the 40-second window:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | **0.0190 (0.8460)** | **1.03 (1.25)** | **3.44 (3.96)** | **9.58 (12.08)** |
| Wireshark (tshark and dumpcap) | 0.0516 (0.0569) | 9.13 (9.59) | 35.05 (35.53) | 116.08 (117.11) |
| Session Sniffer | 1.6236 (1.7514) | 18.91 (19.94) | 97.31 (101.99) | 153.01 (156.95) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

Sniffer's worst idle run held its hourly check for due lists, and the other four used 0.0179 to 0.0195% of one core.
An idle `sniffer watch` wakes only for these, as a WPR trace of 119 seconds of its profiling build shows:

| Wake | Who asks for it | Wakes a second | Share of Sniffer's processor time |
| --- | --- | --- | --- |
| The capture's read returns and hands its statistics to the capturing service | Npcap's read time-out of 1 second, which also bounds how late a packet of a batch arrives | 3.0 | 28% |
| The line sends an echo, with Windows' ICMP threads | The line's echo every 4 seconds until the first peer | 1.6 | 28% |
| `watch` writes a frame | Each echo's new result | 1.4 | 29% |
| The lists service checks for due lists | Its hourly check | 0.3 | 14% |

## Private memory

Each cell is the peak private memory of the tool and its child processes, in MB:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | **32.5 (32.9)** | **34.1 (34.3)** | **34.4 (34.8)** | **34.4 (35.1)** |
| Wireshark (tshark and dumpcap) | 97.6 (97.6) | 99.5 (99.7) | 116.2 (116.3) | 175.2 (175.3) |
| Session Sniffer | 206.5 (207.4) | 210.2 (210.9) | 228.1 (228.9) | 218.4 (220.3) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Working set

Each cell is the peak working set of the tool and its child processes, in MB:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | **45.1 (45.6)** | **50.6 (50.7)** | **50.8 (51.1)** | **51.0 (51.6)** |
| Wireshark (tshark and dumpcap) | 122.2 (122.4) | 124.8 (125.1) | 146.1 (146.6) | 205.3 (206.4) |
| Session Sniffer | 281.4 (281.7) | 285.7 (285.9) | 308.0 (308.5) | 363.1 (371.9) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Start to first packet shown

Each cell is the time from the tool's start to the first packet it shows, in seconds, with traffic already flowing:

| Tool | Seconds |
| --- | --- |
| Sniffer | **0.223 (0.475)** |
| Wireshark (tshark and dumpcap) | 0.524 (0.658) |
| Session Sniffer | 9.970 (10.006) |
| OctoSniff | Not measured, paid |

## New peer to listed

Each cell is the time from a new peer's first packet to the tool listing that peer, in seconds:

| Tool | Seconds |
| --- | --- |
| Sniffer | **0.038 (0.058)** |
| Wireshark (tshark and dumpcap) | No such feature |
| Session Sniffer | 0.896 (0.989) |
| OctoSniff | Not measured, paid |

## Ten minutes of capture

Each row is one run of 600 seconds at 1,000 packets a second, with private memory in MB and processor as a percent of one core.
Sniffer's row comes from the release build of `3b2edd538`, and the rivals' rows come from the first comparison:

| Tool | Private MB, first minute | Private MB, last minute | Growth MB | Processor, first minute | Processor, last minute | Dropped |
| --- | --- | --- | --- | --- | --- | --- |
| Sniffer | **34.4** | **34.9** | **0.5** | **1.06** | **0.87** | **0 of 599,999** |
| Wireshark (tshark and dumpcap) | 99.5 | 141.6 | 42.1 | 7.15 | 7.41 | **0 of 600,000** |
| Session Sniffer | 210.3 | 271.7 | 61.4 | 19.96 | 18.67 | **0 of 599,999** |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Size

Each cell is a size in bytes, measured on the same PC with the release build of `cf9cd69de`, and Sniffer's data with the release build of `89302a1b1`:

| Tool | Download | Installed program | Data downloaded after use |
| --- | --- | --- | --- |
| Sniffer | **10,417,156** | **16,305,791** | **61,537,473** |
| Wireshark (tshark and dumpcap) | 97,900,184 | 292,622,615 | No such feature |
| Session Sniffer | 175,473,435 | 175,473,435 | 64,367,126 |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid |

Sniffer's download is its release zip.
Session Sniffer is one file, which unpacks itself at each start.
Sniffer's data is a fresh `%LOCALAPPDATA%\Sniffer` folder after `sniffer lists` and a 20-second `sniffer watch`, which is the IP lists, and Session Sniffer's is its GeoLite2 files.
Sniffer downloads DB-IP's 60,125,343-byte city file, which unpacks to 126,873,350 bytes, only after `columns.city`, `columns.region` or `columns.zone` turns on.
Without the city file, a fresh install downloads 125,146,256 bytes of lists by the sizes in `crates/engine/src/lists/catalogue.rs`.
Sniffer asks for gzip and deflate, so those downloads took 57,830,337 bytes on 2026-11-26.

## Where Sniffer wins

Sniffer uses the least processor and memory in every column, drops the fewest packets, and shows the first packet and a new peer first.
It also downloads the least data, 61,537,473 bytes against Session Sniffer's 64,367,126, because the city file waits for a setting that needs it.

## Method

The PC is a Windows 11 Pro laptop, build 26200, with an Intel Core i7-10610U, 4 cores and 8 logical processors, 32 GB of memory, Npcap 1.88 and Microsoft Defender on.
A sender on the same PC sent 64-byte UDP datagrams to addresses in `1.0.0.128/25`, routed to the VirtualBox Host-Only adapter, so no datagram left the PC.
`1.0.0.0/24` is Cloudflare's resolver network, chosen because Session Sniffer pings every peer through third-party web servers, with no setting to turn that off.
Each tool captured that adapter alone, with the other tools closed:

- Sniffer ran `sniffer watch --adapter ID --for N --json`, its count is the peer's packets in the last frame, and a peer is shown when a frame first lists it.
- Wireshark ran `tshark -i ADAPTER -l -a duration:N`, which prints one line a packet, and its count is the lines that name the peer.
- Session Sniffer ran with its defaults, the adapter chosen in `Settings.ini` and Discord presence turned off, and its count is the Packets column of its session log.

Session Sniffer rewrites its session log once a second, so its two times can be up to 1 second late.
For the first packet shown, the sender sends 1,000 datagrams a second, starting 2 seconds before the tool.
For a new peer, the sender keeps 1,000 datagrams a second flowing to one peer, then sends a new peer 10 datagrams a second, and the tool has 15 seconds to list it.
Processor and memory cover each tool's whole process tree, which is one process for Sniffer, three for tshark and six for Session Sniffer.
The harness samples the tree every 500 ms with `GetProcessTimes`, `QueryProcessCycleTime` and `GetProcessMemoryInfo`.
An idle cell covers the 10th to the 50th second after the start, with no traffic, and its processor share is the tree's cycles over the processor's time-stamp counter in the same span.
A rate cell covers 28 of the 30 seconds of traffic, and a packet the tool never counts is a dropped packet.

The runs on this page come from these passes, each with no other measurement on the PC:

| Rows | Time | Build |
| --- | --- | --- |
| Wireshark and Session Sniffer, every column but idle processor, idle memory, ten minutes and size | 2026-11-19, 18:47 to 19:49 | Their releases below |
| Wireshark and Session Sniffer, idle processor and idle memory | 2026-11-19, 22:18 to 22:33 | Their releases below |
| Sniffer, every column but idle processor, size and start to first packet shown | 2026-11-20, 00:01 to 00:32 | Release build of `3b2edd538` |
| Sniffer, idle processor | 2026-11-26, 20:48 to 20:53 | Release build of `900f5c0b` |
| Sniffer, start to first packet shown | 2026-11-26, 19:26 to 19:27 | Release build of `887386e1` |
| Sniffer and tshark at 100,000 a second | 2026-11-20, 00:33 to 01:04 | Sniffer's release build of `3b2edd538` |
| Sniffer and tshark above 100,000 a second | 2026-11-26, 23:11 to 2026-11-27, 00:23 | Sniffer's release build of `00330638` |
| Wireshark and Session Sniffer, ten minutes, and size of all three tools | The first comparison | Sniffer's release build of `cf9cd69de` |
| Sniffer's data downloaded after use | 2026-11-20, 12:16 to 12:17 | Release build of `89302a1b1` |

The tools measured are these:

| Tool | Version | Source |
| --- | --- | --- |
| Sniffer | Release builds named above | `cargo build --release --locked --target x86_64-pc-windows-msvc` |
| Wireshark | 4.6.10 | [wireshark.org download page](https://www.wireshark.org/download.html), the Windows x64 installer |
| Session Sniffer | v1.4.3.post4+20260110.1727 | [Session Sniffer's latest release on GitHub](https://github.com/BUZZARDGTA/Session-Sniffer/releases/tag/v1.4.3.post4%2B20260110.1727) |
| OctoSniff | Not downloaded | [octosniff.net](https://octosniff.net/), $19.99 |

Lanc Remastered isn't measured because it reaches a console by ARP spoofing and needs Microsoft Silverlight, which is out of support.
