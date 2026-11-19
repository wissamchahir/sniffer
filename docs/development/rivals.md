# Rivals

Sniffer was measured beside Wireshark and Session Sniffer on one Windows 11 PC on 2026-11-19, with the same traffic and method for each tool, as [Method](#method) describes.
OctoSniff is paid, so it isn't measured.
Each timing, processor and memory cell gives the median of five runs, with the worst run in brackets, and bold marks the winner of each column.

## Packets dropped

Each cell is the share of sent packets the tool never counted, as a percent, over 30 seconds at a steady rate:

| Tool | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- |
| Sniffer | **0.0 (0.0)** | **0.0 (0.0)** | **0.0 (0.0)** |
| Wireshark (tshark and dumpcap) | **0.0 (0.0)** | **0.0 (0.0)** | **0.0 (0.0)** |
| Session Sniffer | **0.0 (0.0)** | **0.0 (0.0)** | 72.2 (72.5) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid |

## Processor

Each cell is the processor time of the tool and its child processes, as a percent of one core:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | 0.24 (0.24) | **0.63 (0.97)** | **2.82 (3.27)** | **9.42 (12.13)** |
| Wireshark (tshark and dumpcap) | **0.04 (0.12)** | 7.71 (8.10) | 31.74 (34.25) | 117.32 (117.85) |
| Session Sniffer | 1.74 (1.98) | 18.40 (20.10) | 99.03 (101.48) | 153.84 (155.83) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Private memory

Each cell is the peak private memory of the tool and its child processes, in MB:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | **32.5 (32.9)** | **34.1 (34.3)** | **34.4 (35.2)** | **34.5 (35.0)** |
| Wireshark (tshark and dumpcap) | 97.6 (99.4) | 99.4 (99.6) | 116.1 (116.4) | 183.5 (183.8) |
| Session Sniffer | 206.1 (206.4) | 210.4 (211.1) | 228.3 (228.6) | 212.6 (217.7) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Working set

Each cell is the peak working set of the tool and its child processes, in MB:

| Tool | Idle | 1,000 a second | 10,000 a second | 50,000 a second |
| --- | --- | --- | --- | --- |
| Sniffer | **45.1 (45.4)** | **50.6 (50.7)** | **50.8 (51.8)** | **51.1 (51.4)** |
| Wireshark (tshark and dumpcap) | 122.0 (122.3) | 124.5 (124.8) | 146.1 (146.7) | 208.2 (211.5) |
| Session Sniffer | 280.9 (281.2) | 285.7 (286.0) | 308.3 (308.3) | 335.9 (359.8) |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Start to first packet shown

Each cell is the time from the tool's start to the first packet it shows, in seconds, with traffic already flowing:

| Tool | Seconds |
| --- | --- |
| Sniffer | 1.259 (1.278) |
| Wireshark (tshark and dumpcap) | **0.546 (0.638)** |
| Session Sniffer | 10.015 (10.049) |
| OctoSniff | Not measured, paid |

## New peer to listed

Each cell is the time from a new peer's first packet to the tool listing that peer, in seconds:

| Tool | Seconds |
| --- | --- |
| Sniffer | **0.236 (0.244)** |
| Wireshark (tshark and dumpcap) | No such feature |
| Session Sniffer | 0.940 (1.060) |
| OctoSniff | Not measured, paid |

## Ten minutes of capture

Each row is one run of 600 seconds at 1,000 packets a second, with private memory in MB and processor as a percent of one core:

| Tool | Private MB, first minute | Private MB, last minute | Growth MB | Processor, first minute | Processor, last minute | Dropped |
| --- | --- | --- | --- | --- | --- | --- |
| Sniffer | **34.3** | **34.5** | **0.2** | **0.68** | **0.42** | **0 of 600,000** |
| Wireshark (tshark and dumpcap) | 99.5 | 141.6 | 42.1 | 7.15 | 7.41 | **0 of 600,000** |
| Session Sniffer | 210.3 | 271.7 | 61.4 | 19.96 | 18.67 | **0 of 599,999** |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid | Not measured, paid |

## Size

Each cell is a size in bytes, measured on the same PC:

| Tool | Download | Installed program | Data downloaded after use |
| --- | --- | --- | --- |
| Sniffer | **10,417,156** | **16,305,791** | 190,277,839 |
| Wireshark (tshark and dumpcap) | 97,900,184 | 292,622,615 | No such feature |
| Session Sniffer | 175,473,435 | 175,473,435 | **64,367,126** |
| OctoSniff | Not measured, paid | Not measured, paid | Not measured, paid |

Sniffer's download is its release zip.
Session Sniffer is one file, which unpacks itself at each start.
Sniffer's data is its `%LOCALAPPDATA%\Sniffer` folder, mostly the IP lists and the city file, and Session Sniffer's is its GeoLite2 files.

## Where Sniffer loses

Sniffer drops nothing up to 50,000 packets a second and uses the least processor and memory under load, and it loses in three places:

- Start to first packet shown takes 1.259 seconds against tshark's 0.546 seconds, so Sniffer is 0.713 seconds slower.
- Idle processor is 0.24% of one core against tshark's 0.04%, so Sniffer uses 0.20 points more, and it also sends the line's echo to 1.1.1.1 each second, which tshark doesn't do.
- The data Sniffer downloads after use takes 190,277,839 bytes against Session Sniffer's 64,367,126, so Sniffer keeps 125,910,713 bytes more.

## Method

The PC is a Windows 11 Pro laptop, build 26200, with an Intel Core i7-10610U, 4 cores and 8 logical processors, 32 GB of memory, Npcap 1.88 and Microsoft Defender on.
A sender on the same PC sent 64-byte UDP datagrams to addresses in `1.0.0.128/25`, routed to the VirtualBox Host-Only adapter, so no datagram left the PC.
`1.0.0.0/24` is Cloudflare's resolver network, chosen because Session Sniffer pings every peer through third-party web servers, with no setting to turn that off.
Each tool captured that adapter alone, with the other tools closed:

- Sniffer ran `sniffer watch --adapter ID --for N --json`, its count is the peer's packets in the last frame, and a peer is shown when a frame first lists it.
- Wireshark ran `tshark -i ADAPTER -l -a duration:N`, which prints one line a packet, and its count is the lines that name the peer.
- Session Sniffer ran with its defaults, the adapter chosen in `Settings.ini` and Discord presence turned off, and its count is the Packets column of its session log.

Session Sniffer rewrites its session log once a second, so its two times can be up to 1 second late.
Processor and memory cover each tool's whole process tree, which is one process for Sniffer, three for tshark and six for Session Sniffer.
An idle cell covers the 10th to the 50th second after the start, with no traffic.
A rate cell covers 28 of the 30 seconds of traffic, and a packet the tool never counts is a dropped packet.
The ten-minute run is one run a tool, to keep the PC free for other measurements.

The tools measured are these:

| Tool | Version | Source |
| --- | --- | --- |
| Sniffer | Release build of `cf9cd69de` | `cargo build --release --locked --target x86_64-pc-windows-msvc` |
| Wireshark | 4.6.10 | [wireshark.org download page](https://www.wireshark.org/download.html), the Windows x64 installer |
| Session Sniffer | v1.4.3.post4+20260110.1727 | [Session Sniffer's latest release on GitHub](https://github.com/BUZZARDGTA/Session-Sniffer/releases/tag/v1.4.3.post4%2B20260110.1727) |
| OctoSniff | Not downloaded | [octosniff.net](https://octosniff.net/), $19.99 |

Lanc Remastered isn't measured because it reaches a console by ARP spoofing and needs Microsoft Silverlight, which is out of support.
