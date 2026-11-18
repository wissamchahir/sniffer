# Troubleshooting

What each message from `sniffer.exe` means, and what fixes it.
Every command and its exit codes are in [command-line.md](../reference/command-line.md).

When you report a problem, send `%LOCALAPPDATA%\Sniffer\Sniffer.log` with it, or what `sniffer logs` prints.
It says when each part of Sniffer started, stopped or failed, and holds no address, label or note, as [storage.md](../reference/storage.md#log) says.

## Npcap

| Message                                                          | Means                                                   | Fix                                                                              |
| ---------------------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `Npcap is missing.`                                              | Windows has no Npcap                                    | Install it from [npcap.com](https://npcap.com/#download), then run Sniffer again |
| `Npcap 1.85 is too old.`                                         | Npcap is older than 1.86                                | Install the newest Npcap over it                                                 |
| `Npcap is installed, but Sniffer can't load it.`                 | Its driver service or its library is missing, or broken | Run `FixInstall.bat` in Npcap's folder, or reinstall Npcap                       |
| `Npcap 1.88, each capture start asks for administrator approval` | Npcap is installed to let only administrators capture   | Approve each prompt, or reinstall Npcap without that restriction                 |

## The adapter

| Message                                                                                                                                                                                | Means                                                                  | Fix                                                                                                                          |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `No console adapter, so Sniffer captures this PC's own traffic.`                                                                                                                       | Neither Mobile Hotspot nor Internet Connection Sharing is on           | Share the PC's internet as [console-sharing.md](../getting-started/console-sharing.md) says, if you want a console's traffic |
| `No console adapter and no internet connection.`                                                                                                                                       | No adapter shares, and no adapter reaches the internet                 | Connect the PC, or turn on sharing                                                                                           |
| `No adapter has the ID ID. Run sniffer adapters to see every adapter.`                                                                                                                 | The adapter you named or chose isn't there                             | Pick one from `sniffer adapters`, or `sniffer choose --adapter automatic`                                                    |
| `Sniffer couldn't list the network adapters: the console adapter ID has the address ADDRESS, which has no netmask, so Sniffer can't tell the console's traffic from this PC's.`        | Windows didn't report the console adapter's network prefix             | Check the adapter's IPv4 settings in Windows, then run Sniffer again                                                         |
| `Sniffer couldn't list the network adapters: the console adapter ID has the address ADDRESS, which has the netmask VALUE, so Sniffer can't tell the console's traffic from this PC's.` | Windows reported a netmask Sniffer can't read for the console adapter  | Check the adapter's IPv4 settings in Windows, then run Sniffer again                                                         |
| `The adapter ID has no IPv4 address, so Sniffer can't capture on it.`                                                                                                                  | Sniffer finds the adapter to capture on by its IPv4 address            | Pick an adapter with an IPv4 address                                                                                         |
| `NAME appeared for a console, with Mobile Hotspot. Run sniffer watch again to capture it.`                                                                                             | Sharing came on while Sniffer captured this PC                         | Stop, and run `sniffer watch` again                                                                                          |
| `Paused, run 1: the adapter went away, and Sniffer goes on when it comes back`                                                                                                         | The hotspot stopped, or the adapter went away                          | Turn sharing back on, and Sniffer resumes in a new run                                                                       |
| `Paused by you, run 1`                                                                                                                                                                 | You typed `pause`                                                      | Type `resume` and press Enter to carry on in the same session                                                                |
| `Windows doesn't report address changes, so Sniffer won't see the adapter go away or come back.`                                                                                       | Windows refused to tell Sniffer when addresses change                  | Run the command again after a change                                                                                         |
| `Stopped, run 1: Sniffer can't read this adapter's packets, whose link type is 0`                                                                                                      | The adapter carries neither Ethernet nor raw IP, like Npcap's loopback | Pick another adapter                                                                                                         |

## The setup check

`sniffer check` prints each problem under a title, with what it means and what to do.

| Title                                                          | Means                                                                                        | Fix                                                                                                   |
| -------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `Npcap is missing`                                             | Windows has no Npcap                                                                         | Install it from [npcap.com](https://npcap.com/#download), then run Sniffer again                      |
| `Npcap 1.85 is too old`                                        | Npcap is older than 1.86                                                                     | Install the newest Npcap over it                                                                      |
| `Npcap is installed, but Sniffer can't load it`                | Its driver service or its library is missing or broken                                       | Run `FixInstall.bat` in Npcap's folder, or reinstall Npcap                                            |
| `The network adapters can't be listed`                         | Npcap or Windows wouldn't list the adapters, and the line under the title says why           | Check the adapter's IPv4 settings when it names a netmask, otherwise reinstall Npcap                  |
| `Console sharing is off`                                       | Windows reports no Mobile Hotspot or Internet Connection Sharing adapter                     | Turn one on in Windows, as [console-sharing.md](../getting-started/console-sharing.md) says           |
| `Console sharing is off, and this PC has no internet connection` | Neither is on, and no adapter reaches the internet, so there is nothing to share           | Connect the PC to the internet, then turn one on                                                      |
| `The adapter you chose isn't there`                            | No adapter has the ID you gave to `sniffer choose` or `--adapter`                            | Pick one from `sniffer adapters`, or `sniffer choose --adapter automatic`                             |
| `The adapter you chose has no IPv4 address`                    | Sniffer finds the adapter to capture on by its IPv4 address                                  | Pick an adapter with an IPv4 address                                                                  |
| `The adapter you chose isn't the console's`                    | The console joins another adapter, which the line under the title names                      | Run `sniffer choose --adapter automatic`, or name the console's adapter                               |
| `Windows lists no device on the console's adapter`             | Windows' neighbour table and Mobile Hotspot's client list name no device on the adapter's network | Connect the console to the hotspot's Wi-Fi network, or plug its cable into the adapter that shares    |
| `No console sent a packet Sniffer keeps`                       | With `--for`, no device on the adapter's network sent a game packet; the line under the title names the devices Windows lists, and how many packets came from internet addresses no device had sent to yet | Start an online game on the console, then run `sniffer check --for N` again |
| `The adapter went away during the check`                       | Mobile Hotspot stopped or the cable came out while Sniffer captured                          | Turn sharing back on, as the problem says, then run the check again                                   |
| `The capture stopped`                                          | Npcap or Windows ended the capture, and the line under the title gives the reason            | Pick another adapter from `sniffer adapters`, or run the check again                                  |
| `Sniffer sees traffic it can't turn into a peer`               | IPv6 or Teredo packets crossed the adapter, and Sniffer can't name a peer for them yet       | For Teredo, check the console's NAT type, as [console-sharing.md](../getting-started/console-sharing.md) says; nothing changes IPv6 yet |
| `You chose to count one device only`                           | `sniffer choose --device` left out other devices' packets, or the adapter's packets carry no hardware address | Run `sniffer choose --device all`                                                 |
| `Your hide rules hide every peer`                              | Every peer the capture kept is hidden by a rule the line under the title names               | Remove the rule with `sniffer unhide KIND RULE`, as [hiding-peers.md](../guides/hiding-peers.md) says |
| `Every peer is a server`                                       | Every shown peer's settled type is Game server, Relay or Hosting                             | If the game is peer to peer, check the console's NAT type, since a relay carries players a direct link can't |

When `Console sharing is off` and the PC has internet, the line under the title also says what Windows reports about starting Mobile Hotspot.

| Windows reports                              | Means                                                                | Fix                                                                                       |
| -------------------------------------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Tethering is enabled                         | Mobile Hotspot can start and is off                                  | Turn it on in Windows, as the problem says                                                |
| Disabled by group policy                     | A group policy on this PC turns Mobile Hotspot off                   | Ask whoever manages this PC to allow it, or share a cable connection                      |
| Disabled by a hardware limitation            | This PC's hardware limits it                                         | Use a Wi-Fi adapter that can host a hotspot, or share a cable connection                  |
| Disabled by the operator                     | The mobile network operator turns tethering off for the connection   | Ask the operator, or connect this PC to the internet another way                          |
| Disabled by the SKU                          | The connection's account services don't support tethering            | Connect this PC to the internet another way                                               |
| Disabled because a required app isn't there  | An app that tethering needs isn't available on this PC               | Install the app tethering needs                                                           |
| Disabled for an unknown cause                | Windows gives no reason                                              | Open Mobile hotspot in Windows to see if it says more                                     |
| Disabled by a system capability              | Windows blocks Sniffer from tethering because Sniffer lacks the device capability Windows asks for | Turn Mobile Hotspot on yourself in Windows                    |

With Windows' no-connections timeout on, Windows turns Mobile Hotspot off by itself 5 minutes after the last device leaves, so a hotspot that was on can be off again.
A capability value this Sniffer doesn't know is quoted with its number.

## The Wi-Fi signal

`sniffer check` prints `Wi-Fi signal: N%` when the connection that reaches the internet is Wi-Fi.
Windows gives the percentage through its Native Wi-Fi API, where 0 means -100 dBm and 100 means -50 dBm.
A wired connection prints no line.

| Line                                                                   | Means                                                            | Fix                                                                       |
| ---------------------------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `Windows won't give the signal while location access is off: …`        | Windows refuses the read until location access is on             | Turn on location access in Settings, Privacy & security, Location         |
| `Sniffer couldn't read the signal: …`                                  | Windows named a failure, which the line quotes                   | Check that the Wi-Fi adapter is connected, then run the check again       |

## Console sharing in Windows

These come from Windows or the console, not from Sniffer, before Sniffer has anything to capture.

| What you see                                                                             | Means                                                                                               | Fix                                                        |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| The console doesn't list the hotspot's network                                           | The hotspot may be on a 5 GHz channel the console doesn't pick up                                   | In Mobile hotspot's Properties, set Network band to 2.4 GHz |
| The console joins the hotspot, then says `Can't obtain an IP address within the time limit.` | Windows runs no address server on the hotspot, so the console's requests go unanswered              | Clear Windows' old sharing flags, as below                 |
| `An event was unable to invoke any of the subscribers (0x80040201)` when turning on sharing | Windows still marks an old adapter as shared, and it shares one connection at a time                 | Clear Windows' old sharing flags, as below                 |

Windows keeps which adapter shares and which one receives in its `root\Microsoft\HomeNet` WMI namespace.
An adapter used for sharing once, such as a USB Ethernet adapter, can keep its flag after it's gone, and then the hotspot can't take that role.
To clear the flags, run these in PowerShell as administrator:

```powershell
Get-WmiObject -Namespace root\Microsoft\HomeNet -Class HNet_ConnectionProperties |
    Where-Object { $_.IsIcsPublic -or $_.IsIcsPrivate } |
    ForEach-Object { $_.IsIcsPublic = $false; $_.IsIcsPrivate = $false; $_.Put() }
Restart-Service SharedAccess -Force
```

Then turn Mobile hotspot off and on again, and connect the console again.
If `Restart-Service` says the stop failed, restart the PC instead.

Until it's fixed, the console can still connect with a manual address in the console's network settings.
Use an IP address from `192.168.137.2` to `192.168.137.254`, subnet mask `255.255.255.0`, default gateway `192.168.137.1`, and a public DNS server such as `1.1.1.1`.
Set it back to automatic once the flags are cleared, since a manual address stops working when Windows picks another network for sharing.

## The capture

| Message                                                               | Means                                                                                                                           |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `20000 peers, the most Sniffer keeps`                                 | The table is full, and Sniffer counts the packets to new addresses it leaves out                                                |
| `N packets from M addresses before your console sent to them`         | They arrived before your console sent to them, so Sniffer counted them and left them out of the table                           |
| `120 IPv6 packets Sniffer can't read yet`                             | IPv6 UDP crossed the adapter between two addresses that are not link-local or unique-local, and Sniffer can't name its peer yet |
| `1 Teredo packet Sniffer can't read yet`                              | UDP port 3544 carried an inner packet from a native global address, which Sniffer couldn't name as a peer                       |
| `Capturing, run 1, kernel drops 5`                                    | Npcap's own buffer dropped 5 packets before Sniffer could read them                                                             |
| `Warning: ADDRESS was at HARDWARE and now answers from HARDWARE.`     | Someone may be ARP spoofing, and so may a device with a new DHCP address; Sniffer only listens                                  |
| `Alert: new peer ADDRESS.`                                            | An alert you switched on with `sniffer alerts` happened, and [alerts.md](../guides/alerts.md) says what each one means          |
| `Windows isn't showing notifications for your account.`               | Settings > System > Notifications is off, so Windows shows none from any app, and Sniffer still prints the `Alert:` line        |
| `Windows isn't showing Sniffer's notifications, because you turned them off for Sniffer.` | Turn Sniffer on in Settings > System > Notifications, where it lists once it has raised one                                     |
| `Windows wouldn't show the notification, STEP: REASON`                | A Windows call failed, STEP names which of saving Sniffer's name, opening the notifier, reading its setting, building the notification or sending it, and REASON is Windows' own message |
| `Your line: no answer yet, 1 of 1 lost, to 1.1.1.1`                   | The target didn't answer the echo within 4 seconds, so this session has lost every echo so far                                       |
| `Stopped, run 1: Sniffer couldn't start the capture: REASON`          | Windows couldn't start the capture thread, and REASON says why                                                                  |
| `Stopped, run 1: REASON`                                              | Npcap couldn't open the adapter, and REASON is libpcap's own message                                                            |
| `Sniffer's capture service didn't finish starting within 30 seconds.` | Npcap or the adapter didn't answer within Sniffer's startup limit                                                               |
| `Sniffer's capturing service stopped: CAUSE`                          | A service thread ended by surprise, CAUSE says why, and the command stops                                                       |
| `Sniffer couldn't start its capturing thread: REASON`                 | The capture thread ended while Sniffer started, or Windows couldn't start it, and REASON says which step failed                 |

The table has no Joined or Left groups, and the Session column of `--columns all` says `Unmeasured`, until you give `sniffer watch --numbers REPORT`, as [peers.md](../concepts/peers.md) says.

## Lookups

| Message                                                                   | Means                                                                                              |
| ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `Not looked up, offline`                                                  | Windows says the PC isn't online, and Sniffer asks again once it is                                |
| `Sniffer couldn't keep lookup answers: REASON`                            | Sniffer couldn't use its cache folder, so it fetches every answer again                            |
| `Couldn't look up: The registry answered 429, trying again`               | The registry limits how often it answers, and Sniffer waits as long as it asks before trying again |
| `Couldn't look up: No registry lists this address`                        | IANA's bootstrap file names no registry for it, so Sniffer doesn't retry                           |
| `Couldn't look up: The registry's base in IANA's bootstrap file REASON`   | IANA names a registry base Sniffer refuses, and REASON says why                                    |
| `Couldn't look up: Couldn't reach the registry: REASON, trying again`     | Windows couldn't connect, and REASON is its own message, so Sniffer tries again                    |
| `Couldn't look up: The registry didn't answer in time`                    | The registry didn't finish its answer within 30 seconds                                            |
| `Couldn't look up: Windows didn't answer the DNS query within 10 seconds` | Windows' DNS client didn't answer within 10 seconds, and Sniffer tries again later                 |
| `Couldn't look up: Sniffer couldn't open Windows' HTTP stack: REASON`     | Windows refused its HTTP stack, so RDAP lookups can't run, and Sniffer doesn't retry               |
| `ADDRESS is not a public IP address.`                                     | `sniffer details` looks up public addresses only                                                   |

A lookup that may pass tries again after 1 minute, then waits twice as long each time, up to 6 hours.
One that can't pass, such as an address no registry lists or a Windows HTTP stack that won't open, is not retried.

## Pinging and tracing

| Message                                                            | Means                                                                                               |
| ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| `No answer from ADDRESS within N ms.`                              | Nothing answered in time, which can mean the address ignores echoes, as many routers and consoles do |
| `Reply from ROUTER: the host is unreachable.`                      | A router on the way says it can't reach the host, and Sniffer counts the echo as lost               |
| `Reply from ROUTER: the hop limit ran out on the way.`             | The echo passed through more routers than its hop limit allowed, and Sniffer counts it as lost      |
| `Windows couldn't send the echo to ADDRESS: its code is N.`        | Windows refused the echo, and N is the code it gave, such as 1231, the network location can't be reached, when the PC has no route to an IPv6 address |
| `ADDRESS is not the address of one host, so Sniffer sends it no echo.` | `0.0.0.0`, `::`, a multicast address and `255.255.255.255` name no single host                  |
| `ADDRESS is not an IPv4 or IPv6 address.`                          | `sniffer ping` and `sniffer traceroute` take an address, not a name                                 |
| `ADDRESS is not in your history, so Sniffer has not listed it as a peer.` | `--peer` pings only a peer in your history; leave `--peer` out to ping any address           |
| `ADDRESS did not answer. That doesn't mean it left, ...`           | A peer's router or console often ignores echoes, so only an answer proves a peer is up              |
| `*` in a hop's times, or `No answer.`                              | Nothing answered that probe or hop, and many routers never answer an echo whose hop limit ran out   |
| `Stopped at hop N: ADDRESS says the network is unreachable.`       | A router on the way can't carry the echo on, so the trace ends there                                |
| `Didn't reach ADDRESS within N hops.`                              | The target didn't answer within `--hops N`, 30 by default, which a target that ignores echoes never does |
| `--hops takes a whole number from 1 to 255, not X.`                | A hop limit is one byte, so 255 is the most                                                         |

## Lists

`sniffer lists` names each list's last error in its last column.

| Last error                                                      | Means                                                                                         |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `a capture started, so the download waits`                      | Lists whose size ceiling would pass 5 MB download only while no capture runs                  |
| `the server can't be reached: REASON`                           | The PC couldn't connect, and Sniffer keeps the last good copy                                 |
| `Sniffer couldn't open Windows' HTTP stack: REASON`             | Windows refused its HTTP stack, so no list can download, and Sniffer keeps the last good copy |
| `Sniffer couldn't start the download: REASON`                   | Windows couldn't start the download thread, and Sniffer keeps the last good copy              |
| `the server didn't answer in time`                              | The download passed its 1-hour budget, and Sniffer keeps the last good copy                   |
| `the download holds N records, fewer than half of the M in use` | Sniffer refused a list that shrank, and keeps the last good copy                              |
| `the download doesn't match its published SHA-256`              | An ip-location-db file didn't match its checksum, and was refused                             |
| `Sniffer couldn't hash the download to check it`                | Windows couldn't compute the file's SHA-256, and Sniffer keeps the last copy                  |
| `the file for 2026-11 isn't published yet`                      | DB-IP's file for this month isn't out, and Sniffer keeps last month's                         |
| `Sniffer couldn't read the saved LIST list: REASON`             | The saved copy was unreadable or corrupt, and Sniffer downloads that list again               |

After a restart, a list's last error names only its kind, such as `the server answered with an error code`, and `the last download failed` when an older Sniffer saved it, until the list's next try.
A failed list tries again after 1 minute, then waits twice as long each time, up to 6 hours, and runs again as soon as the network comes back.
When the lists thread ends by surprise, every command that reads the lists stops and says `Sniffer's lists service stopped`, with the cause when the service left one, before it prints anything.

## Storage

| Message                                                                                                           | Fix                                                                                                         |
| ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `Another Sniffer is using your storage. Close it and try again.`                                                  | Let `watch` or `record` end, then run the command again                                                     |
| `A newer Sniffer saved this storage, in layout 5; this one knows up to layout 4, so it leaves the file as it is.` | Use the newer Sniffer                                                                                       |
| `Sniffer couldn't find your AppData folders: REASON`                                                              | Windows couldn't name your AppData folders, and REASON says why                                             |
| `Sniffer couldn't use its storage: REASON`                                                                        | Sniffer couldn't read or write its storage, and REASON says why; check the disk, then run the command again |
| `Sniffer couldn't read its log: REASON`                                                                           | Windows refused to read `Sniffer.log`, and REASON says why; check the file, then run `sniffer logs` again   |

## Services

| Message                                   | Means                                                                             |
| ----------------------------------------- | --------------------------------------------------------------------------------- |
| `Sniffer's THREAD service stopped: CAUSE` | The named service thread ended by surprise as Sniffer stopped, and CAUSE says why |

## Recording

| Message                                                               | Fix                                                                               |
| --------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `Sniffer couldn't create FILE: REASON`                                | Name a file that doesn't exist yet, in a folder you can write                     |
| `Sniffer couldn't write the recording: REASON`                        | Windows refused a write to the file, and REASON is its own words, such as `the disk is full`: free space on the drive or record to another one |
| `Sniffer couldn't analyse FILE: This file isn't a Sniffer recording.` | Give `sniffer analyse` a file `sniffer record` made                               |
| `Sniffer couldn't save the numbers to FILE: REASON`                   | `the file already exists`: name a new file; `this drive cannot hold the save`: save to a drive whose file system has hard links, which a FAT32 or exFAT stick doesn't; otherwise REASON is Windows' own words |
| `cut short, its last line left out`, in the report                    | The recording stopped mid-line, and the report still reads every whole line       |
| `Sniffer won't run the session model on REPORT: REFUSAL.`             | The report misses a number the model needs, until a console recording measures it |

## On a Mac or Linux

`Sniffer runs on Windows 11.` means just that: the program does nothing else on any other system.
