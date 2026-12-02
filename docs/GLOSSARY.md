# Sniffer's words

The words Sniffer's docs, commands and code use, each with one meaning.
Where a word has a near synonym the code avoids, the entry says so.

## Who is in the game

**Peer**:
An address your console exchanged packets with, with everything Sniffer knows about it.
_Avoid_: Player (a peer's kind), host, node

**Player**:
A peer's kind: a public address that sends and receives, outside every company list or on the game port.
_Avoid_: User, gamer

**Unconfirmed**:
A peer's kind: an address outside every company list, or on the game port, that hasn't yet both sent and received.
_Avoid_: Pending, unknown

**Game port**:
A console port the game's players use, learned from unlisted peers heard both ways, or a port a peer uses at both ends.
_Avoid_: Player port

**Relay**:
A peer's kind: a company server carrying a steady stream, so the players behind it show as one row.
_Avoid_: Proxy, TURN server

**Company service**:
A peer's kind, shown as "Service": any company server that is not a relay.
_Avoid_: Server

**Join**:
One stay of a peer, from its first packet to its last, ended by a packet either way of the goodbye size the session numbers measured, while the peer is a player.
_Avoid_: Connection, visit

**Rejoin**:
A join after the first one of the same peer in the same sniff.
_Avoid_: Reconnect

**Sighting**:
One read of everything the engine knows about a peer, as a row of the watch table.
_Avoid_: Row, entry

## Capturing

**Capture**:
Listening to the console's traffic as it passes through the PC.
Capture only listens, and never sends, spoofs or redirects traffic.
_Avoid_: Sniffing (the verb for a whole sniff, not for the capture)

**Sniff**:
One capture from its start to its end, saved as one entry in history, numbered by a `SniffNumber`.
_Avoid_: Session (the session model reads one, but a session is the engine's word for the model below)

**Run**:
One opening of an adapter inside a capture, numbered by a `RunNumber`; a capture that moves to another adapter starts a new run.
_Avoid_: Attempt

**Session**:
The model that sorts a capture's peers into kinds and states, from the session numbers.
_Avoid_: Sniff (a sniff is the saved capture, not the model)

**Peer state**:
Where the session puts a peer: joined, left, paused or no direct link; in code, one `session::State`.
_Avoid_: Status

**Lobby**:
The players the session counts as joined, and the addresses first heard since the previous lobby ended that have no direct link.
_Avoid_: Room, match

**Session numbers**:
The times and counts behind the kinds and states, each measured by the analyser from a real recording.
_Avoid_: Thresholds, constants

**Flow**:
What a peer's datagrams add up to: the traffic and rates each way, the gaps between received packets, the ports each side used, the hop limits it arrives with and the players behind it; a peer keeps one for the run, and each of its joins keeps one in history.
_Avoid_: Stats, connection

**Recording**:
A file of a capture's packets that `sniffer record` writes and `sniffer analyse` reads.
_Avoid_: Dump, pcap

## Your own data

**Notebook**:
Everything you wrote on the PC: labels, notes, lists, hide rules and settings, in `Sniffer.sqlite`.
_Avoid_: Database, profile

**Setting**:
A value the notebook keeps by name for this PC: the adapter, device and mirroring choices, the line target, the lookups switch, each place column's switch, each alert switch and the window's own choices; in code, one `SettingValue`.
_Avoid_: Option, preference, config

**History**:
Every sniff's peers and joins, kept apart from the notebook in `History.sqlite`.
_Avoid_: Log

**Label**:
The name you give a peer.
_Avoid_: Username, nickname (Sniffer never looks up usernames)

**PeerLists**:
Your own named lists of peers in the notebook, such as "cheaters".
_Avoid_: Lists (that name is the downloaded lists below)

**Hide rule**:
A rule that takes matching peers out of the watch table, by address, block, network, organization, type, country or port; it never blocks traffic.
_Avoid_: Filter, block rule

**Rule number**:
The number a hide rule keeps for life, kept in the stored format; in code, `RuleId`.
_Avoid_: Rule ID shown to users

**Alert**:
A Windows notification Sniffer raises for a new peer, a listed peer, a new device or your line losing packets, each behind its own switch; in code, one `AlertKind`.
_Avoid_: Warning, notice

**Mirroring**:
The capture choice that turns on Npcap's promiscuous mode, so the adapter also hands over frames addressed to other devices.
_Avoid_: Promiscuous, sniffing mode

**Line**:
The service that pings your own connection, so you see its lag beside the peers'.
_Avoid_: Connection monitor

**Pinger**:
The part that sends the ICMP echoes you ask for, the one thing besides lookups that sees a peer's address.
_Avoid_: Scanner

## Downloaded data

**List**:
One downloaded file of address ranges or names that Sniffer reads, such as the Steam relay list or `origin-asn`.
_Avoid_: Feed, blocklist

**Catalogue**:
The built-in table of every list: its source, its format, its refresh time and its size ceiling.
_Avoid_: Registry, index

**Ledger**:
The file that dates each list, names the file that holds it and saves each failure by kind, never by sentence.
_Avoid_: Cache index, manifest

**IP type**:
What an address is, such as Local, Hosting, VPN or Game server, decided from the lists.
_Avoid_: Category, class

**Owner**:
Whose network a peer is on: Unlisted, Company or Party host.
_Avoid_: ISP

## Games and platforms

**Game member**:
The module under `games` that holds what Sniffer knows about one game, such as GTA Online, as rows of the network tables.
_Avoid_: Plugin, game profile

**Platform member**:
The module under `platforms` that holds what Sniffer knows about one console platform, such as PlayStation or Xbox, as rows of the network tables.
_Avoid_: Console (the device, not its maker's networks)

**Network tables**:
Sniffer's own built-in list of company networks, words and caps, made from the general file and every member's rows.
_Avoid_: Company list

## How the engine runs

**Service**:
One thread of the engine that owns one kind of state, such as capturing, lookups, lists, storage, session, line and recorder.
_Avoid_: Actor, worker (a worker is a thread a service starts)

**Feed**:
The stream a capture sends the services that subscribe to it: Started, Resumed, Datagram, Paused and Closed.
_Avoid_: Channel, event stream

**Changes**:
The doorbell every service rings once after a batch or command that changed its state, so a waiter looks only then.
_Avoid_: Notifications, events

**Stop**:
A service's command to end at once, handling no command after it is asked.
_Avoid_: Cancel, shutdown

**Finish**:
A service's command to handle everything already queued, then end.
_Avoid_: Drain (the step inside it), close

**Readiness**:
The one answer to "is what I need ready to read": ready, stopped with why, late, or interrupted.
_Avoid_: Wait, startup

**Need**:
One thing a command names for readiness, such as the capture started or the lists loaded.
_Avoid_: Requirement

**Revision**:
The number of the watch view that moves exactly when what the view shows changes.
_Avoid_: Version, tick

**Intent**:
A method on `Sniffer` that does one thing a front end asks, such as pause or choose.
_Avoid_: Action, command (a command is the program's, or a service's letter)

**Seam**:
A place where the engine meets Windows or the network through a trait, so a test replaces it.
_Avoid_: Interface (the engine's own `Sniffer` is its interface), mock point

**Wording**:
The program's one module that holds every sentence a user reads.
_Avoid_: Strings, messages
