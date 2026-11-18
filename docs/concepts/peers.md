# Peers

Who Sniffer counts as a peer in your session, and the states a peer goes through.
What Sniffer captures to find them is in [capture.md](capture.md).

## Who counts as a peer

Sniffer's session model sorts every address the console talks to into one of four kinds.

| Kind        | Means                                                                          |
| ----------- | ------------------------------------------------------------------------------ |
| Unconfirmed | A public address that is no company server, before a packet goes each way      |
| Player      | A public address that is no company server, talking both ways                  |
| Relay       | A company server carrying a steady stream                                      |
| Service     | Any other company server                                                       |

A Sony or Microsoft party host with a steady stream counts as a relay too, because party chat is steady.

A Sony or Microsoft address is no company server when it answers on the game's port.
The game's port is the port on your console that its other players use, which was 6672 for GTA Online on a PS5.
A port on the console belongs to one program, so traffic on the game's port belongs to the game and not to party chat.
In the PS5 recordings of 2026-11-17 and 18, five Sony addresses in AS33353 answered on port 6672 from their own ports.
Each played both ways with hundreds of packets and left with its lobby, like the other players.
Sniffer counts such an address even when the capture starts after it joined.
The Microsoft addresses in those recordings got packets from the game's port and never answered, so they stay services.
Sony's party chat isn't in the recordings, so a Sony address that never answers on the game's port stays a party host.
Such an address counts as a player, and `sniffer analyse` counts it as a player when it measures the session numbers, but its Owner column still says PartyHost, because the Owner column names the network and the Session column says what the peer did.

## Players behind one address

Two players on one home connection reach you from one address, and Sniffer's table has one row for it.
Each player's console uses its own UDP port, so `203.0.113.34` sent from port 1043 and from port 6672 at the same time for over 1,000 seconds in the recording of 2026-11-17, at about 13.8 packets a second against 7.6 for one player.
Sniffer looks at the source port of every packet the peer sent, never at the ports your console sent to, since your console also probes extra ports when a player joins.
A port counts as a player once packets came back to it more than once after another port had sent, so a player who only changed ports does not count twice.
In the same recordings `203.0.113.32` and `203.0.113.33` switched ports and returned to the old port once, and `203.0.113.34` returned to each of its two ports thousands of times, as [measurements.md](../reference/measurements.md) says.
The row's Rate factor cell then ends with `2 players`, and `sniffer peer` prints a `Players` line, because one address carries more than one player's packets and its Rate factor is no single player's.
Sniffer tracks 4 source ports per address, so it never names more than 4 players for one address.
No timer decides this, only the order in which the ports sent.

## A peer's owner

Sniffer also says whose network a peer is on, the same class `sniffer analyse` gives it.

| Owner     | Means                                                                              |
| --------- | ---------------------------------------------------------------------------------- |
| Unlisted  | A network on no company list                                                       |
| Company   | A game company's network, such as Rockstar's AS46555 or Valve's AS32590            |
| PartyHost | A party host's network, Sony's AS33353 or AS25562, or Microsoft's AS8075           |

`sniffer watch --columns all` shows it in the Owner column, with or without a report, and `sniffer details ADDRESS` prints it too.
The class comes from the AS list built into `sniffer.exe`, so `sniffer analyse`, `sniffer watch` and `sniffer details` give one address the same owner.
The Company networks are the `game-company` table of `network-tables.json`, Rockstar, Valve, Blizzard, Riot and Bungie, each with its RDAP record, so their servers never count as players.
Only a Company or PartyHost network can make a peer a relay or a service, unless it answered on the game's port, and telling which takes a report, as below.

An address becomes a player once one packet has gone each way, which is when it joined.
In the GTA Online recordings of 2026-11-17, every address outside the companies that answered your console went on to exchange at least 17 packets each way, so no address answered once and stopped.

Every time and count behind the kinds and states, such as the Goodbye size, comes from an analyser's report of a real recording, as [recording.md](../guides/recording.md) says.
`sniffer watch --numbers REPORT` groups its rows by state and sums up services and relays in one line under the table, and with `--columns all` it shows each peer's kind and state in its Session column, which says Unmeasured without a report.
While capturing live, Sniffer reads the company lists as `sniffer analyse` does, from the AS list built into `sniffer.exe`, so with a report `sniffer watch` names a company server a service, and a relay once its stream turns steady.
A report without Stream gap and Stream lasts names every company server a service, because only those two numbers tell a relay's steady stream.

## Peer states

A peer is joined or left, and Sniffer never decides either from how long a peer was silent, because a silence can always end.

| State          | Which packets make it                                                                                          |
| -------------- | -------------------------------------------------------------------------------------------------------------- |
| Joined         | The peer's first packet, or packets both ways after the peer left                                              |
| Left           | A player's first packet of the Goodbye size, in either direction                                               |
| Paused         | You paused the capture, the adapter went away, or a run failed and kept its peers                              |
| No direct link | Packets from your console to an address that never answered, once the console sent on to every joined player |

The Goodbye size is the game's goodbye, and `sniffer analyse` measures it from the players whose packets stopped both ways and who then got one packet from the console.
It's the size that packet has for more than half of those players.
A player still in the lobby when the recording ends is in the middle of its stream, so it never counts.
In GTA Online it's 67 bytes.
When a player leaves cleanly, both directions stop at once, and about 15 seconds later one goodbye goes each way.
When a player drops out, the console keeps sending to it for about 15 seconds, and then the console alone sends the goodbye.
Either way, the player leaves on the first goodbye, and its stay ends at its last packet before it.

A goodbye counts only from a player, so a company server or an unconfirmed address that sends a packet of the same size stays joined.
After a player left, a packet of the Goodbye size never starts a new stay, so the second goodbye of a clean departure counts no rejoin.
Any other packet starts a new stay and counts a rejoin once packets have gone both ways since the peer left.
One address can carry players that come and go one after another, so a rejoin can be another player.
In the lobby switch recording of 2026-11-18, Sony's `104.142.185.192` carried three players in turn, each from its own port, and showed two rejoins.
Ending a stay per port instead would have kept a player who changed ports joined after it left, in the GTA Online recording of 2026-11-17, so a stay ends for the whole address.
A game that sends no goodbye, or a player whose console never stops sending to it, keeps the peer joined until the capture ends.

## No direct link

Some addresses get a burst of packets from your console and never answer.
In the recordings of 2026-11-17 and 18, seven addresses in the day recording and one in the night recording got 16 to 22 packets from the console in 4.07 to 4.27 seconds, alternating between the address's own port and the game's port, and never sent a packet back.
Nothing in those packets says the console gave up, and an address that answers late is a player like any other, so Sniffer never waits a length of time for it.
It looks at the order of your console's packets instead: once your console has sent a packet to every player that is joined, after its last packet to the address, the console went on without it, and the Session column says `Unconfirmed, no direct link`.
Only the players your console sent to after its first packet to the address count, so an old lobby's players that still wait for their goodbye hold nothing back.
With no joined player to compare with, the address stays `Unconfirmed, joined`.
The address never joined, so it never counts in the lobby, and a packet from it ends the state, since it then answered.
The Lobby line names how many addresses of the lobby have no direct link, after its players, because the game can still reach such a player another way.
In the lobby switch recording of 2026-11-18, you counted 29 other players, and Sniffer counted 27 players and 2 addresses with no direct link.
Your console must also have sent the address more packets than Sends before an answer, the most packets it sent any address before that address's first answer in the analysed recording.
That number is 8 in the GTA Online recording of 2026-11-17, so with its report no address in that recording or the night one shows the state before it answers.
A report without Sends before an answer shows no address with no direct link.
The console must also have sent more packets since the address's last than the most it sent between two of the address's own, so a pace the address itself showed is never read as a stop.

## Players in the lobby

With a report, `sniffer watch` shows `Lobby since TIME, N players` above the table, and `sniffer analyse` gives each lobby a line like it.
The count is the players that are joined, so an unconfirmed address, a relay and a service never count, and no time window decides it.
A lobby starts at the first packet of its first player.
When a player of the lobby leaves, Sniffer takes the players that were in the lobby at that player's last packet, and once more than half of them have left, the lobby has switched.
More than half is the plain meaning of most, and no number of Sniffer's own sets it.
The new lobby starts at the first packet of the first player whose stay starts after that last packet, and until such a player joins, `sniffer watch` shows no lobby line.

In the five lobby switches of the GTA Online recording of 2026-11-17, the old lobby's last packets came 3.3 to 4.0 seconds before the new lobby's first, so a player of one lobby never counts as present in the next.
Because a player leaves only on its goodbye, the count holds both lobbies for about 15 seconds after a switch, until the old lobby's goodbyes arrive.
In that recording Sniffer found all five switches, and once the old lobby's goodbyes had arrived it counted 24 players where the player counted 22, two of them Sony addresses, and 10 where the player counted 8.
In the night recording of the same day, it counted 23 to 25 players in the first minute, when the player counted 25.

## A peer's times

A join is one stay, from a peer's first packet to its last.
A peer's time stayed is the sum of its stays, so the time it was away is left out.
A stay still open ends at its last packet, not at now.
`sniffer peer` shows the peer's newest session in your history beside every session, and `sniffer watch --numbers` shows the time stayed for the session it measures.
`sniffer watch` shows each peer's sessions before this one in its Seen before column, and with `--columns all` your note for the peer beside it, so a returning player stands out.

## Relays

Some games move a player onto a relay when a direct link fails, often because of NAT.
The player's own address then goes silent, and their traffic arrives from the relay.

| Relay       | What Sniffer sees                                            |
| ----------- | ------------------------------------------------------------ |
| Game server | A company address, like Rockstar's, carrying several players |

Sniffer can't split the players inside a relay, so a relay stays one row.
Sniffer reads each packet's addresses, ports, size and time, and none of them says which player a relay's packet carries.
So Sniffer never marks a player as behind a relay, and a player whose traffic moves onto a relay stays joined until its goodbye.
In the GTA Online recordings of 2026-11-17 and 18, Rockstar's `185.56.65.169` burst 1.2 to 2.4 seconds after every lobby switch, and every player of the old lobby still left with its own goodbye about 15 seconds later.
