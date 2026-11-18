# Peers

Who Sniffer counts as a peer in your session, and the states a peer goes through.
What Sniffer captures to find them is in [capture.md](capture.md).

## Who counts as a peer

Sniffer's session model sorts every address the console talks to into one of four kinds.

| Kind        | Means                                                                          |
| ----------- | ------------------------------------------------------------------------------ |
| Unconfirmed | A public address that is no company server, with too few packets each way yet |
| Player      | A public address that is no company server, talking both ways                  |
| Relay       | A company server carrying a steady stream                                      |
| Service     | Any other company server                                                       |

A Sony or Microsoft party host with a steady stream counts as a relay too, because party chat is steady.

A Sony or Microsoft address is no company server when your console sent to it on the game's port, the port your console sends from, which was 6672 for GTA Online on a PS5.
Players join the lobby by that port, and in the recordings of 2026-11-17 and 18 that was true of two Sony addresses in AS33353, `104.142.181.192` and `104.142.189.192`, which joined in a lobby burst, played both ways on their own ports and left with the lobby, exactly like players.
No Rockstar or Microsoft address ever got a packet on the game's port in those recordings, and Sony's party chat is not in them, so a Sony address that never got one stays a party host.
Such an address counts as a player, and `sniffer analyse` counts it as a player when it measures the session numbers, but its Owner column still says PartyHost, because the Owner column names the network and the Session column says what the peer did.

## A peer's owner

Sniffer also says whose network a peer is on, the same class `sniffer analyse` gives it.

| Owner     | Means                                                                              |
| --------- | ---------------------------------------------------------------------------------- |
| Unlisted  | A network on no company list                                                       |
| Company   | A game company's network, Rockstar's AS46555 or AS202021                           |
| PartyHost | A party host's network, Sony's AS33353 or AS25562, or Microsoft's AS8075           |

`sniffer watch` shows it in the Owner column, with or without a report, and `sniffer details ADDRESS` prints it too.
The class comes from the AS list built into `sniffer.exe`, so `sniffer analyse`, `sniffer watch` and `sniffer details` give one address the same owner.
Only a Company or PartyHost network can make a peer a relay or a service, unless your console sent to it on the game's port, and telling which takes a report, as below.

An address becomes a player only after at least Packets to show packets go each way, so one stray probe never counts as a player.

Every time and count behind the kinds and states, such as Packets to show, comes from an analyser's report of a real recording, as [recording.md](../guides/recording.md) says.
`sniffer watch --numbers REPORT` shows each peer's kind and state in its Session column, and without a report the column says Unmeasured.
While capturing live, Sniffer reads the company lists as `sniffer analyse` does, from the AS list built into `sniffer.exe`, so with a report `sniffer watch` names a company server a service, and a relay once its stream turns steady.
A peer that went quiet together with others shows `Behind relay` once its relay is named.

## Peer states

| State        | When                                                                              |
| ------------ | --------------------------------------------------------------------------------- |
| Active       | Packets keep arriving either way                                                  |
| Quiet        | No packet either way for longer than an active player's gaps                      |
| Behind relay | Went quiet together with many others while a relay stream started                 |
| Left         | No packet either way for longer than any player still in the session              |
| Paused       | You paused the capture, the adapter went away, or a run failed and kept its peers |

A peer's state follows the packets in both directions, so a server your console keeps sending to stays active.
A packet either way from a quiet or behind-relay peer makes it active again, without counting a rejoin.
A packet either way after left starts a new join and counts a rejoin.
A peer behind a relay also counts as left when its relay leaves.

## A peer's times

A join is one stay, from a peer's first packet to its last.
A stay behind a relay ends at its relay's last packet, so the time it spent behind the relay counts as stayed.
A peer's time stayed is the sum of its stays, so the time it was away is left out.
A stay still open ends at its last packet, not at now.
`sniffer peer` shows the peer's newest session in your history beside every session, and `sniffer watch --numbers` shows the time stayed for the session it measures.
`sniffer watch` shows each peer's sessions before this one in its Seen before column, and your note for the peer beside it, so a returning player stands out.

## Relays

Some games move a player onto a relay when a direct link fails, often because of NAT.
The player's own address then goes silent, and their traffic arrives from the relay.

| Relay       | What Sniffer sees                                            |
| ----------- | ------------------------------------------------------------ |
| Game server | A company address, like Rockstar's, carrying several players |

Sniffer can't split the players inside a relay, so a relay stays one row.
