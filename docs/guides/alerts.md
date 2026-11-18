# Alerts

What Sniffer tells you while `sniffer watch` or `sniffer record` runs, and how you choose which.

## Turning alerts on and off

Every alert is off until you turn it on with `sniffer alerts`.

```text
> sniffer alerts --new-peer on --line-loss on
Sniffer will tell you when a new peer appears.
Sniffer will tell you when your line starts losing packets.
```

`sniffer alerts` with no option lists the four alerts and whether each is on.
Sniffer saves the switches in your notebook, so they hold from one run to the next, and they stay on this PC like the rest of the notebook.
`sniffer export` leaves them out, since they belong to one PC.

## What each alert means

| Alert         | Tells you when                                                                      |
| ------------- | ----------------------------------------------------------------------------------- |
| `new-peer`    | A peer's address first appears in the table                                         |
| `listed-peer` | A peer on one of your lists first appears in the table, and the line names the lists |
| `new-device`  | A device that wasn't on the console's network when `watch` started appears there    |
| `line-loss`   | One of your line's echoes gets no answer in 4 seconds after an answered one         |

- A peer is new when this run's table first keeps its address, so Sniffer doesn't read your history, and a peer you met last week is new again in the next run.
- A hide rule keeps a peer out of the alerts as well as the table, so hiding a relay silences its alert, and [hiding-peers.md](hiding-peers.md) covers the rules.
- A peer whose hide rule you turn off or remove appears in the table then, so its new peer and listed peer alerts come then.
- A listed peer's alert comes beside its new peer alert when you switched both on.
- The line-loss alert fires on one lost echo, the first with no answer in 4 seconds after an answered one, and not on a run of them, so a line that stays down alerts once until an echo is answered.
- A device is new when Windows' neighbour table, the Mobile Hotspot's clients or the packets Sniffer heard name it after the first look, and the first look is the devices already there.
- A device that leaves and comes back isn't told twice, and the alert reads nothing while Sniffer captures this PC's own traffic, since there is no console network to read.
- Your line loses packets at the first echo with no answer after an answered one, and it is told again each time the line answers and then loses again.
- A line that never answered has no start to tell, and `watch` shows `no answer yet` in its line instead.
- No alert has a threshold: Sniffer tells you each fact once, with the counts it holds, such as `1 of 2 lost`, and doesn't judge how bad it is.

## Where you see them

`sniffer watch` and `sniffer record` end the frame that first sees an alert with one `Alert:` line for each, and later frames leave it out.

```text
Alert: new peer 203.0.113.9.
Alert: 203.0.113.7 joined, and is on your list Avoid.
Alert: new device B2:E8:59:76:0C:90 at 192.168.137.31.
Alert: your line lost an echo to 1.1.1.1, 1 of 2 lost.
```

When the table holds several new peers at once, as it does when a session starts, each gets its own line.

## Windows notifications

Each alert you switched on also raises a Windows notification while `sniffer watch` or `sniffer record` runs, so you see it with the console window behind a game.
Sniffer raises one notification for each kind of alert in a frame, such as `2 new peers` with their addresses, and a frame with a listed peer and a line loss raises two.

```text
New peer
203.0.113.9
```

- Sniffer uses Windows' own notification API, so nothing else needs installing, and the notification names Sniffer, which Sniffer registers once under `HKEY_CURRENT_USER\Software\Classes\AppUserModelId\rs.sniffer.Sniffer`, as [storage.md](../reference/storage.md#registry) says.
- Windows decides whether it shows one, and with notifications off in Settings > System > Notifications for your account, off for Sniffer or off by a group policy, Sniffer shows none, says why once in the frame and still prints the `Alert:` line.
- A notification stays on this PC: Sniffer turns Windows' notification mirroring off for each one, so Phone Link doesn't copy a peer's address or a list name to a phone.
- Only a command that shows frames, `watch` or `record`, raises a notification, and an alert you switched on raises nothing while neither runs.
- Sniffer doesn't ask for a sound, a button or an image, so a notification looks and sounds as Windows makes any plain one.
