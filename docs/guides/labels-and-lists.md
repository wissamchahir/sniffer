# Labels and lists

How to mark the peers you meet, with a label, a note, and lists of your own.
All of it stays on the PC, in `Sniffer.sqlite`, saved the moment you change it, as [storage.md](../reference/storage.md) says.

## Label a peer

A label is a short name you give a peer's address, IPv4 or IPv6, and `sniffer watch` shows it in the peer's row.

```text
> sniffer label --peer 203.0.113.7 --text "Friend from GTA"
Saved 203.0.113.7's label, Friend from GTA.
```

Each frame of `sniffer watch`, and of `sniffer record`, shows a labelled peer's label in its Label column, such as `Friend from GTA`, and with `--columns all`, its note in its Note column on the same row.
`sniffer label --peer 203.0.113.7` without `--text` clears the label.

## Add a note

A note is longer text about a peer, such as what happened in a session.

```text
> sniffer note --peer 203.0.113.7 --text "Met in a heist"
Saved 203.0.113.7's note.
```

Without `--text`, it clears the note.
Text with spaces goes in quotes, and a value can't start with `--`, so a note can't either.

## Put a peer on your lists

A list is any name you choose, such as Friends or Cheaters, and a peer can be on several.

```text
> sniffer list --peer 203.0.113.7 --add Friends
Added 203.0.113.7 to Friends.
```

`--remove Friends` takes the peer off again, and says `Took 203.0.113.7 off Friends.` A list needs a name, and taking a peer off a list it isn't on says `That peer isn't on that list.`

## Read it back

```text
> sniffer peer --peer 203.0.113.7
203.0.113.7
Label: Friend from GTA
Note: Met in a heist
Lists: Friends
Never seen.
```

`Never seen.` means the peer isn't in your history yet; once it is, the line says how many sessions it was in, how many of them were in the last 24 hours, the last 7 days, the last 30 days and the last 365 days and in all time, and lists each session.
`sniffer history` lists every peer in your history, the one seen last first.

## Move them to another PC

```text
> sniffer export C:\Users\you\notebook.json
Exported 2 labels, 1 note and 2 list entries to C:\Users\you\notebook.json.
> sniffer import C:\Users\you\notebook.json
Labels: 1 added, 1 kept, 0 replaced.
Notes: 0 added, 1 kept, 0 replaced.
List entries: 1 added, 1 kept, 0 replaced.
```

`sniffer export` writes one new JSON file, and refuses a file that already exists.
The file holds every label, note and list, keyed by address as text; hide rules and the adapter choice stay on the PC, since they belong to it.
`sniffer import` merges the file into the PC you run it on: an address with no label, note or list entry gets the file's own, and where both have one your PC's own stays and counts as kept.
`sniffer import FILE --replace` lets the file win where both hold one and they differ, and counts those as replaced, while an identical label or note and a list entry already present count as kept.
An import never removes an entry, and a file with one invalid entry changes nothing and names the entry.
A label and a list name hold at most 256 bytes, and a note at most 16,384 bytes.

To add a list of addresses at once, put one IPv4 or IPv6 address on each line:

```text
> sniffer list --add Friends --from addresses.txt
Added to Friends: 2 added, 0 kept, 0 replaced.
```

Blank lines are skipped, and anything else is refused with its line number.
The same import limits apply, and one bad line adds nothing.
Add `--check` to `sniffer import FILE` or `sniffer list --add LIST --from FILE` to see what the file would add, keep and replace, and every refused line in a plain text list, without changing your notebook.

```text
> sniffer list --add Friends --from addresses.txt --check
For Friends: would add 2, keep 0 and replace 0.
```

## One Sniffer at a time

Only one Sniffer can use your storage at a time.
While `sniffer watch` or `sniffer record` runs, these commands say `Another Sniffer is using your storage. Close it and try again.`, so label a peer once the capture ends.
