# Storage

Where Sniffer keeps its data on the PC.
Nothing here ever leaves the PC.

## Folders

| Data                                           | File                                    | If lost              |
| ---------------------------------------------- | --------------------------------------- | -------------------- |
| Labels, lists, notes, hide rules and settings  | `%LOCALAPPDATA%\Sniffer\Sniffer.sqlite` | Your own words, gone |
| Peer history, one entry per join               | `%LOCALAPPDATA%\Sniffer\History.sqlite` | Past sessions, gone  |
| Downloaded lists, RDAP and reverse DNS answers | `%LOCALAPPDATA%\Sniffer\Cache\`         | Fetched again        |
| The log of Sniffer's services and captures     | `%LOCALAPPDATA%\Sniffer\Sniffer.log`    | Started again        |

An earlier version kept the notebook in `%APPDATA%\Sniffer`, and the first run of this version moves it to the local folder once, so your labels, lists, notes and hide rules survive.
If an older Sniffer still holds that notebook, the first run says another Sniffer is using your storage, and a later start moves it once the older one closes.
If a move stops part way, the next start finishes it, so the labels, lists, notes and hide rules left in its log still arrive.
A local notebook that has its own log keeps it, and the roaming log an earlier move left beside it stays where it is.

History keeps one entry per join, not one per peer per capture.
Each entry also keeps its highest packet second and highest byte second, each with that second's start.
Each entry also keeps each direction's smallest and largest packet size, so its average is the byte total divided by the packet count.
Each entry also keeps the spread of its latest 64 gaps between received packets.
Each entry also keeps the first, last and in-between ports each side used, and how often each side's port changed.
With `--numbers REPORT`, a packet that starts a new join begins the next entry, and the packets after it stay in that entry.

Sniffer finds its folders through Windows' known folders, not environment variables.
It never writes its own data next to the .exe, or to Documents, Desktop or Temp, so nothing is uploaded to OneDrive by accident.
A recording goes only where you name it.

## Registry

Sniffer writes one registry key, and only the first time it raises a Windows notification, which needs an alert you switched on, as [alerts.md](../guides/alerts.md#windows-notifications) says.

| Key                                                                | Value         | Holds     | Why                                                       |
| ------------------------------------------------------------------ | ------------- | --------- | --------------------------------------------------------- |
| `HKEY_CURRENT_USER\Software\Classes\AppUserModelId\rs.sniffer.Sniffer` | `DisplayName` | `Sniffer` | Windows shows it as the name of the app that sent a notification |

Sniffer never removes the key.
Delete it in Registry Editor to forget it, and Sniffer writes it again at the next notification.

## One Sniffer at a time

Sniffer opens both databases with SQLite's exclusive locking mode, so one Sniffer process holds them for as long as it runs.
Another Sniffer, or any other tool, can't read or write them until it closes.
While `watch` or `record` runs, `label`, `note`, `list`, `export`, `import`, `peer`, `history`, `choose`, `settings`, `set`, `alerts`, `types` and `unhide` say another Sniffer is using the storage.

## Cache

`Cache\lists\` holds the list ledger and the list files it names:

| File                 | Holds                                                                                               |
| -------------------- | --------------------------------------------------------------------------------------------------- |
| `ledger.tsv`         | Each list's last update, its validators, its retry time, the kind of its last failure and its stamp |
| `ledger.lock`        | The lock that stops two Sniffers saving the ledger at once                                          |
| `<key>`              | A list whose name carries no date                                                                   |
| `<key>-<stamp>.mmdb` | A dated database, named with the day or month the ledger records                                    |

`Cache\lookups\` holds one file per kept answer, named `registration-<address>` or `hostname-<address>`, with an IPv6 address written as 32 hexadecimal digits.
Its first line is `until <seconds>`, the moment Sniffer stops using the answer, and its second is `kept <seconds>`, when the answer arrived.
An older registration file without `kept` is dated by `until` minus its 24-hour lifetime, and an older hostname file is asked again rather than dated by a guess.

Sniffer writes a cache file whole: it writes a `<name>.<process>-<stage>.partial` file first, then renames it over the name, so a reader sees the old file or the new one, never half of either.
Sniffer reads a cache file only up to the longest its source can write: the RDAP answer's ceiling for a kept answer, the list's own size ceiling for a list file, and every list's ceiling together for the ledger.
A cache file longer than its limit is reported and left unread, so a file something else made larger cannot stop a start.
A start removes the `.partial` files a killed run left, unless another Sniffer is still writing one.
The ledger keeps a failure's kind, a word such as `status` or `unfinished`, never its sentence, so the app words it again after a restart.
A ledger an older Sniffer wrote kept a sentence there, and reads as a failure of unknown kind, which retries on its saved schedule.
The ledger and the list files it names are synced to the disk, so a power cut doesn't leave a list file the ledger dates but can't be read.
An answer kept for a lookup is written whole but not synced, because Sniffer can look it up again.
A start also removes the kept answers whose `until` has passed.

## Log

`Sniffer.log` is plain text, one line for each time a service starts, stops or fails, and each time a capture run starts, resumes, pauses or closes.
Each line is a time in RFC 3339 UTC, then `service` and the service's thread name, such as `capturing`, with `started`, `stopped` or `failed`, or `capture` and the run's number with `started`, `resumed`, `paused` or `closed`:

```text
2026-11-16T10:00:00.25Z service capturing started
2026-11-16T10:00:00.31Z capture 1 started
2026-11-16T10:01:00.4Z capture 1 closed
2026-11-16T10:01:00.42Z service capturing stopped
```

It never holds a peer's address, label or note, an adapter's name, or the words a failure left, since those words can hold anything.
It holds at most 1,048,576 bytes, and when a line would pass that, Sniffer keeps only the newest half first, from a whole line.
Every command that starts a service writes to it, and `sniffer logs` prints it.
One running Sniffer writes each service's start once and its stop once, in time order, and two Sniffers running at once interleave their lines.
A log Sniffer can't write is left as it is, and never stops a command.

## Moving a notebook

`sniffer export FILE` writes your labels, notes and lists to one new JSON file, and `sniffer import FILE [--replace] [--check]` merges one back or checks it without changing your notebook.
Its `format` is `sniffer-notebook` and its `version` is 1, then `labels`, `notes` and `lists` keyed by each address as text.
Hide rules, the adapter choice, the device choice, the mirroring choice and the alert switches stay out, since they belong to one PC.
An import merges and never removes: an address with no label, note or list entry gets the file's own, and where both exist the PC's own stays, while `--replace` lets the file win.
An import reports an identical label or note, and a list entry already present, as kept rather than replaced.
An import is one transaction, so a file with an invalid entry changes nothing and names the entry.
An export or import file is at most 67,108,864 bytes, a label and a list name are at most 256 bytes, and a note is at most 16,384 bytes; the notebook refuses a longer one when you type it, and an import or export refuses a file that holds one.
An import file also holds at most 2,097,152 values, so the tree it parses into takes no more memory than the file.
`sniffer list --add LIST --from FILE [--check]` reads a plain text list, one IPv4 or IPv6 address per line, skips blank lines, and refuses anything else with its line number, or with `--check` lists every refused line and changes nothing; it holds at most 20,000 addresses.

## Format

Both databases are SQLite, the copy that comes with Windows.
Each file carries Sniffer's own SQLite application ID, and Sniffer refuses a SQLite file another program made instead of creating its tables inside it.
A corrupt file, or one that isn't a SQLite database, is kept beside it with `.corrupt` added to its name, then `.corrupt2` and so on for each later one, and a new one starts, with the problem shown in `watch`.
A file that carries a version newer than this Sniffer knows, whether a database, a recording, a notebook export or the lists' ledger, is refused with a sentence naming the newer version, and is never migrated or overwritten.

| File             | Mode             | Survives                                                                              |
| ---------------- | ---------------- | ------------------------------------------------------------------------------------- |
| `Sniffer.sqlite` | WAL, full sync   | A crash or a power cut, for every change                                              |
| `History.sqlite` | WAL, normal sync | A crash loses at most the last 5 seconds, and a power cut can lose the last saves too |

An address is saved as its text, so a label, a list entry or a history row can name an IPv4 or IPv6 address, and an older file's numbers become that text at the first open.
A label, list or note is saved the moment you change it.
History is counted in memory, and saved within 5 seconds of a change, when a capture starts, pauses or closes, and when Sniffer stops.
A save that fails is retried in 5 seconds, and its problem stays on screen until a save succeeds.
A sniff that can't be written doesn't stop later sniffs from saving.
A command exits 1 and says why when that last save failed.
Sniffer never writes per packet, and never stores packet contents.
A saved label, note, list, rule or setting that Sniffer can't read is skipped and counted, so one bad row doesn't hide the rest of the notebook.
A database that can't roll back a failed write is reported as a storage problem, and later reads and writes are refused instead of lost.
