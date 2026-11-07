# Storage

Where Sniffer keeps its data on the PC.
Nothing here ever leaves the PC.

## Folders

| Data                                          | File                                    | If lost              |
| --------------------------------------------- | --------------------------------------- | -------------------- |
| Labels, lists, notes, hide rules and settings | `%APPDATA%\Sniffer\Sniffer.sqlite`      | Your own words, gone |
| Peer history, every join                      | `%LOCALAPPDATA%\Sniffer\History.sqlite` | Past sessions, gone  |

Sniffer finds both folders through Windows' known folders, not environment variables.
It never writes next to the .exe, or to Documents, Desktop or Temp, so nothing is uploaded to OneDrive by accident.

## Format

Both databases are SQLite, the copy that comes with Windows.

| File             | Mode             | Survives                                            |
| ---------------- | ---------------- | --------------------------------------------------- |
| `Sniffer.sqlite` | WAL, full sync   | A crash or a power cut, for every change            |
| `History.sqlite` | WAL, normal sync | A crash, and a power cut loses the last few seconds |

A label, list or note is saved the moment you change it.
History is counted in memory and saved every 5 seconds, and when a join ends.
Sniffer never writes per packet, and never stores packet contents.
