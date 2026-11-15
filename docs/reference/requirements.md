# Requirements

What Sniffer needs to run.

| Need     | Sniffer works with                                                                     |
| -------- | -------------------------------------------------------------------------------------- |
| Windows  | Windows 11                                                                             |
| Hardware | x64 or ARM64                                                                           |
| Capture  | [Npcap](https://npcap.com/#download) 1.86 or newer, installed by you                   |
| Clock    | Windows' own ICU, `icu.dll`, which Windows 11 holds, for a peer's local time           |

Sniffer doesn't support Windows 10.

A Windows notification for an alert needs Settings > System > Notifications on, and no other command needs it.

## Npcap

Npcap's free license doesn't let Sniffer bundle or silently install it, so you install it yourself from npcap.com.
Npcap 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed.

| Npcap                            | Sniffer                                                           |
| -------------------------------- | ----------------------------------------------------------------- |
| Older than 1.86                  | Asks you to update                                                |
| Installed, but broken            | Points to Npcap's repair or a reinstall                           |
| Installed with admin-only access | Says each capture start asks for administrator approval           |
| Installed normally               | Captures as a standard user                                       |

Sniffer loads Npcap from `C:\Windows\System32\Npcap\` when it starts, so it never loads an old WinPcap by mistake.
It reads the admin-only setting from the `npcap` service's registry key.

## Admin rights

Sniffer runs as a standard user.
Only Npcap's admin-only mode makes a capture ask for administrator approval.

Sniffer never turns Mobile Hotspot or Internet Connection Sharing on or off.
You set it up in Windows, as in [console-sharing.md](../getting-started/console-sharing.md), and Sniffer only finds the adapter it shares on.
