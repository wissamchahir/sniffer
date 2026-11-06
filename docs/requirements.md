# Requirements

What Sniffer needs to run.

| Need     | Sniffer works with                                                                     |
| -------- | -------------------------------------------------------------------------------------- |
| Windows  | Windows 11                                                                             |
| Hardware | x64 or ARM64                                                                           |
| Capture  | [Npcap](https://npcap.com/#download) 1.86 or newer, installed by you                   |
| Graphics | DirectX 12 or Vulkan, with a software fallback for virtual machines and remote desktop |

Sniffer doesn't support Windows 10.

## Npcap

Npcap's free license doesn't let Sniffer bundle or silently install it, so you install it yourself from npcap.com.
Npcap 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed.

| Npcap                            | Sniffer                                                           |
| -------------------------------- | ----------------------------------------------------------------- |
| Missing                          | Opens one screen with the npcap.com link and a Check again button |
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
You set it up in Windows, as in [console-sharing.md](console-sharing.md), and Sniffer only reads its state and finds the adapter.
