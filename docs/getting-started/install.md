# Install

How to get Sniffer running on a Windows 11 PC.
What it needs is in [requirements.md](../reference/requirements.md).

## Install Npcap

1. Download [Npcap](https://npcap.com/#download) 1.86 or newer, since its free license doesn't let Sniffer bundle or install it for you.
2. Run its installer.

Npcap's installer offers to restrict capture to administrators.
Sniffer works either way: with that restriction on, each capture start asks for administrator approval, and without it, Sniffer captures as a standard user.
Sniffer loads Npcap from `C:\Windows\System32\Npcap\`, so it never loads an old WinPcap by mistake.

## Install Sniffer

1. Download the zip for your PC: `x64` for Intel and AMD processors, `arm64` for Arm ones.
2. Check it: the hash that `Get-FileHash` prints for the zip in PowerShell matches the one in its `.sha256` file.
3. Unzip it into a folder of your own, such as one in your user folder.

Sniffer needs no installer, and writes nothing of its own next to `sniffer.exe`; a recording goes where you name it.

## The first run

Open a terminal in the folder that holds `sniffer.exe`, and run `sniffer status`.

```text
Npcap 1.88, captures as a standard user
Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24
No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.
Stopped
0 peers
```

The first line names Npcap's version, and the second the adapter Sniffer would capture on, and why.
The beta may be unsigned, so Windows SmartScreen can warn before its first run; More info, then Run anyway, lets it run.
If Npcap is missing, too old or broken, `sniffer status` says which, and how to fix it, as [troubleshooting.md](../help/troubleshooting.md) says.

## Remove Sniffer

Delete its folder.
To delete your data too, delete `%LOCALAPPDATA%\Sniffer`, and `%APPDATA%\Sniffer` if an earlier version left it there, as [storage.md](../reference/storage.md) says.
