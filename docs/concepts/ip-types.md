# IP types

Sniffer checks each peer from the top of the table down and keeps the first type that matches.
Next to the type, it names whose list matched, like NordVPN, AWS or Starlink.
The type is marked stale when a list it relied on is stale.
The lists behind each type are in [ip-data.md](../reference/ip-data.md).

| Order | Type        | Means                                                        |
| ----- | ----------- | ------------------------------------------------------------ |
| 1     | Local       | A private or reserved address                                |
| 2     | Game server | A game company's server or relay                             |
| 3     | Relay       | An exit that many users share to hide their own address      |
| 4     | VPN         | A VPN company's server                                       |
| 5     | Satellite   | A satellite internet connection                              |
| 6     | Hosting     | A cloud or hosting company's server, on its list or network  |
| 7     | Mobile      | A phone or router on a mobile carrier                        |
| 8     | Hosting     | A network registered to a hosting company                    |
| 9     | Education   | A network registered to a university or research network     |
| 10    | ISP         | A home or office internet connection                         |
| 11    | Unknown     | None of the above                                            |

Game server and Satellite come before Hosting, because several game and satellite networks are also listed as hosting.
Relay comes before Hosting, because relay exits sit on cloud networks whose published lists cover them too.
Mobile comes before registered hosting networks, because those lists wrongly count some mobile carriers as hosting.
Education comes before ISP, because APNIC counts users on university networks too, like 2,726 on MIT's AS3 in its report of 2026-11-13.

## Rules

### Local

The address is multicast, or the most specific IANA special-purpose range it falls in isn't globally reachable.
IANA marks 6to4 (`2002::/16`, RFC 3056) and Teredo (`2001::/32`, RFC 4380) as neither, with the footnotes "See RFC 3056 for details" and "See Section 5 of RFC 4380 for details".
By Sniffer's own reading of those RFCs, as of 2026-11-15, such an address counts as local exactly when the IPv4 address it carries does: the one after `2002:` for 6to4, and the client's mapped address for Teredo.
If the built-in registry can't be parsed, every address counts as local until a good one is installed.

### Game server

The address is on Valve's Steam relay list, or its network is one of these.

| Company  | Networks           |
| -------- | ------------------ |
| Rockstar | AS46555, AS202021  |
| Sony     | AS33353, AS25562   |
| Valve    | AS32590            |
| Blizzard | AS57976            |
| Riot     | AS6507             |
| Bungie   | AS394073           |

Activision, Epic, Nintendo, EA, Bandai Namco and Behaviour stay off the list until a capture shows game traffic from their networks.
Ubisoft, Xbox, Capcom, FromSoftware, Psyonix and Innersloth have no network of their own, so their servers show as Hosting.

### Relay

The address is in a row of Apple's iCloud Private Relay egress list, and shows as Relay, iCloud Private Relay.
Otherwise, it is in a row of Cloudflare's egress geofeed, and shows as Relay, Cloudflare.
Apple's list comes first, because Cloudflare's geofeed also lists Private Relay exits: by Sniffer's own count on 2026-11-15, each of Apple's 19,803 rows inside `104.28.0.0/14` sat inside a Cloudflare row.
Each geofeed row holds only a prefix, country, region, city and postal code, and names none of Cloudflare's products, like WARP, Gateway or a relay it runs for another company, as read on 2026-11-15, so Sniffer names only Cloudflare.
A row also counts inside Cloudflare's own server ranges, since the geofeed lists those addresses as egress too.
Only part of `104.28.0.0/14` has geofeed rows: on 2026-11-15 they covered 89,584 of its 262,144 addresses, so an address outside them, like `104.28.0.5`, reads whatever the other lists say, Unknown included.
An address on the Tor Project's list of exits shows as Relay, Tor.

### VPN

The address is on a VPN company's list, or its network is one of these.

| Company    | Networks                     |
| ---------- | ---------------------------- |
| Mullvad    | AS216025                     |
| Proton     | AS209103, AS199218, AS208172 |
| Windscribe | AS397540                     |
| IVPN       | AS203619                     |
| IPVanish   | AS46253                      |
| NoPing     | AS403010                     |

Each network's registry holder is the VPN company, though it covers only part of that company's servers.
[NoPing](https://www.noping.com/) calls itself a "Game Booster" that picks "faster, more stable paths to the game server", so it is a game booster that routes traffic through its servers.
It shows as VPN by Sniffer's own reading of 2026-11-15, and its network's registry holder is its maker, 1ncrivel Sistemas.

### Satellite

The address is in Starlink's feed, or its network is one of these.
Starlink's feed also holds rows Cloudflare's AS13335 announces, such as `69.195.160.0/19`, which ARIN registers to Twitter, so a feed row on AS13335 is not Satellite.

| Company            | Networks                           |
| ------------------ | ---------------------------------- |
| Starlink           | AS14593                            |
| Viasat             | AS7155                             |
| Hughes             | AS6621, AS28613, AS265705, AS17648 |
| Eutelsat           | AS29286, AS800                     |
| SES                | AS12684, AS60725                   |
| Kacific            | AS135409                           |
| Yahsat             | AS206283, AS208428                 |
| Hispasat           | AS197991, AS39151                  |
| Avanti             | AS39356                            |
| Inmarsat           | AS31515                            |
| Marlink            | AS5377                             |
| Speedcast          | AS4913, AS5666                     |
| Panasonic Avionics | AS64294                            |
| Hispamar           | AS28273                            |

Avanti's AS39356 is held by Avanti Broadband Ltd, whose RIPE record gives Priory House, 6 Wrights Lane, London, the registered office on [Avanti's own site](https://www.avanti.space/), which says "We own and operate a fleet of four Ka-band HYLAS satellites".
Eutelsat's AS29286 is held by Skylogic S.p.A., whose [purchase terms on Eutelsat's site](https://www.eutelsat.com/system/files/2025-08/DOC_Group_GTC-Purchase-Skylogic-SPA_EN_010725.pdf) let it assign an order "to any of Eutelsat Group's companies".
Both were read on 2026-11-15.
Sniffer never matches satellite networks by name, because unrelated networks also carry names like Starlink or EchoStar.

### Hosting, from published lists

The address is on a cloud or hosting company's own list, like AWS or Azure, or its network is one of these.

| Company       | Networks                   |
| ------------- | -------------------------- |
| Gcore         | AS199524, AS202422         |
| Alibaba Cloud | AS37963                    |
| Fly.io        | AS40509                    |
| DigitalOcean  | AS393406, AS46652          |

Each network's registry holder is the company named, except Alibaba Cloud's AS37963, whose holder in [APNIC's record](https://rdap.apnic.net/autnum/37963) is "Hangzhou Alibaba Advertising Co.,Ltd.".
Calling that network Alibaba Cloud is a third-party reading, since no Alibaba page found on 2026-11-15 names it.
ipverse files most of these networks as `isp` or `business`, and DigitalOcean's own list leaves out its two.
Telegram's networks aren't here, since their registry holder is Telegram Messenger Inc, and no source found on 2026-11-15 says Telegram sells hosting.

### Mobile

Only a reverse DNS name that points back to the peer counts, since a name that points elsewhere or no longer resolves may come from the peer's own reverse zone.
That verified name says mobile when it has a part `mobile`, `wireless` or `mbb`, or ends in `myvzw.com`, `mycingular.net`, `threembb.co.uk` or `coucou-networks.fr`.
Otherwise, its RDAP network name or remarks say mobile when they contain `MOBILE`, `H3G`, `HI3G`, `UMTS` or `GPRS`, or `MBB`, `MOBILITY`, `WIRELESSDATANETWORK`, `3G`, `4G` or `5G` as a whole word.
`MOBILITY` and `WIRELESSDATANETWORK` are the names on some AT&T, Bell and Verizon blocks, but plain `WIRELESS` isn't a word here, by Sniffer's own choice of 2026-11-15, which no measurement backs yet.
The words `AUTOMOBIL`, `IMMOBIL`, `INMOBIL`, `EXXONMOBIL` and `REISEMOBIL` are taken out first, so a car club or an estate agent doesn't count, while `FREEMOBILE` still does.
Either way, a verified reverse DNS name with `ftth`, `dsl`, `cable`, `hfc`, `fixed`, `bredband` or `broadband` means a fixed line, not mobile.
An unverified name says nothing about the type, so the RDAP answers decide it.
Until a peer's reverse DNS answer settles it, or both lookups finish, its type is provisional, and it shows what the answers so far point to.

### Hosting, from registered networks

ipverse lists the network as `hosting`, and it serves under 1% of any country's internet users in APNIC's counts.
A network brianhama's list also counts as hosting may serve up to 3%.
The cap keeps out home and mobile carriers that ipverse lists as hosting by mistake.
Until APNIC's counts are downloaded, no network counts as hosting this way.

### Education

ipverse lists the network as `education_research`, as it does MIT's AS3 and 7,061 networks in all on 2026-11-15.
AS11830 and AS200702 never read Education, since their registry records, checked on 2026-11-15, name no school.
The [LACNIC record](https://rdap.lacnic.net/rdap/autnum/11830) of AS11830 names "Instituto Costarricense de Electricidad y Telecom.", a national telecom.
The [RIPE record](https://rdap.db.ripe.net/autnum/200702) of AS200702 names "Kazakov Viktor Aleksandrovich", a person.
Both go on to the ISP rule instead.
No cap on a network's share of users applies here, since no measured number exists for one, so those two exceptions are the whole guard, as decided on 2026-11-15.

### ISP

APNIC counts users on the network in any country, or APNIC doesn't list it and ipverse calls it `isp`.

### Unknown

Anything else, like a government or business network.

## Limits

| Peer                                                                          | Shows as  | Why                                                |
| ----------------------------------------------------------------------------- | --------- | -------------------------------------------------- |
| A phone on a carrier that hides it, like EE, Jio or MegaFon                   | ISP       | The carrier's records do not always say mobile     |
| A VPN server off its company's list and networks                              | Not VPN   | Sniffer knows a VPN only by its lists and networks |
| A VPN that runs through home connections, like Mysterium                      | ISP       | Its exits are real home connections                |
| An Xbox service                                                               | Hosting   | Xbox services run on Azure                         |
| A plane or ship on Viasat or Eutelsat                                         | Satellite | Those networks also carry aviation and sea traffic |

MegaFon's records say mobile on some blocks: [RIPE](https://rest.db.ripe.net/search.json?query-string=MF-CENTER-3G-Static-Pool&type-filter=inetnum) names seven of them `MF-CENTER-3G-Static-Pool`, like `37.28.185.0 - 37.28.185.255`, "Center Branch of OJSC MegaFon GPRS Static Pool", and Sniffer reads those blocks as Mobile, as checked on 2026-11-15.
A mobile address on a console means a phone hotspot or a 4G or 5G router, and Sniffer cannot tell which.

## Not measured yet

The 1% and 3% caps, and the mobile and fixed-line words and domains above, are Sniffer's own choice, unmeasured, as of 2026-11-15.
No ground truth exists for them before a capture.
An earlier hand check on a sample of carrier addresses and known networks isn't in this repository, so it can't be re-run and counts as no measurement.
That check saw the RDAP rules call some fixed lines mobile, like a Spanish cable network whose remarks mention mobile and Wi-Fi.
Real captures measure them before Sniffer relies on them.
