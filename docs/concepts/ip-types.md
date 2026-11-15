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
| 9     | ISP         | A home or office internet connection                         |
| 10    | Unknown     | None of the above                                            |

Game server and Satellite come before Hosting, because several game and satellite networks are also listed as hosting.
Relay comes before Hosting, because relay exits sit on cloud networks whose published lists cover them too.
Mobile comes before registered hosting networks, because those lists wrongly count some mobile carriers as hosting.

## Rules

### Local

The address is multicast, or the most specific IANA special-purpose range it falls in isn't globally reachable.
IANA marks 6to4 (`2002::/16`, RFC 3056) and Teredo (`2001::/32`, RFC 4380) as neither, so such an address counts as local exactly when the IPv4 address it carries does: the one after `2002:` for 6to4, and the client's mapped address for Teredo.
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
Apple's list comes first, because Cloudflare's geofeed also lists the Private Relay exits on Cloudflare's network.
Cloudflare doesn't say which of its products, like WARP, Gateway or a relay it runs for another company, uses which row, so Sniffer names only Cloudflare.
A row also counts inside Cloudflare's own server ranges, since the geofeed lists those addresses as egress too.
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

Each network's registry holder is the VPN company, though it covers only part of that company's servers, since most of them sit on hosting networks.
NoPing is a VPN for games, and its network's registry holder is its maker, 1ncrivel Sistemas.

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

Sniffer never matches satellite networks by name, because unrelated networks also carry names like Starlink or EchoStar.

### Hosting, from published lists

The address is on a cloud or hosting company's own list, like AWS or Azure, or its network is one of these.

| Company       | Networks                   |
| ------------- | -------------------------- |
| Gcore         | AS199524, AS202422         |
| Alibaba Cloud | AS37963                    |
| Fly.io        | AS40509                    |
| Telegram      | AS59930, AS44907, AS211157 |
| DigitalOcean  | AS393406, AS46652          |

Each network's registry holder is the company named, while ipverse files most of them as `isp` or `business`, and DigitalOcean's own list leaves out its two.

### Mobile

Only a reverse DNS name that points back to the peer counts, since a name that points elsewhere or no longer resolves may come from the peer's own reverse zone.
That verified name says mobile when it has a part `mobile`, `wireless` or `mbb`, or ends in `myvzw.com`, `mycingular.net`, `threembb.co.uk` or `coucou-networks.fr`.
Otherwise, its RDAP network name or remarks say mobile when they contain `MOBILE`, `H3G`, `HI3G`, `UMTS` or `GPRS`, or `MBB`, `MOBILITY`, `WIRELESSDATANETWORK`, `3G`, `4G` or `5G` as a whole word.
`MOBILITY` and `WIRELESSDATANETWORK` are the names on some AT&T, Bell and Verizon blocks, but plain `WIRELESS` isn't a word here, since fixed wireless home lines use it too.
The words `AUTOMOBIL`, `IMMOBIL`, `INMOBIL`, `EXXONMOBIL` and `REISEMOBIL` are taken out first, so a car club or an estate agent doesn't count, while `FREEMOBILE` still does.
Either way, a verified reverse DNS name with `ftth`, `dsl`, `cable`, `hfc`, `fixed`, `bredband` or `broadband` means a fixed line, not mobile.
An unverified name says nothing about the type, so the RDAP answers decide it.
Until a peer's reverse DNS answer settles it, or both lookups finish, its type is provisional, and it shows what the answers so far point to.

### Hosting, from registered networks

ipverse lists the network as `hosting`, and it serves under 1% of any country's internet users in APNIC's counts.
A network brianhama's list also counts as hosting may serve up to 3%.
The cap keeps out home and mobile carriers that ipverse lists as hosting by mistake.
Until APNIC's counts are downloaded, no network counts as hosting this way.

### ISP

APNIC counts users on the network in any country, or APNIC doesn't list it and ipverse calls it `isp`.

### Unknown

Anything else, like a government or business network.

## Limits

| Peer                                                                          | Shows as  | Why                                                |
| ----------------------------------------------------------------------------- | --------- | -------------------------------------------------- |
| A phone on a carrier that hides it, like EE, Jio or MegaFon                   | ISP       | The carrier's records do not say mobile            |
| A VPN server off its company's list and networks, like most of Proton's       | Hosting   | Its servers sit on cloud and hosting networks      |
| A VPN that runs through home connections, like Mysterium                      | ISP       | Its exits are real home connections                |
| An Xbox service                                                               | Hosting   | Xbox services run on Azure                         |
| A plane or ship on Viasat or Eutelsat                                         | Satellite | Those networks also carry aviation and sea traffic |

A mobile address on a console means a phone hotspot or a 4G or 5G router, and Sniffer cannot tell which.

## Measured so far

The reverse DNS rules were checked by hand on a sample of carrier addresses, and named no fixed line as mobile.
The RDAP rules also call some fixed lines mobile, like a Spanish cable network whose remarks mention mobile and Wi-Fi.
The 1% and 3% caps were checked by hand on a sample of known networks.
The sample and the check are not in this repository, so the results can't be re-run.
Both get checked again on real captures before Sniffer relies on them.
