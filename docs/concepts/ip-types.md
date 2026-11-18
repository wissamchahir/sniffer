# IP types

Sniffer checks each peer from the top of the table down and keeps the first type that matches.
Next to the type, it names whose list matched, like NordVPN, AWS or Starlink.
The type is marked stale when a list it relied on is stale.
A peer on a 6to4 or Teredo address is marked tunnel, beside its type and never instead of it, since the address carries an IPv4 address inside it.
Sniffer reads which addresses those are from the [IANA IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml), where only `2002::/16` (6to4) and `2001::/32` (Teredo) have "N/A" as their Globally Reachable value, read on 2026-11-15.
A peer typed Mobile or Relay is marked location unreliable, also beside its type, since many users on one carrier or relay share an address across a wide area.
For Mobile, an [arXiv study](https://arxiv.org/abs/2605.21937) of MaxMind GeoLite2, IPinfo, IP2Location and DB-IP against RIPE Atlas found median errors of 179 to 207 km on mobile networks against 3 to 16 km on fixed ones, and that about 70% of mobile prefixes span more than 100 km, read on 2026-11-15.
For Relay, [Apple](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/) says a relay address "may be shared among more than one Private Relay user in the same area" and shows "coarse city-level location", read on 2026-11-15, and marking every Relay, Cloudflare and Tor ones included, is Sniffer's own reading of 2026-11-15, since no study measured relays.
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
| 8     | Education   | A research network on the Education table below              |
| 9     | ISP         | A home or office network on the ISP table below              |
| 10    | Hosting     | A network registered to a hosting company                    |
| 11    | Education   | A network registered to a university or research network     |
| 12    | ISP         | A home or office internet connection                         |
| 13    | Unknown     | None of the above                                            |

Game server and Satellite come before Hosting, because several game and satellite networks are also listed as hosting.
Relay comes before Hosting, because relay exits sit on cloud networks whose published lists cover them too.
Mobile comes before registered hosting networks, because those lists wrongly count some mobile carriers as hosting.
The Education and ISP tables come before registered hosting networks too, because ipverse files some research and home networks, like JANET, four of Comcast's and Grain's, as hosting.
Education comes before ISP, because APNIC counts users on university networks too, like 2,726 on MIT's AS3 in its report of 2026-11-13.

## Rules

Every network, word and cap below is a row of [`network-tables.json`](../../crates/engine/src/lists/network-tables.json), which names the registry record or DNS answer that proves it and the date it was checked, except the two hosting caps, which are "Sniffer's own choice, unmeasured" with the date it was chosen.
A network's row names its registry holder, as its RDAP record gave it on 2026-11-16.
Sniffer builds that file in and downloads it again each day, as [ip-data.md](../reference/ip-data.md#built-in-or-downloaded) says, so the tables below are the built-in copy.

### Local

The address is multicast, or the most specific IANA special-purpose range it falls in isn't globally reachable.
IANA marks 6to4 (`2002::/16`, RFC 3056) and Teredo (`2001::/32`, RFC 4380) as neither, with the footnotes "See RFC 3056 for details" and "See Section 5 of RFC 4380 for details".
By Sniffer's own reading of those RFCs, as of 2026-11-15, such an address counts as local exactly when the IPv4 address it carries does: the one after `2002:` for 6to4, and the client's mapped address for Teredo.
A NAT64 address (`64:ff9b::/96`, RFC 6052) counts as local exactly when the IPv4 address in its last 32 bits does, since [RFC 6052 section 3.1](https://www.rfc-editor.org/rfc/rfc6052#section-3.1) says the prefix "MUST NOT be used to represent non-global IPv4 addresses", fetched on 2026-11-15.
IANA's special-purpose registry lists that block as globally reachable, and the `64:ff9b:1::/48` block of RFC 8215 as not.
An IPv6 address outside `2000::/3` is local too, since [IANA's IPv6 address space registry](https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xhtml) lists `2000::/3` as the only global unicast block and every other block as reserved by the IETF, fetched on 2026-11-15.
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

Rockstar's two networks carry its service and relay addresses, not players' own connections: `prod.ros.rockstargames.com` resolved to `192.81.241.100` inside AS46555 on 2026-11-15, and Session-Sniffer's [relay check](https://raw.githubusercontent.com/BUZZARDGTA/Session-Sniffer/main/src/session_sniffer/networking/third_party_servers.py) names the Take-Two ranges for GTA V relays, read the same day.
No Rockstar page says how GTA Online connects: its [PS5 support page](https://support.rockstargames.com/articles/5yEBIQh0VeCqDQLEwy5YqO), last updated 2024-07-05, lists the ports to open and names no peer, host or relay.
The peer mesh with one session host rests on third-party observations, like [Session-Sniffer's tips page](https://github.com/BUZZARDGTA/Session-Sniffer/wiki/Tips-and-Tricks), read on 2026-11-15, which says the host is typically the player with the oldest Last Rejoin.
Both networks are registered to Take-Two Interactive Software, Inc., in [ARIN's record](https://rdap.arin.net/registry/autnum/46555) for AS46555 and [RIPE's record](https://rdap.db.ripe.net/autnum/202021) for AS202021, read on 2026-11-15, so Rockstar names the game and Take-Two holds the networks.
Sony's AS33353 is not only servers: in the PS5 recordings of 2026-11-17 and 18, `104.142.181.192` and `104.142.189.192` in AS33353 joined a GTA Online lobby, played both ways and left with it, like players, so the type stays Game server but [peers.md](peers.md) counts such an address as a player once your console sent to it on the game's port.
Activision, Epic, Nintendo, EA, Bandai Namco and Behaviour stay off the list until a capture shows game traffic from their networks.
Ubisoft, Xbox, Capcom, FromSoftware, Psyonix and Innersloth have no network of their own, so their servers show as Hosting.

### Relay

The address is in a row of Apple's iCloud Private Relay egress list, and shows as Relay, iCloud Private Relay.
Otherwise, it is in a row of Cloudflare's egress geofeed, and shows as Relay, Cloudflare.
Apple's list comes first, because Cloudflare's geofeed also lists Private Relay exits: by Sniffer's own count on 2026-11-15, each of Apple's 19,803 rows inside `104.28.0.0/14` sat inside a Cloudflare row.
Each geofeed row holds only a prefix, country, region, city and postal code, and names none of Cloudflare's products, like WARP, Gateway or a relay it runs for another company, as read on 2026-11-15, so Sniffer names only Cloudflare.
A row also counts inside Cloudflare's own server ranges, since the geofeed lists those addresses as egress too.
Only part of `104.28.0.0/14` has geofeed rows: on 2026-11-15 they covered 89,584 of its 262,144 addresses, so an address outside them, like `104.28.0.5`, reads whatever the other rules say.
[RIPEstat](https://stat.ripe.net/data/network-info/data.json?resource=104.28.0.5) puts `104.28.0.5` on Cloudflare's AS13335, read on 2026-11-18, so it reads Hosting, Cloudflare.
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
Other game boosters publish no address list: [ExitLag](https://www.exitlag.com/), [WTFast](https://www.wtfast.com/) and [Mudfish](https://mudfish.net/) describe route optimisation or list their nodes by city and hosting company, read on 2026-11-15.
RIPEstat's name search finds no network of theirs to match, read on 2026-11-15, so Sniffer can't name a peer on them.

### Satellite

The address is in Starlink's feed, or its network is one of these.
A feed row counts only when the address's network is one Starlink's own companies announce: AS14593 (SPACEX-STARLINK), AS27277 (SPACEX), both held by Space Exploration Technologies Corporation, and AS45700, which [APNIC's record](https://rdap.apnic.net/autnum/45700) names IDNIC-STARLINK-AS-ID, PT Starlink Services Indonesia.
RIPEstat still shows AS45700 under its former holder NAP Info Lintas Nusa, so the registry's name is the one used.
If Sniffer doesn't know the network yet, the row counts.
On 2026-11-15 the feed held 13,103 rows: 8,521 inside prefixes Cloudflare's AS13335 announces, 4,301 inside AS14593's, 74 inside AS45700's and 7 inside AS27277's.
The other 200 sit in no prefix of those four, and 196 of them no network announces, while AS4787 and AS149662 announce the four rows in `103.114.116.0/25`, `103.114.116.128/25`, `103.184.179.0/25` and `103.184.179.128/25`.
Of the 8,521 rows on AS13335, 2,040 are in `69.195.160.0/19`, which [ARIN](https://rdap.arin.net/registry/ip/69.195.165.0) registers to Twitter Inc., and 6,481 are in `2605:59c7:a000::/48`, inside the block [ARIN](https://rdap.arin.net/registry/ip/2605:59c7:a000::) registers to SpaceX Services, Inc. as `SPACEX-STARLINK-IPV6-MC`.
No page from Starlink or Cloudflare says what those two ranges are for, so Sniffer reads none of them as Satellite.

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
Speedcast's [about page](https://www.speedcast.com/about-us/) says it delivers "a multi-orbit, multi-band satellite network" that also combines "satellite, cellular, fiber, and other terrestrial technologies", read on 2026-11-15, so its AS4913 and AS5666 carry more than satellite users.
Marlink's [company page](https://www.marlink.com/company) says it combines "satellite, LEO, terrestrial and 4G/5G networks into a single, managed connectivity layer", read on 2026-11-15, so its AS5377 is mixed too.
Inmarsat's [about page](https://www.inmarsat.com/about/) calls it "Inmarsat Maritime, a Viasat company", read on 2026-11-15.
Yahsat is now part of Space42, whose [about page](https://space42.ai/en/lp/about.html) calls itself "the UAE-based AI-powered SpaceTech company" and lists the "Al Yah 4 and 5" satellites, read on 2026-11-15.
Hispasat Germany's AS39151 and Hispamar's AS28273 are one group: [axessnet.com](https://www.axessnet.com/) and [hispamar.com.br](https://www.hispamar.com.br/) both serve Hispasat's [page](https://www.hispasat.com/en/), which sells "Trusted and Reliable Satellite Solutions", read on 2026-11-15.
Sniffer never matches satellite networks by name, because unrelated networks also carry names like Starlink or EchoStar.

### Hosting, from published lists

The address is on a cloud or hosting company's own list, like AWS or Azure, or its network is one of these.

| Company       | Networks                   |
| ------------- | -------------------------- |
| Gcore         | AS199524, AS202422         |
| Alibaba Cloud | AS37963                    |
| Fly.io        | AS40509                    |
| DigitalOcean  | AS393406, AS46652          |
| Google        | AS15169                    |
| Cloudflare    | AS13335                    |

Each network's registry holder is the company named, except Alibaba Cloud's AS37963, whose holder in [APNIC's record](https://rdap.apnic.net/autnum/37963) is "Hangzhou Alibaba Advertising Co.,Ltd.".
Calling that network Alibaba Cloud is a third-party reading, since no Alibaba page found on 2026-11-15 names it.
ipverse files most of these networks as `isp` or `business`, and DigitalOcean's own list leaves out its two.
Google's AS15169 and Cloudflare's AS13335 carry their public resolvers, `8.8.8.8` and `2001:4860:4860::8888` on Google's and `1.1.1.1` on Cloudflare's, as [RIPEstat](https://stat.ripe.net/data/network-info/data.json?resource=8.8.8.8) showed on 2026-11-18.
Neither resolver is on Google Cloud's or Cloudflare's published list, and ipverse files both networks as `hosting`.
Without this table they read ISP, since [APNIC's report](https://stats.labs.apnic.net/aspop/?f=c) of 2026-11-15 counts users on both above the 1% and 3% caps of the registered hosting rule: 23.21% of Iran's users on AS13335, and 3.87% of Monaco's on AS15169.
Cloudflare's WARP and relay exits on AS13335 still read Relay, and VPN by Google and Google Fi exits still read VPN, since their lists come first.
Telegram's networks aren't here, since their registry holder is Telegram Messenger Inc, and no source found on 2026-11-15 says Telegram sells hosting.

### Mobile

The peer's network is one of these mobile-only carriers, or its own reverse DNS name or RDAP record says mobile.

| Company         | Networks |
| --------------- | -------- |
| Three UK        | AS206067 |
| WindTre         | AS24608  |
| Vodafone Turkey | AS15897  |
| T-Mobile        | AS6614   |
| Telcel          | AS28403  |
| Boost Mobile    | AS398378 |

A network here reads Mobile before the registered hosting, education and ISP rules, so ipverse filing it as `isp` or `business` doesn't change it.
Each one went in after its registry records or reverse DNS names, checked on 2026-11-15, said mobile on a sample of its announced blocks, and none said fixed line.
Three UK's AS206067 is held by Hutchison 3G UK Limited, and [RIPE](https://rdap.db.ripe.net/ip/92.40.0.0) says "Mobile Broadband Service" on 23 of the 25 blocks sampled.
Three also sells home broadband over the same 4G and 5G network, so a peer here is on a mobile network, not always on a phone.
WindTre's AS24608 is held by WIND TRE S.P.A., and [RIPE](https://rdap.db.ripe.net/ip/5.84.0.0) says "UMTS company" on 10 of its 16 announced blocks, the others are corporate or network blocks, and none says fixed line.
Vodafone Turkey's AS15897 is held by Vodafone Telekomunikasyon A.S., and [RIPE](https://rdap.db.ripe.net/ip/176.54.4.0) says "Vodafone Turkey 3G IP Pool" on 11 of the 20 IPv4 blocks sampled, while the rest carry no text and none says fixed line.
T-Mobile's AS6614, named `USCC-ASN`, is held by T-Mobile USA, Inc. in [ARIN's record](https://rdap.arin.net/registry/autnum/6614), its blocks carry no text, and 11 of 17 sampled addresses have reverse DNS names under `mobile.uscc.net` or `mobile.uscc.com`, while the other 6 have none.
Telcel's AS28403 is held by RadioMovil Dipsa, S.A. de C.V. in [LACNIC's record](https://rdap.lacnic.net/rdap/autnum/28403), its blocks carry no text, and 20 of 21 sampled addresses have reverse DNS names `movil-*.itelcel.com`, "movil" being Spanish for mobile, while the last one timed out.
Boost Mobile's AS398378 is held by Boost Mobile in [ARIN's record](https://rdap.arin.net/registry/autnum/398378), which registers 24 of 25 sampled blocks to Boost Mobile under names like `AMAZON-DISH` and `DISH-WIRELESS`, and 6 of 9 sampled addresses have reverse DNS names under `ue.boostmobile.com`.

Only a reverse DNS name that points back to the peer counts, since a name that points elsewhere or no longer resolves may come from the peer's own reverse zone.
That verified name says mobile when it has a part `mobile` or `wireless`, or ends in `myvzw.com`, `mycingular.net`, `threembb.co.uk` or `coucou-networks.fr`.
Otherwise, its RDAP network name or remarks say mobile when they contain `MOBILE`, `H3G`, `HI3G`, `UMTS` or `GPRS`, or `MBB`, `MOBILITY`, `WIRELESSDATANETWORK`, `3G`, `4G` or `5G` as a whole word.
`MOBILITY` and `WIRELESSDATANETWORK` are the names on some AT&T, Bell and Verizon blocks, but plain `WIRELESS` isn't a word here, by Sniffer's own choice of 2026-11-15, which no measurement backs yet.
A reverse DNS name's `wireless` part still counts, by Sniffer's own choice of 2026-11-15: a verified name comes from the address's own zone, while a network name covers blocks of several kinds, and no measurement backs the difference yet.
The words `AUTOMOBIL`, `IMMOBIL`, `REISEMOBIL`, `BYTEMOBILE` and `SONYMOBILE` are taken out first, so a car club, an estate agent, a mobile data vendor or a phone maker doesn't count, while `FREEMOBILE` still does.
`BYTEMOBILE` is the netname of [RIPE's record](https://rdap.db.ripe.net/ip/194.72.124.130) for Bytemobile Europe Ltd, and `SONYMOBILE` sits in the name of [AS198538](https://rdap.db.ripe.net/autnum/198538), `SE-SONYMOBILE`, both read on 2026-11-15.
Either way, a verified reverse DNS name with `ftth`, `dsl`, `cable`, `fixed`, `bredband` or `broadband` means a fixed line, not mobile.

#### Where each word comes from

Each word is a row of [`network-tables.json`](../../crates/engine/src/lists/network-tables.json) whose source is a DNS answer or a registry record that holds it, read on 2026-11-18.
A reverse DNS word cites the answer of an address next to a recorded peer's, so no row names a player's own address.
Over the 235 IPv4 peers of the PS5 recordings `gta-2026-11-17.txt` and `gta-night-2026-11-17.txt`, 174 had a reverse DNS name, and the rules read these words in them: `dsl` 20, `cable` 9, `broadband` 5, `fixed` 3, `bredband` 2, `ftth` 1, `threembb.co.uk` 3, `mobile` 1 and `wireless` 1.
The same 235 peers' RIPE, ARIN, APNIC and LACNIC records held `MOBILE` 13 times, `H3G` 3, `GPRS` 1, `3G` 1 and `MBB` 1.
The recordings hold one console's peers, mostly on home lines, so the other words have no hit there, and each cites a record found by RIPE's full-text search instead.
Reverse DNS names: `mobile` in [`109.56.0.1.mobile.3.dk`](https://dns.google/resolve?name=1.0.56.109.in-addr.arpa&type=PTR), `wireless` in `*.wireless.dyn.drei.com`, `myvzw.com` in `1.sub-72-104-245.myvzw.com`, `mycingular.net` in `mobile-166-187-132-001.mycingular.net`, `threembb.co.uk` in `92.40.0.1.threembb.co.uk` and `coucou-networks.fr` in Free Mobile's `37-164-32-1.coucou-networks.fr`, an address in `37.160.0.0/12`, which [RIPE](https://rdap.db.ripe.net/ip/37.160.0.0) registers to it.
Fixed words: `ftth` in `*.ftth.glasoperator.nl`, `dsl` in `*.dsl.sta.abo.bbox.fr`, `cable` in `*.cable.virginm.net`, `fixed` in `*.fixed.kpn.net`, `bredband` in `*.bredband.tele2.se` and `broadband` in `*.skybroadband.com`.
Registry words: `MOBILE` and `H3G` in [`H3GUK`, "Mobile Broadband Service"](https://rdap.db.ripe.net/ip/92.40.0.0), `HI3G` in [`HI3G-CUSTOMER-NET`](https://rdap.db.ripe.net/ip/109.56.0.0), `UMTS` in [WindTre's "UMTS company"](https://rdap.db.ripe.net/ip/5.84.0.0), `GPRS` and `3G` in [`MF-CENTER-3G-Static-Pool`](https://rdap.db.ripe.net/ip/37.28.185.0), `MBB` in [`MET-MBB`](https://rdap.db.ripe.net/ip/109.125.0.0), `4G` in [`RO-ORANGE-4G`](https://rdap.db.ripe.net/ip/109.166.128.0) and `5G` in [`ES-AIRENETWORKS-MOBILE`](https://rdap.db.ripe.net/ip/109.167.70.0), "4G/5G".
The words taken out first each sit in a record that holds `MOBILE` inside them: `AUTOMOBIL` in [`HUILERIE-AUTOMOBILE-FRANCO-AMERICAINE`](https://rdap.db.ripe.net/ip/109.2.224.8), `IMMOBIL` in [`BANCADELLIMMOBILEDIFRIGENIEBAN`](https://rdap.db.ripe.net/ip/151.99.218.120) and `REISEMOBIL` in [`MORELO-REISEMOBILE-SCHLUESSELFELD-NET`](https://rdap.db.ripe.net/ip/217.239.132.64).
Four words found no such name or record on 2026-11-18, so they are gone: the reverse DNS parts `mbb` and `hfc`, and the taken-out words `INMOBIL` and `EXXONMOBIL`, since no record holds `INMOBILE` or `EXXONMOBILE`.
An unverified name says nothing about the type, so the RDAP answers decide it.
Until a peer's reverse DNS answer settles it, or both lookups finish, its type is provisional, and it shows what the answers so far point to.
A DNS server that answers a reverse DNS question with a failure, such as server failure (DNS status 9002), has answered with no name, so that lookup counts as finished and the type settles, while Sniffer still asks again later.
A lookup that got no answer at all, because Windows gave none or the query timed out, still counts as waiting.

#### Carriers that mix home and mobile lines

These carriers sell home and mobile lines under one network, so a peer on them reads Mobile only when its own reverse DNS name or RDAP record says so, never from its network, and none of them may join the table above.

| Company                                       | Networks         |
| --------------------------------------------- | ---------------- |
| Telefonica Spain                              | AS3352           |
| Orange Spain                                  | AS12479          |
| Vodafone Spain                                | AS12430          |
| Xtra Telecom                                  | AS15704          |
| BT                                            | AS2856           |
| O2 UK                                         | AS35228          |
| Vodafone UK                                   | AS25135          |
| Orange                                        | AS3215           |
| Bouygues Telecom                              | AS5410           |
| SFR                                           | AS15557          |
| Deutsche Telekom                              | AS3320           |
| Vodafone Germany                              | AS3209           |
| Telefonica Germany                            | AS6805           |
| WindTre                                       | AS1267           |
| Iliad Italia                                  | AS29447          |
| Fastweb                                       | AS30722          |
| NOS                                           | AS2860           |
| Vodafone Portugal                             | AS12353          |
| KPN                                           | AS1136           |
| Vodafone Libertel                             | AS33915          |
| Odido                                         | AS31615          |
| Verizon                                       | AS701, AS22394   |
| AT&T                                          | AS7018, AS20057  |
| Rogers                                        | AS812            |
| Telus                                         | AS852            |
| Etisalat                                      | AS5384, AS8966   |
| du                                            | AS15802          |
| STC                                           | AS39891          |
| Mobily                                        | AS35819          |
| Mobile Telecommunication Company Saudi Arabia | AS43766          |
| Turkcell                                      | AS16135          |
| Vodafone Net                                  | AS8386           |
| Telefonica Brasil                             | AS26599, AS27699 |
| Etisalat Misr                                 | AS36992          |
| Maroc Telecom                                 | AS36903, AS6713  |

The list is Sniffer's reading of 2026-11-15: a sample of each network's registry records and reverse DNS names showed home or business lines beside mobile ones, or no mobile sign at all.
Each holder was checked on [RIPEstat](https://stat.ripe.net/) that day.
Verizon's AS22394 is here because [ARIN](https://rdap.arin.net/registry/autnum/22394) names 6 of 25 sampled blocks `MCICS`, the Verizon Business handle that also holds its wired network AS701, and one `NETBLK-UUNET97DU`.
AT&T's AS20057 is here because 3 of 16 named addresses sampled are dial-up names under `dial-access.att.net`, and [ARIN](https://rdap.arin.net/registry/ip/12.72.128.0) registers their block to "AT&T Worldnet Services".
Iliad Italia's AS29447 is held by Scaleway SAS in [RIPE's record](https://rdap.db.ripe.net/autnum/29447), and it announces Iliad Italia's mobile blocks named `MOBILE-USERS-BLOCK` beside its Freebox home blocks named `IT-ILIAD-FTTH`.

Three networks are in neither table, since their samples left doubt.
Verizon's AS6167 has 4 of 57 sampled blocks named `MCICS`, like AS22394, though its other blocks and reverse DNS names say mobile, so its peers still read Mobile by those.
Claro Brazil's AS22085 has 29 of its 109 IPv4 blocks registered with Embratel contacts and no reverse DNS name, beside `3g.claro.net.br` names elsewhere.
Freedom Mobile's AS20365 shows no mobile word beyond its name, and part of it is fixed wireless home internet named `FWA`.

### Hosting, from registered networks

ipverse lists the network as `hosting`, and it serves under 1% of any country's internet users in APNIC's counts.
A network brianhama's list also counts as hosting may serve up to 3%.
The cap keeps out home and mobile carriers that ipverse lists as hosting by mistake.
Until APNIC's counts are downloaded, no network counts as hosting this way.

### Education

The network is one of these research networks, or ipverse lists it as `education_research`, as it does MIT's AS3 and 7,061 networks in all on 2026-11-15.

| Company | Networks |
| ------- | -------- |
| Jisc    | AS786    |
| SURF    | AS1103   |

ipverse filed both as `hosting` on 2026-11-15, and both serve under 1% of their country's users in APNIC's counts, so without this table they read Hosting.
JANET's AS786 is held by Jisc Services Limited in [RIPE's record](https://rdap.db.ripe.net/autnum/786), and [Jisc](https://www.jisc.ac.uk/janet) says "The Janet Network is the UK's national research and education network".
SURFnet's AS1103 is held by SURF B.V. in [RIPE's record](https://rdap.db.ripe.net/autnum/1103), and [SURF](https://www.surf.nl/en) says "This is how we innovate IT in education and research".
Both were read on 2026-11-15.
AS11830 and AS200702 never read Education, since their registry records, checked on 2026-11-15, name no school.
The [LACNIC record](https://rdap.lacnic.net/rdap/autnum/11830) of AS11830 names "Instituto Costarricense de Electricidad y Telecom.", a national telecom.
The [RIPE record](https://rdap.db.ripe.net/autnum/200702) of AS200702 names "Kazakov Viktor Aleksandrovich", a person.
Both go on to the ISP rule instead.
No cap on a network's share of users applies here, since no measured number exists for one, so those two exceptions are the whole guard, as decided on 2026-11-15.

### ISP

The network is one of these, or APNIC counts users on it in any country, or APNIC doesn't list it and ipverse calls it `isp`.

| Company | Networks                           |
| ------- | ---------------------------------- |
| Comcast | AS33654, AS33655, AS33656, AS33665 |
| Grain   | AS199468                           |

ipverse filed all four as `hosting` on 2026-11-15, while it files Comcast's other networks as `isp`, among them AS7922 and 15 of the 19 networks named `CMCS`, so without this table they read Hosting.
Each one's [ARIN record](https://rdap.arin.net/registry/autnum/33654) names Comcast Cable Communications, LLC, and each announces only IPv6 blocks inside `2001:558::/29`, which [ARIN](https://rdap.arin.net/registry/ip/2001:559:24d::) lists as COMCAST6NET.
[Comcast](https://corporate.comcast.com/company/connectivity-platforms) says "Xfinity is the largest Internet provider in the U.S." and sells broadband to businesses through Comcast Business.
All were read on 2026-11-15.
ipverse also files Grain Communications' AS199468 as `hosting`, and APNIC's report of 2026-11-15 counts 112,951 users on it, 0.17% of Great Britain's, under the 1% cap of the registered hosting rule, so without this row it reads Hosting.
Its [RIPE record](https://rdap.db.ripe.net/autnum/199468) names GRAIN COMMUNICATIONS LIMITED, and [Grain](https://www.grainconnect.com/) sells "Full Fibre" home plans.
[RIPE Atlas](https://atlas.ripe.net/probes/10006/) probe 10006 on the network is tagged `home` and `dsl`.
All were read on 2026-11-18.

### Unknown

Anything else, like a government or business network.

## Limits

| Peer                                                                          | Shows as  | Why                                                |
| ----------------------------------------------------------------------------- | --------- | -------------------------------------------------- |
| A phone on a carrier that hides it, like Jio or MegaFon                       | ISP       | The carrier's records do not always say mobile     |
| A VPN server off its company's list and networks                              | Not VPN   | Sniffer knows a VPN only by its lists and networks |
| A VPN that runs through home connections, like Mysterium                      | ISP       | Its exits are real home connections                |
| An Xbox service                                                               | Hosting   | Xbox services run on Azure                         |
| A plane or ship on Viasat or Eutelsat                                         | Satellite | Those networks also carry aviation and sea traffic |

MegaFon's records say mobile on some blocks: [RIPE](https://rest.db.ripe.net/search.json?query-string=MF-CENTER-3G-Static-Pool&type-filter=inetnum) names seven of them `MF-CENTER-3G-Static-Pool`, like `37.28.185.0 - 37.28.185.255`, "Center Branch of OJSC MegaFon GPRS Static Pool", and Sniffer reads those blocks as Mobile, as checked on 2026-11-15.
EE can't be checked: [RIPEstat](https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS12576) lists no announced prefixes for AS12576, held by "EE EE Limited", read on 2026-11-15, so the doc no longer names it.
T-Mobile US still hides mobile on part of its space: [ARIN](https://rdap.arin.net/registry/ip/172.56.0.1) gives its TMO9 and TMO2 blocks the geofeed remark that matches `MOBILE`, while [TMO3](https://rdap.arin.net/registry/ips?name=TMO3) gives none, read on 2026-11-15, so a peer there reads Mobile on some blocks only.
A mobile address on a console means a phone hotspot or a 4G or 5G router, and Sniffer cannot tell which.

## Not measured yet

The 1% and 3% caps are Sniffer's own choice, unmeasured, as of 2026-11-15.
No ground truth exists for them: of the 235 peers in the PS5 recordings, 208 sit on a network ipverse files as `isp`, 20 as `business` and 7 as `hosting`, and those 7 are on Microsoft's AS8075, 0.34% of its country's users in APNIC's report of 2026-11-15, and Sony's AS33353, with none counted.
So the recordings hold no home or mobile peer on a network ipverse calls hosting, and no peer to set a cap by.
An earlier hand check on a sample of carrier addresses and known networks isn't in this repository, so it can't be re-run and counts as no measurement.
That check saw the RDAP rules call some fixed lines mobile, like a Spanish cable network whose remarks mention mobile and Wi-Fi.
A capture with such a peer would measure them.
