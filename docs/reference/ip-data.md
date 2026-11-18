# IP data

Every list and lookup Sniffer reads, grouped by what it gives.
How each list gets onto the PC and stays current is in [Updates](#updates).
Each refresh time is the lifetime the list's server gives in `Cache-Control: max-age`, recorded from a Mac on 2026-11-18, and Sniffer asks again once it has passed.
A list whose server gives no lifetime, or answers `no-store`, `no-cache` or `max-age=0`, is asked again an hour after its last answer, with `If-None-Match` or `If-Modified-Since` wherever the server answers them with 304, so no refresh time is Sniffer's own.
A lifetime under an hour, such as GitHub's `max-age=300`, also waits the hour.
DigitalOcean gives only `s-maxage`, which RFC 9111 applies to shared caches, so Sniffer, a private cache, reads it as no lifetime.

## For IP types

Each list is read for IPv4 and IPv6 ranges where its source publishes both.

### Local

| Owner | Source                                                                                                                        | Refreshed                                |
| ----- | ----------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| IANA  | [IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv) | Built in, and every hour, `max-age=3600` |
| IANA  | [IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv) | Built in, and every hour, `max-age=3600` |

### Game server

| Owner                                         | Source                                                                                                | Refreshed                 |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------- |
| Valve                                         | [Steam relay list](https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730)                | Every hour, `max-age=213` |
| Rockstar, Sony, Valve, Blizzard, Riot, Bungie | Their networks, listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn` | Every hour, `no-cache`    |

Sniffer matches these companies by network number, so new address blocks count without a change to Sniffer.

### Relay

| Owner      | Source                                                                               | Refreshed                      |
| ---------- | ------------------------------------------------------------------------------------ | ------------------------------ |
| Apple      | [iCloud Private Relay egress list](https://mask-api.icloud.com/egress-ip-ranges.csv) | Every hour, `max-age=3600`     |
| Cloudflare | [Egress geofeed](https://api.cloudflare.com/local-ip-ranges.csv)                     | Every 4 hours, `max-age=14400` |
| Tor        | [Bulk exit list](https://check.torproject.org/torbulkexitlist), IPv4 only            | Every hour, no lifetime        |

Cloudflare names the geofeed in the remarks of [ARIN's record](https://rdap.arin.net/registry/ip/104.28.88.130) for `CLOUDFLARENET`, 104.16.0.0 to 104.31.255.255.
Apple's list is about 12 MB and the Cloudflare geofeed about 6 MB, so both are lists a capture holds back.

### VPN

| Owner                   | Source                                                                                                                             | Refreshed                          |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- |
| NordVPN                 | [Server list](https://api.nordvpn.com/v1/servers?limit=10000&fields[servers.station]&fields[servers.ipv6_station])                 | Every hour, `max-age=30`           |
| Mullvad                 | [Server list](https://api.mullvad.net/www/relays/all/)                                                                             | Every hour, no lifetime            |
| Private Internet Access | [Server list](https://serverlist.piaservers.net/vpninfo/servers/v6)                                                                | Every 4 hours, `max-age=14400`     |
| Private Internet Access | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/private%20internet%20access.json) | Every hour, `max-age=300`          |
| IVPN                    | [Server list](https://api.ivpn.net/v5/servers.json)                                                                                | Every hour, no lifetime            |
| Windscribe              | [Server list](https://assets.windscribe.com/serverlist/desktop/1/1)                                                                | Every 360 days, `max-age=31104000` |
| AirVPN                  | [Server status](https://airvpn.org/api/status/)                                                                                    | Every hour, `no-store`             |
| OVPN                    | [Server list](https://www.ovpn.com/v2/api/client/entry), IPv4 only                                                                 | Every hour, `no-cache`             |
| Google                  | [VPN by Google feed](https://www.gstatic.com/vpn/geofeed)                                                                          | Every 24 hours, `max-age=86400`    |
| Google                  | [Google Fi VPN feed](https://www.gstatic.com/fi/bridge/ipgeofeed.txt)                                                              | Every hour, `max-age=0`            |
| ExpressVPN              | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json)                  | Every hour, `max-age=300`          |
| CyberGhost              | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json)                  | Every hour, `max-age=300`          |
| Proton                  | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json)                   | Every hour, `max-age=300`          |
| Surfshark               | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/surfshark.json)                   | Every hour, `max-age=300`          |
| PureVPN                 | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json)                     | Every hour, `max-age=300`          |
| PrivateVPN              | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privatevpn.json)                  | Every hour, `max-age=300`          |
| PrivadoVPN              | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privado.json)                     | Every hour, `max-age=300`          |
| VPNSecure               | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpnsecure.json)                   | Every hour, `max-age=300`          |
| FastestVPN              | [gluetun's server list](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/fastestvpn.json)                  | Every hour, `max-age=300`          |

gluetun's lists hold the servers the gluetun project finds for VPN companies that publish no list of their own, from each company's config files and DNS.
gluetun's [README](https://raw.githubusercontent.com/qdm12/gluetun-servers/main/README.md) says "Every month, all the servers data is updated", and GitHub answers with `max-age=300` and an `ETag`, so Sniffer asks every hour, GitHub answers 304 until the data changes, and a monthly update arrives within the hour.
They hold the addresses a VPN app connects to, and a company can send its users' traffic out through other addresses.
For Private Internet Access, Sniffer reads both lists, since gluetun's holds addresses that PIA's own list leaves out.
At 18:22 UTC on 2026-11-15, 3,356 of gluetun's 4,338 PIA addresses were missing from PIA's 1,559, and the count changes with each request, since PIA's list does.

Sniffer also matches the VPN companies' own networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.

Windscribe answers with `max-age=31104000`, 360 days, so Sniffer asks for its list that rarely, though the list last changed on 2026-11-06.

Google names the Google Fi VPN feed in the remarks of [ARIN's record](https://rdap.arin.net/registry/ip/192.104.160.1) for `GOOGLE-VPN`, 192.104.160.0 to 192.104.161.255, which says its addresses "are in use by Google VPN customers".

### Hosting

| Owner        | Source                                                                         | Refreshed                        |
| ------------ | ------------------------------------------------------------------------------ | -------------------------------- |
| AWS          | [Address list](https://ip-ranges.amazonaws.com/ip-ranges.json)                 | Every hour, no lifetime          |
| Google Cloud | [Address list](https://www.gstatic.com/ipranges/cloud.json)                    | Every hour, `max-age=0`          |
| Azure        | [Address list](https://www.microsoft.com/en-us/download/details.aspx?id=56519) | Every hour, `no-store`           |
| Oracle Cloud | [Address list](https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json) | Every hour, `max-age=480`        |
| DigitalOcean | [Address list](https://www.digitalocean.com/geo/google.csv)                    | Every hour, `s-maxage=1800` only |
| Linode       | [Address list](https://ipgeo.akamai.com/linode-geofeed.csv)                    | Every hour, no lifetime          |
| Vultr        | [Address list](https://geofeed.constant.com/)                                  | Every 24 hours, `max-age=86400`  |
| Cloudflare   | [Address list](https://api.cloudflare.com/client/v4/ips)                       | Every hour, `no-store`           |
| Fastly       | [Address list](https://api.fastly.com/public-ip-list)                          | Every hour, `no-store`           |

Sniffer also matches the hosting companies' networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.

Sniffer also matches networks registered to hosting companies, through these lists.

| Owner     | Source                                                                                               | Refreshed                 |
| --------- | ---------------------------------------------------------------------------------------------------- | ------------------------- |
| ipverse   | [AS categories](https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json)                | Every hour, `max-age=300` |
| brianhama | [Hosting networks](https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv) | Every hour, `max-age=300` |

The ipverse file is about 70 MB, so it is one of the lists a capture holds back, and Sniffer keeps only its hosting, ISP and education networks.
brianhama's list is stale, since its last commit on [GitHub](https://github.com/brianhama/bad-asn-list/commits/master) is from 2026-04-12, read on 2026-11-15.
It also lists mobile carriers as hosting, among them AS29465, held by MTN NIGERIA Communication limited in [RIPE's record](https://rdap.db.ripe.net/autnum/29465), and AS36873, held by Airtel Networks Limited in [AFRINIC's record](https://rdap.afrinic.net/rdap/autnum/36873).
The Azure link is a download page, and Sniffer takes the dated file named in it, which the page says "is updated weekly".
The page answers `no-store`, so Sniffer reads it every hour and asks for the file only when it changed.
Microsoft's page answers a plain `curl` with 403, while Sniffer's own client reads it: `sniffer lists` on the Windows PC showed Azure with no error and 1,785 records on 2026-11-15.
Oracle's [page on its address ranges](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm) says "We recommend that you poll the published file at least weekly.", which asking every hour meets.
Cloudflare's address list is the one its [API reference](https://developers.cloudflare.com/api/resources/ips/methods/list/) gives, with its IPv4 and IPv6 ranges in one file.

### Mobile

| Owner                        | Source                                       | Refreshed                                                                                        |
| ---------------------------- | -------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Regional internet registries | [RDAP](https://data.iana.org/rdap/ipv4.json) | Once per peer, retried after a failure, then kept an hour, since no registry gives a lifetime    |
| Each network                 | Reverse DNS                                  | Once per peer, retried after a failure, then kept as long as its record allows, at most 24 hours |

Sniffer also matches the mobile networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.

### Satellite

| Owner    | Source                                                 | Refreshed               |
| -------- | ------------------------------------------------------ | ----------------------- |
| Starlink | [Address feed](https://geoip.starlinkisp.net/feed.csv) | Every hour, `max-age=0` |

Sniffer also matches the satellite networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.
On 2026-11-15, 8,521 of the feed's 13,103 rows sat in prefixes Cloudflare's AS13335 announces, and Sniffer skips a feed row whose `origin-asn` network is AS13335.

### Education

| Owner   | Source                                                                                                                               | Refreshed                 |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------- |
| ipverse | [AS categories](https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json), the networks it lists as `education_research` | Every hour, `max-age=300` |

Sniffer also matches the research networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.

### ISP

| Owner   | Source                                                                                                                 | Refreshed                 |
| ------- | ---------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| APNIC   | [Users per network](https://stats.labs.apnic.net/aspop/?f=c)                                                           | Every hour, no lifetime   |
| ipverse | [AS categories](https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json), for networks APNIC doesn't list | Every hour, `max-age=300` |

Sniffer also matches the ISP networks listed in [ip-types.md](../concepts/ip-types.md), through ip-location-db `origin-asn`.

## For peer details

### Country, ISP and AS number

| Owner          | Source                                                                                                               | Refreshed                                                       |
| -------------- | -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| DB-IP          | [Country Lite](https://db-ip.com/db/download/ip-to-country-lite), for the country                                    | Built in for IPv4 and IPv6, and each month                      |
| ip-location-db | [`origin-asn`](https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb), for the AS number | Built in for IPv4, and every hour for IPv4 and IPv6, `no-cache` |

ip-location-db's [README](https://raw.githubusercontent.com/sapics/ip-location-db/main/README.md) marks `origin-asn` as updated "Daily".

### Country

Sniffer takes a peer's country from the first of these that has one:

1. A row of an operator's geofeed that covers the address, from Apple, Cloudflare, Google, DigitalOcean, Linode, Vultr or Starlink, the lists above, taken in that order.
2. DB-IP City Lite's country for the address.
3. DB-IP Country Lite, which is also the built-in copy before City Lite's first download.

A geofeed is the operator's own statement of where its users are, in the format of [RFC 8805](https://www.rfc-editor.org/rfc/rfc8805).
Sniffer reads a feed's most specific row for an address, as section 2.1.3 says, and skips a row with no country or `ZZ`, which section 2.1.2 uses for a prefix with no location.

City Lite comes before Country Lite because it is the newer and finer file, and both come before ip-location-db's `user-country` because DB-IP was right more often against RIPE Atlas, by Sniffer's own count on 2026-11-15:

| Family | Probes | `user-country` right | DB-IP right     | DB-IP file                                                                                      |
| ------ | ------ | -------------------- | --------------- | ----------------------------------------------------------------------------------------------- |
| IPv4   | 14,196 | 13,464 (94.84%)      | 13,810 (97.28%) | [Country Lite CSV](https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz) of 2026-11 |
| IPv4   | 14,196 | 13,464 (94.84%)      | 13,818 (97.34%) | City Lite of 2026-11, the one Sniffer reads                                                     |
| IPv6   | 7,288  | 6,611 (90.71%)       | 6,992 (95.94%)  | City Lite of 2026-11, the one Sniffer reads                                                     |

The probes are every connected public probe with a declared country in RIPE Atlas's [probe archive](https://ftp.ripe.net/ripe/atlas/probes/archive/meta-latest), fetched on 2026-11-15, and for IPv6 only those whose IPv6 address has an AS number.
`user-country` is the [file Sniffer used to download](https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb), fetched on 2026-11-15.
On IPv6, DB-IP alone was right for 467 probes and `user-country` alone for 86.
A probe's host declares its location, and most probes are in Europe, so these counts describe Atlas hosts, not game peers.

Game peers give the same order.
Of the 227 unique IPv4 player peers in three recordings of GTA Online, DB-IP's Country Lite and MaxMind's GeoLite2 agreed on all 227, and `user-country` differed on 2, both wrong as RDAP and reverse DNS show.
165.120.0.1 is a BT home line in the UK, with RDAP netname `BTNET1` and reverse DNS `host165-120-0-1.range165-120.btcentralplus.com`, and `user-country` said US.
90.94.0.1 is a Jazztel line in Spain, with RDAP country ES and reverse DNS `1.0.94.90.dynamic.jazztel.es`, and `user-country` said FR.
So the file built into the .exe is DB-IP's Country Lite of 2026-11, and a first run, an offline PC and a Sniffer without City Lite show GB and ES for these two.

The built-in Country Lite is 8,515,063 bytes and holds IPv4 and IPv6, where the `user-country` it replaces was 2,600,366 bytes and held IPv4 only.
DB-IP publishes no IPv4-only file, and cutting one would need a tool of Sniffer's own, so the whole file is built in.
Sniffer no longer downloads `user-country`, since the monthly Country Lite download, 4,205,904 bytes packed, replaces it and answers for both families.
DB-IP marks 18 ranges `ZZ`, such as the private, shared, documentation and loopback blocks, and Sniffer reads `ZZ` as no country, as it does in a geofeed.

### Region and city

| Owner | Source                                                                            | Refreshed |
| ----- | --------------------------------------------------------------------------------- | --------- |
| DB-IP | [City Lite](https://db-ip.com/db/download/ip-to-city-lite), a new file each month | Monthly   |

`sniffer watch --columns all` shows a peer's city and region in its City column, and `sniffer details` shows them on its Region and city line.
The City Lite file answers for IPv4 and IPv6 addresses.
Where a geofeed row gives the country, Sniffer shows that row's city, and no region, since a geofeed names a region only by its ISO 3166-2 code, like `ES-MD`.
Otherwise Sniffer shows City Lite's region and city, from the same row as the country shown, so a city never contradicts the country next to it.
Every one of the 14,288,137 rows of the 2026-11 City Lite file names a country, by Sniffer's own count on 2026-11-15.
For 104.28.88.130, City Lite says Algiers in Algeria while Cloudflare's geofeed row `104.28.88.130/32,ES,ES-MD,Madrid,` says Madrid in Spain, so Sniffer shows Spain and Madrid.

### Time zone

| Owner    | Source                                                                 | Refreshed                                           |
| -------- | ---------------------------------------------------------------------- | --------------------------------------------------- |
| GeoNames | [cities5000](https://download.geonames.org/export/dump/cities5000.zip) | Built in, and again by hand with `scripts/zones.sh` |

DB-IP City Lite gives a place's point and no time zone, as its [MMDB format page](https://db-ip.com/db/format/ip-to-city-lite/mmdb.html) lists, and by Sniffer's own count on 2026-11-15 none of the 14,288,137 rows of the 2026-11 file holds one.
GeoNames' cities5000 file holds the 70,042 places of 5,000 people or more, or a seat of government, each with its point and the IANA zone it keeps, as its [readme](https://download.geonames.org/export/dump/readme.txt) says.
`crates/engine/src/location/geonames-cities5000.tsv` is four of that file's columns, the country, the latitude, the longitude and the zone, as GeoNames wrote them on 2026-11-15, with the day the file was taken on its first line, and `scripts/zones.sh` writes it again.
Sniffer takes a peer's zone from the GeoNames place nearest to the point City Lite gives, among the places of the country City Lite names for the same row, so a peer near a border never takes the other side's zone.
A row that names no city gets no zone, since its point is not a city's, and a place a geofeed row states gets none, since that row's city is not City Lite's.
Of the 14,288,137 rows of the 2026-11 file, 94 name no city, in UM, HM, BV, ZZ and IO, by Sniffer's own count on 2026-11-15.
`sniffer peer` and `sniffer details` show the zone with this source, and beside it the local time that Windows' own time zone rules read for the zone, as [peer-details.md](peer-details.md) says.
The nearest of the 29 United States entries in the tz database's [zone.tab](https://data.iana.org/time-zones/tzdb/zone.tab) of 2026f to Dallas is America/Indiana/Vincennes, 1,062 km away, an Eastern zone, while Dallas keeps America/Chicago, so Sniffer reads places and not that table.

How often the nearest place keeps the zone of a place of the same name, by Sniffer's own count on 2026-11-15:

| GeoNames file | Places  | Same zone         | Same clock, other zone | Other clock  |
| ------------- | ------- | ----------------- | ---------------------- | ------------ |
| cities15000   | 34,216  | 385,482 (99.558%) | 1,076 (0.278%)         | 624 (0.161%) |
| cities5000    | 70,042  | 386,336 (99.779%) | 530 (0.137%)           | 322 (0.083%) |
| cities1000    | 171,939 | 387,029 (99.958%) | 133 (0.034%)           | 31 (0.008%)  |

The points are the 387,193 distinct city points of the 2026-11 City Lite file that have a GeoNames place of 500 people or more with the same name, in the same country and within 50 km, and that place's zone is the one taken as right.
Two zones have the same clock when GeoNames' [timeZones.txt](https://download.geonames.org/export/dump/timeZones.txt) gives them the same offset on 2026-01-01 and on 2026-07-01, as Mexico's several zones do.
Most of the 322 points with another clock in cities5000 are in the United States (193), Canada (57) and Mexico (29).
The points are counted once each, not by how many peers sit behind them, and a same-named place is not always the right one, so these counts say how well the nearest place agrees, not how often a peer's clock is right.
The four columns take 1.23 MB for cities15000, 2.52 MB for cities5000 and 6.17 MB for cities1000, so Sniffer reads cities5000, which takes 302 fewer other clocks than cities15000 for 1.3 MB more, while cities1000 would take 291 fewer for another 3.6 MB.

### Device maker

| Owner | Source                                                          | Refreshed               |
| ----- | --------------------------------------------------------------- | ----------------------- |
| IEEE  | [MA-S registry](https://standards-oui.ieee.org/oui36/oui36.csv) | Every hour, no lifetime |
| IEEE  | [IAB registry](https://standards-oui.ieee.org/iab/iab.csv)      | Every hour, no lifetime |
| IEEE  | [MA-M registry](https://standards-oui.ieee.org/oui28/mam.csv)   | Every hour, no lifetime |
| IEEE  | [OUI registry](https://standards-oui.ieee.org/oui/oui.csv)      | Every hour, no lifetime |

`sniffer watch` names the maker of each device on the PC's side above the peer table, since only a frame that never crossed a router carries a device's hardware address.
The OUI registry gives the maker of a hardware address's first 24 bits, the MA-M registry of its first 28 bits, and the MA-S and IAB registries of its first 36 bits.
On 2026-11-15, 6,560 of the 6,688 MA-M blocks, all 7,281 MA-S blocks and all 4,575 IAB blocks sat in OUI blocks named "IEEE Registration Authority", by Sniffer's own count, so those devices had no maker before.
Sniffer asks the registry with the longest assignment first, and never shows "IEEE Registration Authority" or "Private" as a maker.
The maintainer gave Sniffer permission to use these registries on 2026-11-15.

### Organization, address block and abuse contact

| Owner                        | Source                                       | Refreshed                                                                                     |
| ---------------------------- | -------------------------------------------- | --------------------------------------------------------------------------------------------- |
| Regional internet registries | [RDAP](https://data.iana.org/rdap/ipv4.json) | Once per peer, retried after a failure, then kept an hour, since no registry gives a lifetime |

### Hostname

| Owner        | Source      | Refreshed                                                                                        |
| ------------ | ----------- | ------------------------------------------------------------------------------------------------ |
| Each network | Reverse DNS | Once per peer, retried after a failure, then kept as long as its record allows, at most 24 hours |

## Updates

### Built in or downloaded

| Data                                                                                      | How it arrives                                                             |
| ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| IANA special ranges                                                                       | Built into the .exe for IPv4 and IPv6                                      |
| Sniffer's network tables, the company networks, words and caps of IP types                | Built into the .exe, and every hour from Sniffer's own server once it serves the file |
| DB-IP Country Lite                                                                        | Built into the .exe for IPv4 and IPv6, and each month, about 4 MB, 9 MB unpacked |
| ip-location-db's AS file                                                                  | Built into the .exe for IPv4                                               |
| DB-IP City Lite                                                                           | Downloaded on first run when no capture runs, about 60 MB, 127 MB unpacked |
| Every other list                                                                          | Downloaded on first run, then refreshed                                    |

So country works on a first run offline for IPv4 and IPv6, AS number for IPv4, and Local works for either family.
The network tables are the `network-tables` list, from [`network-tables.json`](https://sniffer.rs/data/network-tables.json), so a corrected or added row reaches Sniffer without a new .exe.
Until that address serves the file, Sniffer doesn't download it, `sniffer lists` shows its age as "Built in" with the record count of the copy built into the .exe and no error, and Sniffer keeps using that copy.
Once Sniffer marks the file as served, its downloads and errors show like any other list's.
`scripts/check-network-tables.sh` fetches each row's source with GET, on macOS, Linux or Git Bash with `curl` and `jq`, checks that it still names the row's holder or word, checks each network's holder on [RIPEstat](https://stat.ripe.net/), and prints each row that no longer holds, so the file can be checked again before each publish.
A row whose RIPEstat holder is spelled otherwise than its registry's names RIPEstat's spelling too, like AS45700's former holder, and a row that is Sniffer's own choice has nothing to fetch, so the script only counts it.
The session owners in [peers.md](../concepts/peers.md) and the networks a hide rule asks to confirm come from the built-in copy only, so `sniffer analyse` and `sniffer watch` give one address the same owner.
The downloaded AS file adds IPv6 answers.

### Refreshing

- One background task checks at launch, every hour, and when a list it holds runs out, and fetches only the lists that are due.
- Nothing is fetched at every launch.
- A list asks the server whether it changed, with `If-None-Match` or `If-Modified-Since`, only where the server answers that correctly.
- While a capture runs, Sniffer downloads only a list whose size ceiling stays under 5 MB, so a download never competes with the game.
- A paused capture still counts as running.
- The ten lists a capture holds back are aws, azure, apnic, icloud-private-relay, cloudflare-egress, ieee-oui, ipverse, origin-asn, dbip-city-lite and dbip-country-lite.
- `sniffer lists` fetches them when no capture runs.
- When the network comes back, Sniffer runs every refresh that came due while it was offline.
- A wait the server named with `Retry-After` is kept across a launch and a network return.
- A second Sniffer that can't hold the ledger downloads nothing while the Sniffer that holds it keeps the lists current, and takes the ledger at its next check once that one closes.
- A Sniffer that can't read the ledger, such as one from a newer Sniffer, never writes over it and lets go of the ledger's lock, so a Sniffer that can read it keeps the lists current.
- If Windows can't report whether the PC is online, Sniffer can't retry a failed list as soon as the network comes back, so the list waits for its own retry.
- ip-location-db comes only from its GitHub release, never from jsDelivr, whose copies stopped updating on 2026-06-17.
- DB-IP City Lite comes from DB-IP itself, and Sniffer keeps last month's file until the new one is published.

### When a list fails

- A failed or bad download changes nothing, and Sniffer keeps using the last good copy.
- `sniffer lists` shows each list's age, like "Updated 3 hours ago".
- Sniffer retries after 1 minute, doubling up to 6 hours.
- A list never downloaded yet shows "Not downloaded yet".
- A list whose file outlived the ledger entry that dated it shows "Downloaded, age unknown".
- A list counts as stale once its refresh is due and Sniffer's latest check of it failed, and `sniffer type` marks its matches stale.
- A refresh a capture stopped, or a monthly file not published yet, is not a failed check, so neither marks a list stale.
- RDAP and reverse DNS for a peer show "Not looked up, offline" and run when the network returns.

### Checks before a list is used

- HTTPS only, and a redirect must end on an HTTPS address with a domain name.
- Each list has a size ceiling, and the download stops when it is reached.
- A list is parsed in full before it is saved, and refused when it has fewer than half the records of the last good copy.
- A downloaded GeoIP file's networks are counted before it is saved, and one whose search tree loops is refused.
- A saved GeoIP file is opened without counting its networks, refused when it holds none, and counted when `sniffer lists` or a refresh asks for its records.
- The saved DB-IP City Lite, DB-IP Country Lite and origin-asn files are mapped into memory instead of read, so Windows loads only the parts a lookup touches.
- Sniffer never writes into a saved file: a refresh writes a new file and renames it, and a file still mapped stays readable until Sniffer lets go of it.
- A list is refused when it holds a block wider than the widest IANA gives one registry, a /8 for IPv4 or a /12 for IPv6.
- ip-location-db files must match the SHA-256 published beside them.
- A list is written to a temporary file in the same folder, then renamed over the old one.
- A GeoIP file gets a dated name, and Sniffer writes the ledger that names the new one before deleting the old one.
- A quit during a refresh leaves the old file in place, and the next launch removes any file the ledger doesn't name.

## Licenses

| Owner          | License                                                 | Sniffer must            |
| -------------- | ------------------------------------------------------- | ----------------------- |
| DB-IP          | CC BY 4.0                                               | Credit DB-IP            |
| ip-location-db | PDDL, public domain                                     | Nothing                 |
| ipverse        | CC0, public domain                                      | Nothing                 |
| brianhama      | MIT                                                     | Keep its license notice |
| gluetun        | MIT                                                     | Keep its license notice |
| Tor            | CC0 for its metrics site, none stated for the exit list | Nothing                 |
| Everyone else  | None stated                                             | Nothing                 |

## Sources left out

Sniffer checked these sources on 2026-11-18 and reads none of them.

| Source                                                                                    | What it gives                  | Why Sniffer leaves it out                                                                                                                 |
| ----------------------------------------------------------------------------------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- |
| [IPinfo Lite](https://ipinfo.io/lite)                                                     | Country and AS number          | Every file needs an account token, and its data holds no network type.                                                                    |
| [GeoLite2](https://www.maxmind.com/en/geolite2/eula)                                      | Country, city and AS number    | It needs an account key, and its license requires deleting the file within 30 days of a release.                                          |
| [IP2Location LITE](https://lite.ip2location.com/)                                         | Country, city and proxy use    | Every file needs a free account.                                                                                                          |
| [IPtoASN](https://iptoasn.com/)                                                           | AS number and country          | On 2026-11-18 its files were still last modified on 2026-11-01, and `origin-asn` gives the same number.                                   |
| [CAIDA RouteViews prefixes](https://www.caida.org/catalog/datasets/routeviews-prefix2as/) | AS number per prefix           | `origin-asn` already reads the same RouteViews data.                                                                                      |
| [CAIDA AS classification](https://www.caida.org/catalog/datasets/as-classification/)      | Network type per AS            | CAIDA stopped supporting it and removed the download.                                                                                     |
| [CAIDA AS to organization](https://www.caida.org/catalog/datasets/as-organizations/)      | The holder of an AS            | It needs an access request, and RDAP and ipverse already give the holder.                                                                 |
| [PeeringDB](https://www.peeringdb.com/aup)                                                | An operator's own network type | Its policy needs its approval to pass its data on in bulk, and its record for Grain's AS199468 had no type.                               |
| [bgp.tools](https://bgp.tools/kb/api)                                                     | An AS's class and tags         | It states no license and asks crawlers not to crawl it, and 100 networks it tags as home users also carry its virtual private server tag. |
| [Cloudflare Radar](https://radar.cloudflare.com/about)                                    | AS population and names        | Its API needs a token and a non-commercial license, and its AS population is APNIC's.                                                     |
| [Spur](https://spur.us/pricing)                                                           | VPN and proxy use per address  | Its automated feeds need a paid plan, and Sniffer already reads the VPN companies' own lists.                                             |
