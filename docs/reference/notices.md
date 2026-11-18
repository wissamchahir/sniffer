# Notices

Every notice a license asks Sniffer to show, for the data it reads and the code built into `sniffer.exe`.
Sniffer itself is under the [GPL-3.0](../../LICENSE), Copyright (C) 2026 Wissam Chahir, and `sniffer about` prints its data credits.
The beta zip holds this file as `NOTICES.md`.

## Data

| Owner                | Credit                                                                                                                                                                     | What the owner's page says                                                                                                                                                                                   | How Sniffer gets it                                         |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| DB-IP                | IP Geolocation by DB-IP, <https://db-ip.com>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>                                                              | "licensed under a Creative Commons Attribution 4.0 International License", <https://db-ip.com/db/download/ip-to-city-lite> and <https://db-ip.com/db/download/ip-to-country-lite>                                                                                   | Built in, then each month                                  |
| GeoNames             | Time zones by GeoNames, <https://www.geonames.org>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>                                                        | "This work is licensed under a Creative Commons Attribution 4.0 License", <https://download.geonames.org/export/dump/readme.txt>                                                                             | Built in, by hand                                           |
| APNIC                | Users per network by APNIC, <https://stats.labs.apnic.net/aspop/>                                                                                                          | No license stated, and <https://labs.apnic.net/> shows only "© APNIC"                                                                                                                                        | Downloaded each week                                        |
| brianhama            | The bad-asn-list, under the MIT License below                                                                                                                              | "MIT License", <https://raw.githubusercontent.com/brianhama/bad-asn-list/master/LICENSE>                                                                                                                     | Downloaded each week                                        |
| gluetun              | The gluetun-servers lists, under the MIT License below                                                                                                                     | "MIT License", <https://raw.githubusercontent.com/qdm12/gluetun-servers/main/LICENSE>                                                                                                                        | Downloaded every hour                                       |
| ip-location-db       | Under the PDDL, which asks for nothing; its AS file is built into `sniffer.exe`                                                                                            | "PDDL" for `origin-asn`, <https://raw.githubusercontent.com/sapics/ip-location-db/main/README.md>                                                                                         | Built in, then every hour                                   |
| ipverse              | Under CC0, which asks for nothing                                                                                                                                          | "This data is released under CC0 1.0 Universal", <https://raw.githubusercontent.com/ipverse/as-metadata/master/README.md>                                                                                    | Downloaded each week                                        |
| Tor                  | The bulk exit list, <https://check.torproject.org/torbulkexitlist>, which states no license. "Tor" and the "Onion Logo" are registered trademarks of The Tor Project, Inc. | "Data on this site is freely available under a CC0 no copyright declaration", <https://metrics.torproject.org/about.html>, said of the metrics site and not of `check.torproject.org`, which serves the list | Downloaded each day                                         |
| iCloud Private Relay | Apple's egress list, <https://mask-api.icloud.com/egress-ip-ranges.csv>                                                                                                    | No license stated in the file or at its address                                                                                                                                                              | Downloaded each day                                         |
| Cloudflare           | Its egress geofeed, <https://api.cloudflare.com/local-ip-ranges.csv>, and its address list, <https://api.cloudflare.com/client/v4/ips>                                     | No license stated in the files or at their addresses                                                                                                                                                         | Downloaded every 4 hours, and every hour for the address list |
| Starlink             | Its address feed, <https://geoip.starlinkisp.net/feed.csv>                                                                                                                 | No license stated in the file or at its address                                                                                                                                                              | Downloaded each day                                         |
| AirVPN               | Its server status, <https://airvpn.org/api/status/>                                                                                                                        | No license stated in the file or at its address                                                                                                                                                              | Downloaded each day                                         |
| OVPN                 | Its server list, <https://www.ovpn.com/v2/api/client/entry>                                                                                                                | No license stated in the file or at its address                                                                                                                                                              | Downloaded each day                                         |

Each owner's page was read on 2026-11-15.
The maintainer approved using the lists of Apple, Cloudflare, Starlink, AirVPN and OVPN, which state no license, on 2026-11-15.
Every other list names no license either, as [ip-data.md](ip-data.md) says.

### brianhama's bad-asn-list

```text
MIT License

Copyright (c) 2025 Brian Hamachek

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### gluetun's server lists

```text
MIT License

Copyright (c) 2026 Quentin McGaw

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Code built into `sniffer.exe`

These crates are compiled into `sniffer.exe` for x64 and ARM64.
Where a crate offers several licenses, Sniffer uses the one in the License used column.
Npcap, SQLite and Windows' own libraries aren't part of `sniffer.exe`: you install Npcap yourself, and Windows ships the rest.

| Crate                                           | Version | Offered under             | License used | Copyright                                                    |
| ----------------------------------------------- | ------- | ------------------------- | ------------ | ------------------------------------------------------------ |
| <https://crates.io/crates/arrayvec>             | 0.7.8   | MIT OR Apache-2.0         | MIT          | Copyright (c) Ulrik Sverdrup "bluss" 2015-2023               |
| <https://crates.io/crates/bitflags>             | 2.13.2  | MIT OR Apache-2.0         | MIT          | Copyright (c) 2014 The Rust Project Developers               |
| <https://crates.io/crates/cfg-if>               | 1.0.5   | MIT OR Apache-2.0         | MIT          | Copyright (c) 2014 Alex Crichton                             |
| <https://crates.io/crates/crc32fast>            | 1.5.4   | MIT OR Apache-2.0         | MIT          | Copyright (c) 2018 Sam Rijs, Alex Crichton and contributors  |
| <https://crates.io/crates/etherparse>           | 0.21.0  | MIT OR Apache-2.0         | MIT          | Its license file names no copyright holder                   |
| <https://crates.io/crates/flate2>               | 1.1.11  | MIT OR Apache-2.0         | MIT          | Copyright (c) 2014-2026 Alex Crichton                        |
| <https://crates.io/crates/foldhash>             | 0.2.0   | Zlib                      | Zlib         | Copyright (c) 2024 Orson Peters                              |
| <https://crates.io/crates/ipnetwork>            | 0.21.1  | MIT OR Apache-2.0         | MIT          | Copyright 2020 Developers of the ipnetwork project           |
| <https://crates.io/crates/libc>                 | 0.2.191 | MIT OR Apache-2.0         | MIT          | Copyright (c) The Rust Project Developers                    |
| <https://crates.io/crates/maxminddb>            | 0.33.0  | ISC                       | ISC          | Copyright (c) 2015, Gregory J. Oschwald <oschwald@gmail.com> |
| <https://crates.io/crates/memchr>               | 2.8.3   | Unlicense OR MIT          | Unlicense    | None needed                                                  |
| <https://crates.io/crates/memmap2>              | 0.9.12  | MIT OR Apache-2.0         | MIT          | Copyright (c) 2020 Yevhenii Reizner, (c) 2015 Dan Burkert    |
| <https://crates.io/crates/serde>                | 1.0.229 | MIT OR Apache-2.0         | MIT          | Its license file names no copyright holder                   |
| <https://crates.io/crates/serde_core>           | 1.0.229 | MIT OR Apache-2.0         | MIT          | Its license file names no copyright holder                   |
| <https://crates.io/crates/strum>                | 0.28.0  | MIT                       | MIT          | Copyright (c) 2019 Peter Glotfelty                            |
| <https://crates.io/crates/thiserror>            | 2.0.21  | MIT OR Apache-2.0         | MIT          | Its license file names no copyright holder                   |
| <https://crates.io/crates/windows-collections>  | 0.100.0 | MIT OR Apache-2.0         | MIT          | Copyright (c) Microsoft Corporation.                         |
| <https://crates.io/crates/windows-core>         | 0.100.0 | MIT OR Apache-2.0         | MIT          | Copyright (c) Microsoft Corporation.                         |
| <https://crates.io/crates/windows-link>         | 0.100.0 | MIT OR Apache-2.0         | MIT          | Copyright (c) Microsoft Corporation.                         |
| <https://crates.io/crates/windows-result>       | 0.100.0 | MIT OR Apache-2.0         | MIT          | Copyright (c) Microsoft Corporation.                         |
| <https://crates.io/crates/windows-strings>      | 0.100.0 | MIT OR Apache-2.0         | MIT          | Copyright (c) Microsoft Corporation.                         |
| <https://crates.io/crates/zlib-rs>              | 0.6.8   | Zlib                      | Zlib         | (C) 2024 Trifecta Tech Foundation                            |

Rust's standard library, `std`, `core` and `alloc`, is linked into `sniffer.exe` too, under MIT OR Apache-2.0, and Sniffer uses it under the MIT License, Copyright (c) The Rust Project Developers (see <https://thanks.rust-lang.org>).

### The MIT License

For every crate above that Sniffer uses under the MIT License, with its copyright line from the table, and for the Rust standard library, with its copyright line from the paragraph above.

```text
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### The ISC License of <https://crates.io/crates/maxminddb>

```text
ISC License

Copyright (c) 2015, Gregory J. Oschwald <oschwald@gmail.com>

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### The Zlib License of <https://crates.io/crates/foldhash>

```text
Copyright (c) 2024 Orson Peters

This software is provided 'as-is', without any express or implied warranty. In
no event will the authors be held liable for any damages arising from the use of
this software.

Permission is granted to anyone to use this software for any purpose, including
commercial applications, and to alter it and redistribute it freely, subject to
the following restrictions:

1. The origin of this software must not be misrepresented; you must not claim
    that you wrote the original software. If you use this software in a product,
    an acknowledgment in the product documentation would be appreciated but is
    not required.

2. Altered source versions must be plainly marked as such, and must not be
    misrepresented as being the original software.

3. This notice may not be removed or altered from any source distribution.
```

### The Zlib License of <https://crates.io/crates/zlib-rs>

```text
(C) 2024 Trifecta Tech Foundation

This software is provided 'as-is', without any express or implied
warranty. In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.

2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.

3. This notice may not be removed or altered from any source distribution.
```
