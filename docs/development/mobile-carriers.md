# Mobile carriers

These carriers sell home and mobile lines under one network.
A peer on one of them reads Mobile only when its own reverse DNS name or RDAP record says so, so none of them may join the Mobile table in [`network-tables.json`](../../crates/engine/src/lists/network-tables.json).
A test in `crates/engine/src/lists/tables/tests.rs` fails when a network here is also in that table.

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

The notes below were read on 2026-11-15.
Verizon's AS22394 is here because ARIN names 6 of 25 sampled blocks `MCICS`, the handle that also holds Verizon's wired network AS701.
AT&T's AS20057 is here because 3 of 16 sampled addresses are dial-up names under `dial-access.att.net`.
Iliad Italia's AS29447 is held by Scaleway SAS, and it announces Iliad Italia's mobile blocks beside its Freebox home blocks.

Three networks are in neither table because their samples left doubt: Verizon's AS6167, Claro Brazil's AS22085 and Freedom Mobile's AS20365.
