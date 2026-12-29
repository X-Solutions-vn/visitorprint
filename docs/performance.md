# Performance

Part of the [visitorprint documentation](../README.md).

A visit with the token of a known visitor needs no lookup and waits for no other visit; other visits from one /24 (IPv6 /64) are identified one at a time. Lookups read a bounded number of rows from covering indexes; the ASN and the JA4 have an index each, so a rare ASN does not go through every visit of a common machine model. A returning visitor without a token whose signals equal one of the 20 newest visits with the same heavy signals on its network is found by that small lookup alone. The signals of the last 5,000 compared events stay in memory per process. A visit whose IP address, ASN, JA4 and signals equal those of the visitor's last indexed visit, at most a day earlier, is saved in full but not added to the indexes for matching: the earlier visit already stands for it. On SQLite, visits arriving together share one commit and are answered after it. On Postgres, visits with a token arriving together share statements, up to 64 in one. Expired events are deleted 50 at a time so that a purge does not hold up visits.

Measured on one PC (Node 26), before and after the changes that brought this, both in the same session, because the speed of the PC changed by up to a half between sessions. Ranges are the lowest and highest of the rounds.

One `identify` call among 250,000 events (last row: 300,000), median (highest 99th percentile) in ms, SQLite; median only on Postgres:

| Visit | SQLite before | SQLite after | Postgres before | Postgres after |
| --- | --- | --- | --- | --- |
| New PC on a /24 with 100,000 events | 560 (770) | 4.2 (12) | 305-313 | 7.5-7.8 |
| New phone on a carrier address with 50,000 events | 250 (450) | 4.2 (12) | 167-169 | 7.5-7.7 |
| Known machine model on a new network, no token | 280 (510) | 3.0 (4.9) | 509-524 | 7.1-7.2 |
| Returning visitor with its token | 3.0-3.2 (8.7) | 1.9-3.5 (11) | 5.3-5.6 | 4.5-4.6 |

Visits per second over HTTP from 256 connections among 300,000 events, and, last row, 64 calls of `identify` at a time without HTTP, always one server process, three rounds:

| Visits | SQLite before | SQLite after | Postgres before | Postgres after |
| --- | --- | --- | --- | --- |
| Returning with the token | 350-400 | 2,760-3,010 | 1,190-1,510 | 9,260-9,480 |
| Returning without the token | 340-360 | 2,710-2,760 | 1,140-1,230 | 1,250-1,320 |
| New | 330-340 | 1,430-1,530 | 990-1,080 | 1,160-1,220 |
| Same machine, new browser profile | 320-360 | 2,320-2,420 | 1,240-1,380 | 1,230-1,340 |
| With the token, all from one /24 | not measured | not measured | 206-214 | 4,470-4,480 |

The large gains are in crowded networks: 22 to 130 times for one call. Elsewhere one process answers 4.2 to 8.6 times as many visits on SQLite. Before, each visit was its own commit there, so that number depends on the disk: in other sessions the old code reached 600 to 770, which makes it 2.4 to 5 times. On Postgres it is 6 to 8 times as many visits with a token; the others gain at most a quarter, and those of the same machine nothing. The HTTP rows also include the smaller request body. A Node server that only parses the request and answers reached about 15,000 per second with the old 38 KB body and 35,000 with the 6 KB one on this PC, so that is the limit of one process.

Under this load SQLite stops for 0.2 to 0.7 s at some commits (1.8 s once, at the start), when it copies the -wal file into the database; every visit waits meanwhile. Checkpoints in a second thread did not remove it.

Several processes need Postgres; SQLite is for one. This PC also ran Postgres and the clients:

| Visits, four processes on Postgres | before | after |
| --- | --- | --- |
| Returning with the token | 3,150-3,340 | 5,240-5,970 |
| Returning without the token | 2,860-2,950 | 3,030-3,130 |
| New | 1,520-1,570 | 1,370-1,550 |
| Same machine, new browser profile | 1,540-1,560 | 1,480-1,600 |

After loading many events into Postgres at once (a restored backup, an import), run `ANALYZE events`: until Postgres has statistics of the table, looking up a known machine model on a new network took 410 ms instead of 7. Postgres collects them by itself some time later.
