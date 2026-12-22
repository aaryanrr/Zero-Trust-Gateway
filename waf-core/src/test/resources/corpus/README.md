# Detection corpus

`CorpusTest` runs every built-in rule against these files at paranoia level 1:

- `attacks.tsv`: every line must reach the anomaly threshold (be blocked).
- `benign.tsv`: no line may reach it.

Columns are tab-separated. `\n` and `\r` stand for line breaks. The second column is the channel
the payload travels through:

| Channel | Meaning |
|---|---|
| `q` | Value of the query parameter `search` (URL-encoded by the test) |
| `qraw` | The raw query string, sent exactly as written |
| `qname` | A query parameter *name* |
| `json` | Value of `review` in a JSON body |
| `jsonraw` | The whole JSON body |
| `form` | Value of `comment` in a urlencoded form body |
| `xml` | Raw `application/xml` body |
| `path` | Raw path segment after `/api/v1/files/receipts/` |
| `q64` | Value of the query parameter `data`, base64-encoded by the test |
| `formraw` | The whole urlencoded form body, sent exactly as written |
| `filename` / `filecontent` | Multipart upload file name / content |
| `ua`, `referer`, `cookie`, `header:Name` | Request headers |

## How honest is this?

The first batch was written alongside the rules, so passing it partly reflects tuning. The second
batch (marked in each file) was written afterwards and scored **before** any rule changes:

| Batch | Attacks detected | Benign passed |
|---|---|---|
| First (tuned with the rules) | 235 / 235 after tuning | 182 / 182 after tuning |
| Second (unseen) | **75 / 78 (96%)** before fixes | **45 / 45** |
| Third (GoTestWAF gaps, see below) | 32 / 32 after fixes (taken from the benchmark) | **30 / 31** before fixes |

The three misses of the second batch (`admin'||'`, a triple-encoded `<script>`,
`window['ale'+'rt']`) were then fixed.

The third batch came from an independent benchmark, [GoTestWAF](https://github.com/wallarm/gotestwaf)
(see `docs/BENCHMARKS.md`). Its attack lines are payloads from that benchmark's test set that got
through, so they show the fixes work, not that unseen attacks are caught. Its benign lines were
written to probe the new mechanisms (base64 decoding, custom headers, whole form bodies, the new
XSS and SQL rules) before running them; one ("set /a is a batch command") was flagged and the rule
was narrowed.

Real traffic always finds new false positives: run in `DETECT` mode first, and add every miss or
false positive you find here as a regression test.
