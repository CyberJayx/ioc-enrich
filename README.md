# IOC Enrich

Classify and defang/refang indicators, score them heuristically, and export a
STIX 2.1 bundle — fully offline, no reputation feed consulted, and it says so
in every output. By Cyberjay — CTI, defensive only, safe OSINT
(domains/IPs/hashes/URLs/emails; no people-search).

Paste a mixed pile of indicators — defanged values welcome — and get: type
classification (IPv4/IPv6/domain/URL/email/MD5/SHA-1/SHA-256), deduplication,
a heuristic risk score with the reasons spelled out (frequently-abused TLD,
DGA-shaped entropy, credential-lure path words, raw-IP host, punycode,
private vs public range), a defanged table safe to paste into a ticket, and a
STIX 2.1 bundle with deterministic IDs so re-exports diff cleanly.

## Demo (real output, `node examples/demo.mjs`)

Sample input includes a defanged raw-IP login URL, a `.top` lookalike domain,
TEST-NET IPs, a private IP, a lookalike sender email, and empty-file hashes:

```text
Max heuristic risk: 55/100
Moderate heuristic risk; enrich against a reputation feed before blocking.
[low] url: hxxp://198[.]51[.]100[.]23/login/verify-account (heuristic risk 15/100)
[medium] domain-name: secure-login-verify[.]top (heuristic risk 55/100)
[info] ipv4-addr: 203[.]0[.]113[.]44 (heuristic risk 0/100)
[low] ipv4-addr: 10[.]0[.]0[.]15 (heuristic risk 5/100)
[medium] email-addr: alerts[@]micros0ft-secure-verify[.]example[.]com (heuristic risk 45/100)
[low] file-sha256: e3b0c442...b855 (heuristic risk 40/100)
[low] file-md5: d41d8cd9...427e (heuristic risk 40/100)

Indicators (defanged for safe sharing):
url          hxxp://198[.]51[.]100[.]23/login/verify-account  risk  15/100
domain-name  secure-login-verify[.]top                        risk  55/100
ipv4-addr    203[.]0[.]113[.]44                               risk   0/100
ipv4-addr    10[.]0[.]0[.]15                                  risk   5/100
email-addr   alerts[@]micros0ft-secure-verify[.]example[.]com risk  45/100
...
STIX bundle: 7 indicator objects, spec 2.1
```

(One STIX object, verbatim shape: `type: indicator`, `spec_version: "2.1"`,
`pattern: "[url:value = 'http://198.51.100.23/login/verify-account']"`,
`pattern_type: "stix"`, labels include `heuristic-risk-15`, description states
no reputation feed was consulted.)

## MITRE ATT&CK / framework mapping

- T1566 Phishing (lookalike domains, lure URLs), T1071 Application Layer
  Protocol (C2-style indicators), T1105 Ingress Tool Transfer.
- STIX 2.1 (OASIS) indicator objects + patterns; NIST CSF DE.AE
  (adverse-event analysis). Pyramid of Pain: indicators are the cheap end —
  this tool handles them cleanly so analyst time goes to TTPs.

## Limitations (stated plainly)

- Heuristics are **not reputation**. A clean-looking domain can be malicious
  and a `.top` domain can be innocent; scores prioritise feed lookups and
  hunting, they do not justify blocking alone. The verdict says this.
- File hashes cannot be judged from the hash — the tool scores them 40/100
  with that exact caveat rather than inventing a verdict; MD5 gets an extra
  collision warning.
- No live lookups by design (offline/privacy): pair with your feed, passive
  DNS and internal telemetry — internal sightings first, always.
- STIX IDs are deterministic hashes of type+value (diff-friendly), not
  cryptographic identifiers; timestamps are export time. Every object
  carries `valid_until` by indicator type (IPs 7 days, URLs 14, domains and
  emails 30, hashes 180) and a heuristic `confidence` capped at 60, because
  stale indicators without expiry become stale blocklists and no feed was
  consulted. RFC 5737 documentation ranges score 0: sample data, not
  live infrastructure. Defanging neutralises scheme, dots, @ and ports.

## 60-second interview demo script

1. (0–10s) "CTI work starts with a messy pile of indicators in a ticket.
   This cleans, classifies and packages them — offline." Run the demo.
2. (10–25s) Point at the defanged table: "Safe to paste anywhere; refanging
   is automatic on input, defanging automatic on output."
3. (25-40s) Show one finding's reasons (lookalike .top domain = 55; the TEST-NET sample IP scores 0 because documentation ranges are never blockable):
   "Every score explains itself, and the verdict refuses to call heuristics
   reputation — that's the judgement part."
4. (40–55s) Show the STIX bundle: "Shareable with a TIP/ISAC as-is,
   deterministic IDs so updates diff instead of duplicating."
5. (55–60s) "Zero dependencies, 12 tests including quote-escaping in STIX
   patterns, CI on Node 20/22."

## Run it

```bash
npm test            # Node's built-in runner, zero dependencies
node examples/demo.mjs
```

Requires Node >= 20. No build step, no network calls, no dependencies.

## License

MIT — see `LICENSE`. Built by Cyberjay. Defensive / authorised use only.
