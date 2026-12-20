# HeaderScan

**A free, browser-based email header analyzer for phishing triage.** Paste the raw headers of a suspicious email and get a short report on authentication results, sender mismatches, the relay path and the originating IP.

**Live demo:** https://zeids-cyber.github.io/headerscan/

Everything runs in your browser. There is no backend, no analytics, and your headers are never uploaded.

## Who it is for

SOC analysts, incident responders, IT support staff and students learning email security who want a quick first look at a suspicious message without sending it to a third-party service.

## What it checks

1. **Authentication:** reads SPF, DKIM and DMARC verdicts from the `Authentication-Results` header and shows pass, fail or missing.
2. **Sender identity:** compares `From`, `Reply-To` and `Return-Path` and flags domains that do not align. A subdomain of the From domain counts as aligned (relaxed alignment).
3. **Relay path:** parses the `Received` headers and reverses them so the path reads from origin to destination.
4. **Originating IP:** picks the first external hop and classifies it (public, private, RFC 5737 documentation range, internal relay).
5. **Findings:** each is tagged `suspicious`, `warning` or `info` with a plain explanation. There is no numeric score on purpose, because header checks show inconsistencies, not certainty.
6. **Export:** copy the report, or download it as a `.txt` file.

## How to use it

1. Get the raw headers of the email:
   - **Gmail:** open the message, click the three dots, then **Show original**, then **Copy to clipboard**.
   - **Outlook (desktop):** open the message, then **File → Properties**, and copy the **Internet headers** box.
   - **Any client:** save the message as a `.eml` file.
2. Open HeaderScan and paste the headers, or drop the `.eml` file onto the input panel.
3. Click **Analyze** (or press Ctrl+Enter). Read the findings first, then look up the originating IP in a reputation service of your choice.

Click **Load sample** to try one of four fabricated emails (a forwarded relay message, a spoofed PayPal message, a Reply-To mismatch, and a clean notification). They use RFC 5737 documentation IPs, so nothing points at a real host.

## Run it locally

You need [Node.js](https://nodejs.org) (LTS).

```bash
npm install
npm run dev      # http://localhost:5173
npm run build    # static site in dist/
```

The build output works on any static host. This repo includes a GitHub Actions workflow that deploys to GitHub Pages on every push to `main`.

## Limitations

- It trusts the `Authentication-Results` header added by the receiving server. Headers an attacker adds below the first trusted hop can be forged.
- Domain alignment compares hostnames without a public-suffix list, so unusual multi-part domain suffixes may be handled incorrectly.
- Any `2002:` IPv6 address is labeled an internal relay. This matches Gmail's internal hops but would also match real 6to4 addresses.
- No live DNS or reputation lookups, and no attachment or link analysis.

HeaderScan is a triage aid, not a verdict. A clean report does not prove an email is safe, and a flagged one is not proof of phishing. Treat it as one input to your own judgment.

## Roadmap

Unit tests, optional IP reputation lookups, SPF/DKIM/DMARC record checks, and link extraction from the message body.

## Contributing

Issues and pull requests are welcome. Bug reports are most useful with a sanitized sample (replace real addresses, domains and IPs before sharing headers publicly).

## License

HeaderScan is released under the **MIT License**. In plain English, you are free to:

- use it for personal, educational, company or commercial work
- copy, modify and redistribute it, including as part of your own project
- sell products or services built on it

The one condition is that you keep the copyright notice and the license text (the `LICENSE` file) in any copy or substantial portion of the code you share.

The software is provided "as is", without warranty of any kind, and the author is not liable for any damage or loss from using it. This summary is for convenience only; the full terms are in [`LICENSE`](LICENSE).

Copyright (c) 2026 Zeid
