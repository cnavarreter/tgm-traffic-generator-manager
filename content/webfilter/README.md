# Web filtering URL list

[`urls.csv`](urls.csv) is the default web-filter test content (spec §8.1). It will be editable in the portal's **Test content** page.

| Column | Meaning |
|---|---|
| `source` | `fortiguard-test` or `common` — selectable per test run |
| `group` | FortiGuard category group |
| `category_id` | FortiGuard category ID |
| `category` | FortiGuard category name (expected rating) |
| `url` | URL the generator requests |

## Sources

**`fortiguard-test` — 91 URLs, one per FortiGuard category.**
Fortinet's own test pages, `https://wfurltest.fortiguard.com/wftest/<id>.html`. Each page is harmless text that FortiGuard rates as that category, so it triggers the FortiGate exactly like a real site of that category. All 91 were fetched and checked on 2026-12-14.

- Use **HTTP**. The rating belongs to the page path, so over HTTPS the FortiGate only rates it correctly with deep inspection; with certificate inspection it sees just the hostname.

**`common` — 98 URLs in 51 categories.**
Well-known real sites, chosen from the examples FortiGuard itself lists on each category's test page (as of 2026-12-14). These work over HTTPS with certificate inspection, because the rating comes from the hostname.

## Categories covered by FortiGuard test pages only (40)

| Reason | Categories |
|---|---|
| **Adult / Mature Content** — as requested | all 15 categories (Gambling, Pornography, Dating, Alcohol, Weapons (Sales), …) |
| **Security Risk** and **Potentially Liable** — real examples are malicious, phishing, illegal, extremist or abusive sites, which the generators must never visit | Malicious Websites, Phishing, Spam URLs, Dynamic DNS, Newly Observed/Registered Domain, Child Sexual Abuse, Terrorism, Extremist Groups, Discrimination, Explicit Violence, Illegal or Unethical, Potentially Unwanted Program, Crypto Mining, Plagiarism, Drug Abuse, Hacking, Proxy Avoidance |
| No well-known, stable example listed by FortiGuard | Secure Websites, Society and Lifestyles, Web Chat, Domain Parking, Dynamic Content, Meaningless Content, Personal Privacy |

## Notes

- Ratings of real sites can change over time; the FortiGate log entry is the final word on the category. The generator records what it saw (allowed, block page, reset).
- Some common sites redirect (for example `bomgar.com`); the FortiGate rates the first request, so the test still triggers.
- Do not add local rating overrides for `wfurltest.fortiguard.com` on the FortiGates, or the test pages lose their categories.
