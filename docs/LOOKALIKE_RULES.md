# Lookalike rules (`app/brand/`)

We make typo variants of the brand label **locally**. We never visit them or ask their DNS.

| Code | Technique | kapital.az example |
|---|---|---|
| T1 | Character substitution (l/1/i, o/0, m/rn, w/vv, d/cl) | kap1tal.az |
| T2 | Character insertion (a letter typed twice) | kappital.az |
| T3 | Character deletion | kapial.az |
| T4 | Transposition (two neighbours swapped) | kaiptal.az |
| T5 | Hyphenation | ka-pital.az |
| T6 | Affix: secure, login, pay, verify, support, online, mobile, my, app + **local words** giris, odenis, kabinet, kart, bonus, randevu, kargo, destek | kapital-giris.az |
| T7 | Unicode homoglyph (Cyrillic / Greek letter) | kapitаl.az = xn--kapitl-7nf.az |
| T8 | Other TLD (com, net, org, az, info, co) | kapital.com |
| T9 | Brand as subdomain of another domain (kapital.az.evil.com) | **never generated** |

Names reported by a brand monitor (in the demo files) are added as "Found by brand monitor".

## Steps (`lookalikes.py -> find_lookalikes`)

1. Variants -> punycode (`idn.py`). Two techniques giving the same punycode = one candidate.
2. Approved alias domains are removed: they are ours, not lookalikes.
3. Similarity = 1 - Damerau-Levenshtein(brand label, candidate label) / longer length, 0-100
   (`similarity.py`). Expected: kap1tal 86, kapiital 88, kaiptal 86, kapital-az 70, kapital-secure 50.
4. Keep similarity >= 50 (>= 75 for brands of 4 letters or less). T6, T8 and monitored names always stay.
5. Rank: other TLD, homoglyph, phishing word or monitored name first, then affix, then simple typos. Keep 80.
6. The top 15 (demo: all) are checked: certificate in CT logs? DNS record? threat feeds?
7. Status: UNVERIFIED -> EXISTS -> REPORTED. Never "confirmed".

## Signals (shown as reasons)

Keyword, brand inside a longer name, more than two hyphens, punycode, mixed scripts (Latin + Cyrillic/Greek),
looks identical to the brand, unusual TLD, common word (may be unrelated).

For demo domains (`.example`, `.test`) only `.example` / `.test` candidates are kept, so the demo never shows real domains.
