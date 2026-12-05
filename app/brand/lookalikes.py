"""Finds lookalike (typosquatting) domains of the brand.

Steps:
1. make variants of the brand label (variants.py) and add names a brand monitor reported
2. turn them into punycode, drop duplicates and our own approved alias domains
3. keep the similar ones and rank the most dangerous first
4. ask the sources about the top ones: certificate? DNS? threat feeds?
5. score each candidate with the lookalike risk rules (lookalike_risk.py)
"""
from app.brand.idn import is_mixed_script, to_ascii, to_unicode
from app.brand.lookalike_risk import score_lookalike
from app.brand.signals import brand_signals
from app.brand.similarity import label_similarity
from app.brand.variants import generate_variants
from app.core.domain_check import belongs_to
from app.core.time_utils import now_utc, to_iso

MAX_CANDIDATES = 80
SHORT_BRAND_LENGTH = 4     # short names have many accidental neighbours ...
MIN_SIMILARITY_SHORT = 75  # ... so they need a higher similarity
MIN_SIMILARITY = 50
DEMO_SUFFIXES = (".example", ".test")
MONITOR = "Found by brand monitor"
EVIDENCE_ORDER = {"UNVERIFIED": 0, "EXISTS": 1, "REPORTED": 2}


def split_domain(domain):
    """'kapital.az' -> ('kapital', 'az'); 'bank.com.az' -> ('bank', 'com.az')."""
    label, suffix = domain.split(".", 1)
    return label, suffix


def find_lookalikes(root_domain, aliases, sources, previous):
    """The whole lookalike search for one domain. Returns scored candidates."""
    label, suffix = split_domain(root_domain)
    candidates = make_candidates(label, suffix, sources.brand_candidates(root_domain))
    candidates = [item for item in candidates if not any(belongs_to(item["domain"], alias) for alias in aliases)]
    if root_domain.endswith(DEMO_SUFFIXES):
        # The demo must never show real domains, so it keeps only reserved names.
        candidates = [item for item in candidates if item["domain"].endswith(DEMO_SUFFIXES)]
    candidates = rank(keep_similar(candidates, label))[:MAX_CANDIDATES]

    checks = sources.check_lookalikes([item["domain"] for item in candidates[:sources.max_lookalike_checks]])
    old_statuses = None
    if previous:
        old_statuses = {item["domain"]: item["candidateStatus"] for item in previous["lookalikes"]}
    retrieved_at = to_iso(now_utc())
    for candidate in candidates:
        add_evidence(candidate, checks.get(candidate["domain"]), retrieved_at)
        candidate["id"] = "lk-" + candidate["domain"]
        candidate.update(score_lookalike(candidate, has_new_evidence(candidate, old_statuses)))
    return candidates


def make_candidates(label, suffix, monitored):
    """All variants plus monitored names, as unique punycode candidates."""
    brand_domain = f"{label}.{suffix}"
    candidates = {}
    variants = generate_variants(label, suffix)
    for domain in monitored:
        new_label, new_suffix = split_domain(domain)
        variants.append((new_label, new_suffix, MONITOR))
    for new_label, new_suffix, technique in variants:
        ascii_domain = to_ascii(f"{new_label}.{new_suffix}")
        if ascii_domain is None or ascii_domain == brand_domain:
            continue
        if ascii_domain in candidates:
            # Two techniques can make the same name; we keep one candidate with both techniques.
            if technique not in candidates[ascii_domain]["techniques"]:
                candidates[ascii_domain]["techniques"].append(technique)
            continue
        candidates[ascii_domain] = {
            "domain": ascii_domain,
            "displayDomain": to_unicode(ascii_domain),
            "matchedDomain": brand_domain,
            "techniques": [technique],
            "similarity": label_similarity(label, new_label),
            "signals": brand_signals(label, suffix, new_label, new_suffix, ascii_domain),
            "mixedScript": is_mixed_script(new_label),
        }
    return list(candidates.values())


def keep_similar(candidates, brand_label):
    """Drop names that do not look like the brand. Affix, TLD and monitored names always stay."""
    minimum = MIN_SIMILARITY_SHORT if len(brand_label) <= SHORT_BRAND_LENGTH else MIN_SIMILARITY
    kept = []
    for candidate in candidates:
        techniques = " ".join(candidate["techniques"])
        always_keep = "T6" in techniques or "T8" in techniques or MONITOR in techniques
        if candidate["similarity"] >= minimum or always_keep:
            kept.append(candidate)
    return kept


def priority(candidate):
    """3 = reported by a monitor, other TLD, homoglyph or phishing word; 2 = affix; 1 = simple typo."""
    techniques = " ".join(candidate["techniques"])
    has_keyword = any(signal.startswith("Keyword: ") for signal in candidate["signals"])
    if has_keyword or MONITOR in techniques or "T7" in techniques or "T8" in techniques:
        return 3
    if "T6" in techniques:
        return 2
    return 1


def rank(candidates):
    """Most dangerous first, then the most similar, then alphabetical."""
    return sorted(candidates, key=lambda item: (-priority(item), -item["similarity"], item["domain"]))


def add_evidence(candidate, check, retrieved_at):
    """Turn the sources' answers into evidence and a status."""
    techniques = ", ".join(candidate["techniques"])
    candidate["evidence"] = [{"source": "PERMUTATION", "provider": "Omicron lookalike generator", "observedAt": None,
                              "retrievedAt": retrieved_at, "detail": f"Made by {techniques}."}]
    candidate["candidateStatus"] = "UNVERIFIED"
    candidate["existsBecause"] = []
    candidate["reportedBy"] = []
    if not check:
        return
    certificate = check["certificate"]
    if certificate:
        candidate["existsBecause"].append(f"TLS certificate in CT logs ({certificate['issuer']})")
        candidate["evidence"].append({"source": "CERT_TRANSPARENCY", "provider": certificate["provider"],
                                      "observedAt": certificate["issuedAt"], "retrievedAt": retrieved_at,
                                      "detail": f"Certificate issued by {certificate['issuer']}."})
    if check["resolves"]:
        candidate["existsBecause"].append("DNS record seen by a passive DNS source")
        candidate["evidence"].append({"source": "PASSIVE_DNS", "provider": "Passive DNS", "observedAt": None,
                                      "retrievedAt": retrieved_at, "detail": "The name has a DNS record (it resolves)."})
    if candidate["existsBecause"]:
        candidate["candidateStatus"] = "EXISTS"
    if check["reportedBy"]:
        candidate["candidateStatus"] = "REPORTED"
        candidate["reportedBy"] = check["reportedBy"]
        candidate["evidence"].append({"source": "THREAT_INTEL", "provider": ", ".join(check["reportedBy"]),
                                      "observedAt": None, "retrievedAt": retrieved_at,
                                      "detail": f"Reported by {len(check['reportedBy'])} threat feed(s)."})


def has_new_evidence(candidate, old_statuses):
    """True if the candidate has more evidence than in the previous scan (rule R9)."""
    if old_statuses is None:
        return False
    old = old_statuses.get(candidate["domain"], "UNVERIFIED")
    return EVIDENCE_ORDER[candidate["candidateStatus"]] > EVIDENCE_ORDER[old]
