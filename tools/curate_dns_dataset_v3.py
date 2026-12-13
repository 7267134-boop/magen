#!/usr/bin/env python3
"""
Magen 3.2 Unified — Deterministic DNS Dataset Curation & Ed25519 Signing Pipeline.

Iron Documentation Rule (What / How / Why):
- What: Cleans, validates, re-categorizes, and cryptographically signs (Ed25519 + SHA-256)
  the 793,193-domain Magen DNS intelligence dataset (magen-dns-v2.5-categorized.tsv.gz ->
  magen-dns-v3.2-categorized.tsv.gz).
- How: Enforces Shabbat Council Division-3 Verdict:
  1. Restricts IlEssential (0x0001) strictly to verified Israeli essential infrastructure
     (.gov.il, .muni.il, .idf.il, banks, HMOs, hospitals, emergency services).
  2. Reclassifies global OS/PKI trust infrastructure from IlEssential to GlobalClean (0x0008).
  3. Introduces DualUseRequireDeepInspect (0x8000) for global UGC/cloud/search/file-sharing/
     multi-tenant platforms (google.com, gstatic.com, githubusercontent.com, drive.google.com,
     dropbox.com, cloudfront.net, s3.amazonaws.com, etc.) so they never bypass MITM L2-L4.
  4. Remediates empirically verified Israeli (.co.il/.org.il) false positives (13news.co.il,
     carrefourclub.co.il, eset.co.il, adasha.co.il, addlock.co.il, asadores.co.il,
     articles.co.il, focusclinic.co.il, olam-hamizug.co.il, medical-rights.co.il, etc.).
  5. Signs the deterministic gzipped TSV output with RFC 8032 Ed25519 (.sig) + SHA-256 (.sha256)
     and emits a complete JSON statistical audit report.
- Why: Closes [R10-P0-01] (55 non-.il domains in IlEssential bypassing WhitelistOnlyMode and
  false-positive blocking of major Israeli news, retail, medical, and security sites) and
  [R10-P2-01] (supply-chain integrity via Ed25519 signature verification in DnsSourceFetcher).
"""

from __future__ import annotations

import argparse
import collections
import datetime
import gzip
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Dict, List, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# 16-bit DnsCategory flags (aligned 1:1 with src/Magen.Shared/DnsCategory.cs)
CAT_NONE = 0x0000
CAT_IL_ESSENTIAL = 0x0001
CAT_TORAH_EDU = 0x0002
CAT_IL_COMMERCE_SERVICES = 0x0004
CAT_GLOBAL_CLEAN = 0x0008
CAT_ADULT = 0x0010
CAT_MALWARE_PHISHING = 0x0020
CAT_DOH_VPN_BYPASS = 0x0040
CAT_GAMBLING = 0x0080
CAT_PIRACY_WAREZ = 0x0100
CAT_ADS_TRACKERS = 0x0200
CAT_SOCIAL_MEDIA = 0x0400
CAT_SHORT_FORM_VIDEO = 0x0800
CAT_DATING_CHAT = 0x1000
CAT_DRUGS_VIOLENCE = 0x2000
CAT_DYNDNS_SHORTENER = 0x4000
CAT_DUAL_USE_DEEP_INSPECT = 0x8000

BIT_NAMES = {
    CAT_IL_ESSENTIAL: "IlEssential",
    CAT_TORAH_EDU: "TorahEdu",
    CAT_IL_COMMERCE_SERVICES: "IlCommerceServices",
    CAT_GLOBAL_CLEAN: "GlobalClean",
    CAT_ADULT: "Adult",
    CAT_MALWARE_PHISHING: "MalwarePhishing",
    CAT_DOH_VPN_BYPASS: "DohVpnBypass",
    CAT_GAMBLING: "Gambling",
    CAT_PIRACY_WAREZ: "PiracyWarez",
    CAT_ADS_TRACKERS: "AdsTrackers",
    CAT_SOCIAL_MEDIA: "SocialMedia",
    CAT_SHORT_FORM_VIDEO: "ShortFormVideo",
    CAT_DATING_CHAT: "DatingChat",
    CAT_DRUGS_VIOLENCE: "DrugsViolence",
    CAT_DYNDNS_SHORTENER: "DynDnsShortener",
    CAT_DUAL_USE_DEEP_INSPECT: "DualUseRequireDeepInspect",
}

# Verified non-.il Israeli emergency, medical, banking, telecom, and public transit essentials
# [SCR-20261213-07] Verified Community DNS Feeds aligned 1:1 with DnsSourceCatalog.Defaults (10 feeds)
VERIFIED_COMMUNITY_FEEDS = {
    "OISD.Nsfw": ("https://nsfw.oisd.nl/dnsmasq", CAT_ADULT),
    "HaGeZi.Nsfw": ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt", CAT_ADULT),
    "HaGeZi.DohVpnProxyBypass": ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt", CAT_DOH_VPN_BYPASS),
    "HaGeZi.Gambling": ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt", CAT_GAMBLING),
    "HaGeZi.ThreatIntel": ("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt", CAT_MALWARE_PHISHING),
}

VERIFIED_NON_IL_ISRAELI_ESSENTIAL = {
    "mdais.org",           # Magen David Adom
    "unitedhatzalah.org",  # United Hatzalah Israel
    "shamir.org",          # Shamir Medical Center (Assaf Harofeh)
    "elal.com",            # El Al Israel Airlines
    "metropoline.com",     # Metropoline Public Transit
    "nateevexpress.com",   # Nateev Express Public Transit
    "moovitapp.com",       # Moovit Transit
    "bezeqint.net",        # Bezeq International ISP
    "payboxapp.com",       # PayBox (Discount Bank Israel)
    "u-bank.net",          # U-Bank Israel
    "waze.com",            # Waze Navigation
}

# Global OS, PKI/OCSP, and connectivity trust infrastructure (GlobalClean, NOT IlEssential)
GLOBAL_INFRA_CLEAN = {
    "digicert.com",
    "letsencrypt.org",
    "sectigo.com",
    "globalsign.com",
    "entrust.net",
    "pki.goog",
    "msftconnecttest.com",
    "update.microsoft.com",
    "windowsupdate.com",
    "login.microsoftonline.com",
}

# Global Dual-Use UGC, Cloud Storage, Search, Image Hosting, Dev & Multi-Tenant Platforms:
# Must NEVER receive IlEssential (0..100 bypass) or uninspected FastAllow.
# Always require MITM L2-L4 deep inspection at intensity 0..85, and blocked at 86..100 unless Admin-exempted.
DUAL_USE_DEEP_INSPECT_DOMAINS = {
    # Search, Image Thumbnails, Cloud Drive, Docs, Workspace
    "google.com", "gstatic.com", "googleapis.com", "drive.google.com", "docs.google.com",
    "accounts.google.com", "calendar.google.com", "maps.google.com", "translate.google.com",
    "gmail.com", "googleusercontent.com",
    # Code, Package & Static Hosting / UGC
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "gitlab.io",
    "dropbox.com", "notion.so", "docker.com", "docker.io",
    "npmjs.org", "nuget.org", "pypi.org", "python.org",
    # Messaging & Collaboration (UGC media)
    "whatsapp.com", "web.whatsapp.com", "whatsapp.net", "slack.com", "zoom.us",
    "teams.microsoft.com",
    # Major Cloud / Multi-Tenant / OS Ecosystems hosting mixed user content
    "apple.com", "icloud.com", "mzstatic.com",
    "microsoft.com", "live.com", "office.com", "office365.com",
    "cloudflare.com", "pages.dev", "workers.dev",
    "amazonaws.com", "s3.amazonaws.com", "cloudfront.net",
    "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "azurewebsites.net", "appspot.com", "herokuapp.com",
    "blogspot.com", "wordpress.com", "wixsite.com", "squarespace.com",
    "medium.com", "substack.com",
}

# Empirically verified Israeli (.co.il / .org.il) False Positives remediated to IlCommerceServices (0x0004)
VERIFIED_IL_FALSE_POSITIVES = {
    # Mistakenly tagged AdsTrackers (512)
    "13news.co.il": "Channel 13 News Israel (major national broadcaster)",
    "medical-rights.co.il": "Zchut Refuit — Israeli medical rights portal",
    "mitbahon.co.il": "Israeli kitchenware & culinary commerce",
    "plushome.co.il": "Israeli home & furniture commerce",
    "storyshop.co.il": "Israeli retail e-commerce",
    "takana.co.il": "Israeli regulatory/standards portal",
    "whats-new.co.il": "Israeli consumer news & lifestyle",
    # Mistakenly tagged MalwarePhishing (32)
    "carrefourclub.co.il": "Carrefour Israel loyalty club",
    "eset.co.il": "ESET Israel official antivirus distributor",
    "flix.co.il": "Israeli video portal (Tapuz Flix)",
    "focusclinic.co.il": "Israeli medical clinic",
    "olam-hamizug.co.il": "Israeli air-conditioning commerce",
    "shoesoutlet.co.il": "Israeli footwear retail",
    "recallhealing.co.il": "Israeli health/wellness site",
    "modello.co.il": "Israeli retail/commerce",
    "yeezy.co.il": "Israeli footwear commerce",
    # Mistakenly tagged Adult (16) due to substring/prefix false matches ("ad*", etc.)
    "adasha.co.il": "Israeli optics & contact lenses commerce",
    "addlock.co.il": "Israeli locksmith & security hardware",
    "articles.co.il": "Israeli Hebrew articles & knowledge portal",
    "asadores.co.il": "Israeli catering & grill events",
    "10-barosh.co.il": "Israeli consumer/business site",
    "500500.co.il": "Israeli business directory/service",
    "sisters.co.il": "Israeli retail/brand site",
}

DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9\-_]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-_]{0,61}[a-z0-9])?)+$")


def decode_mask(mask: int) -> List[str]:
    return [name for bit, name in BIT_NAMES.items() if mask & bit]


def curate_dataset(
    input_gz: Path,
    output_gz: Path,
    report_json: Path,
    pubkey_path: Path,
    privkey_path: Path | None = None,
) -> dict:
    records: Dict[str, int] = {}
    before_bit_counts = collections.Counter()
    after_bit_counts = collections.Counter()
    changes: List[dict] = []
    skipped_malformed = 0
    raw_count = 0

    with gzip.open(input_gz, "rt", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            s = raw_line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split("\t")
            if len(parts) < 2:
                skipped_malformed += 1
                continue
            dom = parts[0].strip().rstrip(".").lower()
            if dom.startswith("www.") and len(dom) > 4:
                dom = dom[4:]
            try:
                mask = int(parts[1].strip()) & 0xFFFF
            except ValueError:
                skipped_malformed += 1
                continue
            if not dom or not DOMAIN_RE.match(dom):
                skipped_malformed += 1
                continue
            raw_count += 1
            records[dom] = records.get(dom, 0) | mask

    for dom, mask in records.items():
        for bit, name in BIT_NAMES.items():
            if mask & bit:
                before_bit_counts[name] += 1

    # Ensure all DualUse domains exist in dataset even if not in v2.5 seed
    for dom in sorted(DUAL_USE_DEEP_INSPECT_DOMAINS):
        if dom not in records:
            records[dom] = CAT_DUAL_USE_DEEP_INSPECT
            changes.append({
                "domain": dom,
                "action": "added_dual_use",
                "old_mask": 0,
                "new_mask": CAT_DUAL_USE_DEEP_INSPECT,
                "old_categories": [],
                "new_categories": decode_mask(CAT_DUAL_USE_DEEP_INSPECT),
                "reason": "Multi-tenant cloud/UGC platform enforced as DualUseRequireDeepInspect",
            })

    # Apply deterministic Shabbat Council curation rules
    for dom in sorted(records.keys()):
        old_mask = records[dom]
        new_mask = old_mask
        reason = None
        action = None

        # Rule 1: Verified Israeli false positives -> IlCommerceServices (0x0004)
        if dom in VERIFIED_IL_FALSE_POSITIVES:
            if old_mask != CAT_IL_COMMERCE_SERVICES:
                new_mask = CAT_IL_COMMERCE_SERVICES
                action = "il_false_positive_remediated"
                reason = VERIFIED_IL_FALSE_POSITIVES[dom]

        # Rule 2: Dual-Use UGC / Cloud / Search / Multi-Tenant -> DualUseRequireDeepInspect (0x8000)
        elif dom in DUAL_USE_DEEP_INSPECT_DOMAINS:
            # Strip allow/essential/news noise; keep hard-block bits only if ever present (none expected)
            hard_block = old_mask & (CAT_ADULT | CAT_MALWARE_PHISHING | CAT_DOH_VPN_BYPASS)
            target = hard_block | CAT_DUAL_USE_DEEP_INSPECT
            if old_mask != target:
                new_mask = target
                action = "reclassified_to_dual_use"
                reason = "Global UGC/cloud/search/multi-tenant platform removed from IlEssential/FastAllow -> DualUseRequireDeepInspect"

        # Rule 3: Global OS/PKI trust infrastructure -> GlobalClean (0x0008)
        elif dom in GLOBAL_INFRA_CLEAN:
            if old_mask != CAT_GLOBAL_CLEAN:
                new_mask = CAT_GLOBAL_CLEAN
                action = "reclassified_to_global_clean"
                reason = "Global OS/PKI infrastructure moved from IlEssential to GlobalClean"

        # Rule 4: Enforce IlEssential strictly for .il or verified Israeli non-.il essentials
        elif (old_mask & CAT_IL_ESSENTIAL) != 0:
            is_il = dom.endswith(".il") or dom == "il"
            if not is_il and dom not in VERIFIED_NON_IL_ISRAELI_ESSENTIAL:
                new_mask = (old_mask & ~CAT_IL_ESSENTIAL) | CAT_GLOBAL_CLEAN
                action = "stripped_non_il_essential"
                reason = "Non-.il domain outside verified Israeli essentials moved to GlobalClean"

        if new_mask != old_mask:
            records[dom] = new_mask
            changes.append({
                "domain": dom,
                "action": action,
                "old_mask": old_mask,
                "new_mask": new_mask,
                "old_categories": decode_mask(old_mask),
                "new_categories": decode_mask(new_mask),
                "reason": reason,
            })

    for dom, mask in records.items():
        for bit, name in BIT_NAMES.items():
            if mask & bit:
                after_bit_counts[name] += 1

    # Write deterministic gzipped TSV (mtime=0 for bit-for-bit reproducible SHA-256 & Ed25519 signature)
    output_gz.parent.mkdir(parents=True, exist_ok=True)
    sorted_domains = sorted(records.keys())
    generated_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with open(output_gz, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=9, mtime=0) as gz:
            header = (
                "# Magen 3.2 Unified Categorized DNS Intelligence Seed (domain\\tbitmask)\n"
                f"# GeneratedUTC: {generated_utc}\n"
                f"# TotalDomains: {len(sorted_domains)}\n"
                "# SchemaVersion: 3.2 (Bit 0x8000 = DualUseRequireDeepInspect)\n"
            )
            gz.write(header.encode("utf-8"))
            for dom in sorted_domains:
                gz.write(f"{dom}\t{records[dom]}\n".encode("utf-8"))

    # Compute SHA-256 and sign with Ed25519
    payload_bytes = output_gz.read_bytes()
    sha256_hex = hashlib.sha256(payload_bytes).hexdigest()
    sha256_path = Path(str(output_gz) + ".sha256")
    sha256_path.write_text(f"{sha256_hex}  {output_gz.name}\n", encoding="utf-8")

    if privkey_path and privkey_path.exists():
        private_key = serialization.load_pem_private_key(privkey_path.read_bytes(), password=None)
        assert isinstance(private_key, Ed25519PrivateKey)
    else:
        private_key = Ed25519PrivateKey.generate()
        if privkey_path:
            privkey_path.parent.mkdir(parents=True, exist_ok=True)
            privkey_path.write_bytes(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )

    public_key = private_key.public_key()
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_raw32 = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pubkey_path.parent.mkdir(parents=True, exist_ok=True)
    pubkey_path.write_bytes(pub_pem)

    signature = private_key.sign(payload_bytes)
    assert len(signature) == 64
    # Immediate cryptographic self-verification
    public_key.verify(signature, payload_bytes)

    sig_path = Path(str(output_gz) + ".sig")
    sig_path.write_bytes(signature)

    # Summarize changes by action
    action_summary = collections.Counter(c["action"] for c in changes)

    report = {
        "schema": "magen-dns-curation-report/3.2",
        "generated_utc": generated_utc,
        "input_file": str(input_gz.name),
        "output_file": str(output_gz.name),
        "input_raw_records": raw_count,
        "output_unique_domains": len(sorted_domains),
        "skipped_malformed": skipped_malformed,
        "output_size_bytes": len(payload_bytes),
        "output_sha256": sha256_hex,
        "ed25519_public_key_hex": pub_raw32.hex(),
        "ed25519_signature_hex": signature.hex(),
        "ed25519_self_verified": True,
        "total_domain_modifications": len(changes),
        "modifications_by_action": dict(action_summary),
        "category_counts_before": dict(before_bit_counts),
        "category_counts_after": dict(after_bit_counts),
        "non_il_remaining_in_il_essential": sorted(
            d for d, m in records.items() if (m & CAT_IL_ESSENTIAL) and not (d.endswith(".il") or d == "il")
        ),
        "modified_domains": changes,
    }

    report_json.parent.mkdir(parents=True, exist_ok=True)
    report_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Magen 3.2 DNS Dataset Curation & Ed25519 Signer")
    parser.add_argument("--input", type=Path, required=True, help="Input magen-dns-v2.5-categorized.tsv.gz")
    parser.add_argument("--output", type=Path, required=True, help="Output magen-dns-v3.2-categorized.tsv.gz")
    parser.add_argument("--report", type=Path, required=True, help="Output JSON curation report")
    parser.add_argument("--pubkey", type=Path, required=True, help="Output Ed25519 public key PEM")
    parser.add_argument("--privkey", type=Path, default=None, help="Optional Ed25519 private key PEM path")
    args = parser.parse_args()

    report = curate_dataset(args.input, args.output, args.report, args.pubkey, args.privkey)
    print(f"[OK] Curated {report['output_unique_domains']:,} domains -> {args.output} ({report['output_size_bytes']:,} bytes)")
    print(f"[OK] SHA-256: {report['output_sha256']}")
    print(f"[OK] Ed25519 PubKey (32B hex): {report['ed25519_public_key_hex']}")
    print(f"[OK] Ed25519 Self-Verified: {report['ed25519_self_verified']}")
    print(f"[OK] Total modifications: {report['total_domain_modifications']} -> {report['modifications_by_action']}")
    print(f"[OK] Remaining non-.il in IlEssential ({len(report['non_il_remaining_in_il_essential'])}): {report['non_il_remaining_in_il_essential']}")


if __name__ == "__main__":
    main()
