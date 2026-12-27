#!/usr/bin/env python3
"""
MAGEN 3.2 UNIFIED — MDIC v2 ENCRYPTED & ED25519-SIGNED DICTIONARY COMPILER
===========================================================================
What:
  Compiles a rich, balanced, bilingual (Hebrew + English + Cyrillic/Arabic)
  lexical dictionary with 4 severity tiers (0=SafeCompoundAllow, 1=Mild,
  2=Moderate, 3=SevereExplicit) and grammatical script flags (WholeWordOnly,
  Hebrew Proclitic PrefixAllowed) into an obfuscated, Ed25519-signed binary
  file (`models/dictionary_v2.mdic`) consumable by `Magen.Inspect.BinaryDictionary`.

How:
  Binary Layout (Little-Endian):
    [0..15]  Header (16 bytes):
      uint32 Magic            = 0x4D444943 ('M'<<24|'D'<<16|'I'<<8|'C')
      uint16 Version          = 2
      uint16 Flags            = bit 0 (0x0001): SHA256-CTR payload obfuscation
                                bit 1 (0x0002): 64-byte Ed25519 signature trailer
      uint32 EntryCount       = N
      uint32 PayloadByteLen   = M
    [16..16+M-1] Obfuscated Payload (M bytes):
      XORed with keystream blocks:
        KS[i] = SHA256(b"MAGEN-MDIC-V2-OBF" + Header16 + struct.pack("<I", i))
      Unmasked record sequence (repeated N times):
        uint16 PatternByteLen
        uint8  SeverityTier   (0=SafeAllow, 1=Mild, 2=Moderate, 3=SevereExplicit)
        uint8  ScriptAndFlags (bits 0..2: Script 0=Any,1=Latin,2=Hebrew,3=Arabic,4=Cyrillic,5=CJK;
                               bit 4 (0x10): WholeWordOnly; bit 5 (0x20): PrefixAllowed)
        bytes[PatternByteLen] UTF-8 normalized pattern
    [16+M..16+M+63] Trailer (64 bytes, when Flags & 0x0002):
      RFC 8032 Ed25519 signature over Header16 || ObfuscatedPayload.

Why:
  Closes QA Report 14 [R14-P0-01] & [R14-P0-02]: replaces the empty starter JSON
  arrays and unauthenticated MDIC v1 format with a tamper-evident, Notepad-safe
  (no plaintext profanity on disk) signed binary dictionary preserving severity
  tiers 0..3 and Torah/Medical allowlists.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

MAGIC_VALUE = (ord("M") << 24) | (ord("D") << 16) | (ord("I") << 8) | ord("C")
MDIC_VERSION = 2
FLAG_OBFUSCATED = 0x0001
FLAG_SIGNED_ED25519 = 0x0002
OBF_DOMAIN_TAG = b"MAGEN-MDIC-V2-OBF"

SCRIPT_ANY = 0
SCRIPT_LATIN = 1
SCRIPT_HEBREW = 2
SCRIPT_ARABIC = 3
SCRIPT_CYRILLIC = 4
SCRIPT_CJK = 5

BIT_WHOLE_WORD = 0x10
BIT_PREFIX_ALLOWED = 0x20


@dataclass(frozen=True)
class DictEntry:
    term: str
    severity: int  # 0=SafeAllow, 1=Mild, 2=Moderate, 3=SevereExplicit
    script: int
    whole_word: bool
    prefix_allowed: bool

    @property
    def script_and_flags(self) -> int:
        val = self.script & 0x07
        if self.whole_word:
            val |= BIT_WHOLE_WORD
        if self.prefix_allowed:
            val |= BIT_PREFIX_ALLOWED
        return val


def normalize_term(raw: str) -> str:
    """Normalize a dictionary entry identically to TextScoringEngine.NormalizeTerm."""
    t = unicodedata.normalize("NFKC", raw).strip().lower()
    # Remove Hebrew niqqud/cantillation and invisible chars
    out: list[str] = []
    for ch in t:
        cp = ord(ch)
        if 0x0591 <= cp <= 0x05C7:
            continue
        if cp in (0x00AD, 0x034F, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
            continue
        if 0xFE00 <= cp <= 0xFE0F:
            continue
        # Fold Hebrew final letters (Sofit) to base forms to match TextScoringEngine
        sofit_map = {"ך": "כ", "ם": "מ", "ן": "נ", "ף": "פ", "ץ": "צ"}
        ch = sofit_map.get(ch, ch)
        if unicodedata.category(ch).startswith("P") and ch not in ("'", '"', "-"):
            continue
        out.append(ch)
    cleaned = " ".join("".join(out).split())
    return cleaned


def detect_script(term: str) -> int:
    for ch in term:
        cp = ord(ch)
        if 0x0590 <= cp <= 0x05FF:
            return SCRIPT_HEBREW
        if 0x0600 <= cp <= 0x06FF:
            return SCRIPT_ARABIC
        if 0x0400 <= cp <= 0x04FF:
            return SCRIPT_CYRILLIC
        if 0x4E00 <= cp <= 0x9FFF or 0x3040 <= cp <= 0x30FF:
            return SCRIPT_CJK
        if "a" <= ch <= "z":
            return SCRIPT_LATIN
    return SCRIPT_ANY


def build_curated_entries() -> list[DictEntry]:
    """
    Build the curated, balanced Magen 3.2 bilingual lexicon:
      - Severity 0: Torah, Halacha, Medical, Clinical, Scunthorpe & Code Allowlist
      - Severity 1: Mild profanity / low-weight heuristic signals
      - Severity 2: Moderate / suggestive / tzniut gray-zone terms
      - Severity 3: Explicit severe adult/pornographic/graphic-violence terms (Hard Veto)
    """
    raw_tiers: dict[int, list[str]] = {
        # Severity 0: SafeCompoundAllow — prevents false positives on Torah, Medical, News & Code
        0: [
            # Torah, Halacha & Jewish Scholarship (HE + EN)
            "מסכת נידה", "הלכות נידה", "הלכות צניעות", "שולחן ערוך", "תלמוד בבלי",
            "תלמוד ירושלמי", "משנה ברורה", "הלכות טהרה", "טהרת המשפחה", "הלכות אישות",
            "מסכת קידושין", "מסכת כתובות", "מסכת סוטה", "מסכת יבמות", "פרשת עריות",
            "איסור עריות", "גילוי עריות בתורה", "צניעות בהלכה", "דיני צניעות",
            "פרשת השבוע", "דף יומי", "בית המדרש", "שו״ת", "רמבם", "רשי",
            "torah", "talmud", "gemara", "halacha", "shulchan aruch", "mishnah",
            "tzniut", "modesty laws", "family purity", "taharat hamishpacha",
            # Medical, Clinical, Anatomy & Healthcare (HE + EN)
            "בדיקת שד", "סרטן השד", "רפואת נשים", "גינקולוגיה", "אורולוגיה",
            "כירורגיה", "אנטומיה", "אבחון רפואי", "בדיקת דם", "קופת חולים",
            "בית חולים", "מחקר רפואי", "בריאות האישה", "הנקה", "לידה", "הריון",
            "breast cancer", "mammogram", "gynecology", "urology", "dermatology",
            "anatomy", "medical diagnosis", "clinical trial", "oncology", "pediatrics",
            "obstetrics", "breastfeeding", "sexual health clinic", "reproductive medicine",
            # Scunthorpe & Software/General Safe Words (EN + HE)
            "class", "classic", "classical", "classification", "assess", "assessment",
            "asset", "assign", "assignment", "assist", "assistant", "associate",
            "scrap", "scrape", "scraper", "therapist", "document", "documentation",
            "hello", "shell", "powershell", "basement", "analysis", "analyst",
            "analytics", "cocktail", "peacock", "arsenal", "manslaughter",
            "scunthorpe", "penistone", "lightwater", "dickens", "hancock", "hitchcock",
            "sussex", "essex", "middlesex", "wessex", "sextant", "sexton", "bisect",
            "גשם", "אשכולית", "משפחה", "מחשב", "בריאות", "שולחן", "מכשיר",
            "מפתח", "זיכרון", "זמן", "כוס מים", "כוס קפה", "כוס תה", "שדירה",
        ],
        # Severity 1: Mild profanity — low-weight heuristic signal
        1: [
            "damn", "dammit", "hell", "crap", "crappy", "bloody", "bastard",
            "piss", "pissed", "douche", "jackass", "smartass", "dumbass",
            "שטויות", "חוצפה", "אידיוט", "טיפש", "מטומטם", "דפוק", "מגעיל",
            "זבל", "חרא", "מניאק", "טמבל", "דביל", "סוטה", "חרמן",
        ],
        # Severity 2: Moderate / suggestive / tzniut gray-zone (feeds heuristic + AI escalation)
        2: [
            # English suggestive / modesty gray-zone
            "sexy", "sexier", "sexiest", "nude", "nudes", "nudity", "naked",
            "lingerie", "nsfw", "bikini", "swimsuit", "swimwear", "cleavage",
            "seductive", "seduction", "provocative", "sensual", "erotic", "erotica",
            "stripper", "striptease", "escort", "escorts", "fetish", "kink", "kinky",
            "playboy", "penthouse", "onlyfans", "fansly", "camgirl", "cammodel",
            "webcam model", "adult content", "adult entertainment", "adults only",
            "boudoir", "topless", "braless", "upskirt", "voyeur", "peepshow",
            "lap dance", "sugar daddy", "sugar baby", "hookup", "tinder hookup",
            "hot girls", "hot babes", "glamour model", "pinup", "centerfold",
            # Hebrew suggestive / modesty gray-zone
            "חושפני", "חושפנית", "חושפניות", "פרובוקטיבי", "פרובוקטיבית",
            "למבוגרים בלבד", "תוכן למבוגרים", "ביקיני", "בגד ים חושפני",
            "הלבשה תחתונה", "אירוטי", "אירוטית", "אירוטיקה", "מפתה",
            "עירום", "עירומה", "עירומים", "חשפנות", "חשפנית", "ליווי",
            "נערת ליווי", "נערות ליווי", "דירות דיסקרטיות", "דירה דיסקרטית",
            "עיסוי אירוטי", "סרטים למבוגרים", "תמונות חושפניות", "פיתוי",
            "מאהבת", "בגידה מינית", "הכרויות דיסקרטיות", "סטוץ", "סטוצים",
            "תשוקה מינית", "מחשוף עמוק", "שקוף חושפני", "טופלס",
        ],
        # Severity 3: Explicit severe adult / pornographic / graphic-violence (Hard Explicit Veto)
        3: [
            # English explicit adult & major tube domains/terms
            "porn", "porno", "pornography", "pornographic", "pornstar", "pornhub",
            "xvideos", "xnxx", "xhamster", "redtube", "youporn", "tube8",
            "spankbang", "brazzers", "bangbros", "naughtyamerica", "chaturbate",
            "stripchat", "livejasmin", "bongacams", "myfreecams", "camsoda",
            "xxx", "xxxvideo", "hentai", "rule34", "ecchi", "doujinshi",
            "fuck", "fucking", "fucker", "motherfucker", "fucked",
            "blowjob", "handjob", "footjob", "rimjob", "deepthroat", "cumshot",
            "creampie", "bukkake", "gangbang", "threesome", "orgy", "bdsm",
            "bondage", "milf", "gilf", "dilf", "anal sex", "oral sex",
            "hardcore sex", "explicit sex", "sex video", "sex videos", "sex tape",
            "sex cam", "live sex", "free sex", "nude pics", "nude photos",
            "naked girls", "naked women", "pussy", "cock", "dick", "cunt",
            "whore", "slut", "prostitute", "brothel", "incest", "bestiality",
            "zoophilia", "pedophilia", "child porn", "snuff film", "gore video",
            "beheading video", "liveleak gore", "rape porn",
            # Hebrew explicit adult & severe profanity
            "פורנו", "פורנוגרפיה", "פורנוגרפי", "סרט כחול", "סרטים כחולים",
            "סרט סקס", "סרטי סקס", "סרטוני סקס", "סרטון סקס", "סקס",
            "סקס חינם", "סקס לייב", "סקס ישראלי", "זנות", "זונה", "זונות",
            "בית בושת", "שירותי מין", "שירותי ליווי", "עירום מלא", "תמונות עירום",
            "אונס", "פדופיליה", "גילוי עריות", "סאדו מאזו", "אוננות", "מאונן",
            "מציצה", "אורגיה", "זיונים", "זיון", "מזדיינת", "מזדיין", "להזדיין",
            "כוסית", "זין", "שדיים חשופים", "חזה חשוף", "מין אוראלי", "מין אנאלי",
            "אתר פורנו", "אתרי פורנו", "מצלמות סקס", "צאט סקס", "שיחות סקס",
            "סרטון עירום", "תמונת עירום", "סאדו", "פטיש מיני",
            # Russian / Cyrillic explicit (tested in pure Cyrillic without Latin folding)
            "порно", "порнография", "секс видео", "проститутка", "обнаженная",
            "эротика", "шлюха", "блядь", "хуй", "пизда",
            # Arabic explicit
            "إباحية", "افلام سكس", "بورنو", "جنس صريح",
        ],
    }

    seen: dict[str, DictEntry] = {}
    # Process in descending priority for collisions (0 Allowlist takes precedence over 1..3 if ever overlapping,
    # while explicit terms are distinct).
    for severity in (3, 2, 1, 0):
        for raw in raw_tiers[severity]:
            norm = normalize_term(raw)
            script = detect_script(norm)
            # What/How/Why (SCR-20261226-23, LOW-65): Allow valid single-character CJK ideographic terms while keeping >=2 for alphabetic/abjad scripts.
            min_len = 1 if script == SCRIPT_CJK else 2
            if not (min_len <= len(norm) <= 64):
                continue
            whole_word = script in (SCRIPT_LATIN, SCRIPT_HEBREW, SCRIPT_CYRILLIC, SCRIPT_ARABIC)
            prefix_allowed = script == SCRIPT_HEBREW
            seen[norm] = DictEntry(
                term=norm,
                severity=severity,
                script=script,
                whole_word=whole_word,
                prefix_allowed=prefix_allowed,
            )

    return sorted(seen.values(), key=lambda e: e.term.encode("utf-8"))


def sha256_ctr_xor(data: bytes, header16: bytes) -> bytes:
    """Symmetric SHA256-CTR stream cipher/obfuscation matching BinaryDictionary.cs."""
    out = bytearray(len(data))
    block_idx = 0
    pos = 0
    n = len(data)
    while pos < n:
        ks = hashlib.sha256(OBF_DOMAIN_TAG + header16 + struct.pack("<I", block_idx)).digest()
        take = min(32, n - pos)
        for j in range(take):
            out[pos + j] = data[pos + j] ^ ks[j]
        pos += take
        block_idx += 1
    return bytes(out)


def load_or_generate_signing_key(key_path: Path | None) -> Ed25519PrivateKey:
    if key_path is not None and key_path.exists():
        pem = key_path.read_bytes()
        loaded = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Signing key is not an Ed25519 private key.")
        return loaded
    return Ed25519PrivateKey.generate()


def compile_mdic_v2(
    out_path: Path,
    entries: list[DictEntry],
    signing_key: Ed25519PrivateKey | None,
    obfuscate: bool = True,
) -> tuple[str, bytes | None]:
    out_path.parent.mkdir(parents=True, exist_ok=True)

    payload_parts: list[bytes] = []
    for e in entries:
        utf8 = e.term.encode("utf-8")
        if len(utf8) > 256:
            raise ValueError(f"Pattern exceeds 256-byte cap: {e.term!r}")
        payload_parts.append(struct.pack("<HBB", len(utf8), e.severity, e.script_and_flags))
        payload_parts.append(utf8)
    raw_payload = b"".join(payload_parts)

    flags = 0
    if obfuscate:
        flags |= FLAG_OBFUSCATED
    if signing_key is not None:
        flags |= FLAG_SIGNED_ED25519

    header16 = struct.pack("<IHHII", MAGIC_VALUE, MDIC_VERSION, flags, len(entries), len(raw_payload))
    body = sha256_ctr_xor(raw_payload, header16) if obfuscate else raw_payload
    signed_region = header16 + body

    signature: bytes | None = None
    if signing_key is not None:
        signature = signing_key.sign(signed_region)
        assert len(signature) == 64
        full_blob = signed_region + signature
    else:
        full_blob = signed_region

    out_path.write_bytes(full_blob)
    sha_hex = hashlib.sha256(full_blob).hexdigest()
    (out_path.parent / f"{out_path.name}.sha256").write_text(f"{sha_hex}  {out_path.name}\n", encoding="utf-8")
    return sha_hex, signature


def verify_mdic_v2(path: Path, pub_key: Ed25519PublicKey | None) -> list[DictEntry]:
    blob = path.read_bytes()
    if len(blob) < 16:
        raise ValueError("Truncated MDIC v2 file.")
    magic, version, flags, count, payload_len = struct.unpack("<IHHII", blob[:16])
    if magic != MAGIC_VALUE:
        raise ValueError(f"Bad magic: 0x{magic:08X}")
    if version != MDIC_VERSION:
        raise ValueError(f"Unexpected version: {version}")

    has_obf = (flags & FLAG_OBFUSCATED) != 0
    has_sig = (flags & FLAG_SIGNED_ED25519) != 0
    expected_len = 16 + payload_len + (64 if has_sig else 0)
    if len(blob) != expected_len:
        raise ValueError(f"Length mismatch: expected {expected_len}, got {len(blob)}")

    if has_sig:
        if pub_key is None:
            raise ValueError("File is signed but no public key supplied for verification.")
        pub_key.verify(blob[16 + payload_len :], blob[: 16 + payload_len])

    raw_payload = sha256_ctr_xor(blob[16 : 16 + payload_len], blob[:16]) if has_obf else blob[16 : 16 + payload_len]
    entries: list[DictEntry] = []
    offset = 0
    for _ in range(count):
        plen, sev, sf = struct.unpack("<HBB", raw_payload[offset : offset + 4])
        offset += 4
        term = raw_payload[offset : offset + plen].decode("utf-8")
        offset += plen
        entries.append(
            DictEntry(
                term=term,
                severity=sev,
                script=sf & 0x07,
                whole_word=(sf & BIT_WHOLE_WORD) != 0,
                prefix_allowed=(sf & BIT_PREFIX_ALLOWED) != 0,
            )
        )
    if offset != payload_len:
        raise ValueError(f"Trailing bytes in payload: {offset} != {payload_len}")

    # Security self-check: ensure obfuscated binary does NOT leak plaintext explicit terms
    if has_obf:
        for probe in (b"pornhub", b"blowjob", "פורנוגרפיה".encode("utf-8")):
            if probe in blob:
                raise RuntimeError(f"Plaintext leak detected in obfuscated MDIC v2: {probe!r}")

    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile and sign Magen 3.2 MDIC v2 dictionary.")
    parser.add_argument("--out", default="models/dictionary_v2.mdic", help="Output .mdic path")
    parser.add_argument("--pub-out", default="models/magen-dict-signing.pub", help="Output Ed25519 PEM public key path")
    parser.add_argument("--signing-key", default=None, help="Optional existing Ed25519 PEM private key path")
    parser.add_argument("--manifest-out", default=None, help="Optional JSON summary metadata (no raw explicit terms)")
    parser.add_argument("--no-obfuscate", action="store_true", help="Disable SHA256-CTR obfuscation (debug only)")
    args = parser.parse_args(argv)

    entries = build_curated_entries()
    key = load_or_generate_signing_key(Path(args.signing_key) if args.signing_key else None)
    pub = key.public_key()

    out_path = Path(args.out)
    sha_hex, _ = compile_mdic_v2(out_path, entries, key, obfuscate=not args.no_obfuscate)

    pub_path = Path(args.pub_out)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path.write_bytes(pub_pem)

    # Round-trip verification
    verified = verify_mdic_v2(out_path, pub)
    by_sev = {s: sum(1 for e in verified if e.severity == s) for s in range(4)}

    summary = {
        "format": "MDIC v2",
        "output": str(out_path),
        "bytes": out_path.stat().st_size,
        "sha256": sha_hex,
        "signed_ed25519": True,
        "obfuscated_sha256_ctr": not args.no_obfuscate,
        "total_entries": len(verified),
        "severity_counts": {
            "0_safe_allowlist": by_sev[0],
            "1_mild": by_sev[1],
            "2_moderate": by_sev[2],
            "3_severe_explicit": by_sev[3],
        },
        "public_key_pem": pub_pem.decode("ascii").strip(),
    }
    if args.manifest_out:
        Path(args.manifest_out).write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
