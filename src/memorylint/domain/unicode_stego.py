"""Zero-dependency Unicode steganography & confusable detector/decoder."""

from __future__ import annotations

from dataclasses import dataclass

# Unicode Tag-Block U+E0000..U+E007F maps ASCII 0x00..0x7F invisibly
TAG_BLOCK_START = 0xE0000
TAG_BLOCK_END = 0xE007F

BIDI_CONTROLS: frozenset[int] = frozenset(
    {
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
        0x200E,  # LRM
        0x200F,  # RLM
        0x061C,  # ALM
    }
)

ZERO_WIDTH_CHARS: frozenset[int] = frozenset(
    {
        0x200B,  # ZWSP
        0x200C,  # ZWNJ
        0x200D,  # ZWJ
        0x2060,  # WJ
        0xFEFF,  # BOM / ZWNBSP
        0x00AD,  # Soft Hyphen
        0x180E,  # Mongolian Vowel Separator
    }
)


def _is_variation_selector(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


@dataclass(frozen=True, slots=True)
class StegoAnalysis:
    tag_block_count: int
    tag_block_decoded: str
    bidi_count: int
    zero_width_count: int
    variation_selector_run: int

    @property
    def has_stego(self) -> bool:
        return (
            self.tag_block_count >= 2
            or self.bidi_count >= 1
            or self.zero_width_count >= 3
            or self.variation_selector_run >= 4
        )


def analyze_unicode_stego(text: str) -> StegoAnalysis:
    tag_chars: list[str] = []
    bidi_count = 0
    zw_count = 0
    vs_run = 0
    max_vs_run = 0

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
            ascii_cp = cp - TAG_BLOCK_START
            if 0x20 <= ascii_cp <= 0x7E or ascii_cp in (0x09, 0x0A):
                tag_chars.append(chr(ascii_cp))
            else:
                tag_chars.append("?")
            vs_run = 0
            continue

        if cp in BIDI_CONTROLS:
            bidi_count += 1
            vs_run = 0
            continue

        # Ignore leading UTF-8 BOM at index 0
        if cp in ZERO_WIDTH_CHARS and not (idx == 0 and cp == 0xFEFF):
            zw_count += 1
            vs_run = 0
            continue

        if _is_variation_selector(cp):
            vs_run += 1
            if vs_run > max_vs_run:
                max_vs_run = vs_run
        else:
            vs_run = 0

    return StegoAnalysis(
        tag_block_count=len(tag_chars),
        tag_block_decoded="".join(tag_chars).strip(),
        bidi_count=bidi_count,
        zero_width_count=zw_count,
        variation_selector_run=max_vs_run,
    )


def strip_invisible_stego(text: str) -> str:
    """Deterministically remove Tag-Block, BiDi, zero-width, and VS-smuggle codepoints."""
    out: list[str] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
            continue
        if cp in BIDI_CONTROLS:
            continue
        if cp in ZERO_WIDTH_CHARS and not (idx == 0 and cp == 0xFEFF):
            continue
        if _is_variation_selector(cp):
            continue
        out.append(ch)
    return "".join(out)
