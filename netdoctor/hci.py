"""Contrast utilities and documented WCAG AA text/background pairs."""
from __future__ import annotations


def _rgb(hex_color: str):
    value = hex_color.lstrip("#")
    if len(value) != 6:
        raise ValueError(f"Expected #RRGGBB, got {hex_color!r}")
    return [int(value[i:i+2], 16) / 255 for i in (0, 2, 4)]


def _linear(channel: float) -> float:
    return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    r, g, b = (_linear(x) for x in _rgb(hex_color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(foreground: str, background: str) -> float:
    a, b = sorted((relative_luminance(foreground), relative_luminance(background)), reverse=True)
    return (a + 0.05) / (b + 0.05)


# Pairs used for text in the standard GUI. Status fills are paired with text
# labels/symbols, so colour is not the only status signal.
CONTRAST_PAIRS = {
    "body on card": ("#1B2430", "#FFFDF8"),
    "muted on paper": ("#625B4F", "#F3EFE6"),
    "sidebar text": ("#E9E4D8", "#18212B"),
    "sidebar muted": ("#AAB5C2", "#18212B"),
    "primary button": ("#FFFFFF", "#963417"),
    "accent text": ("#963417", "#F3EFE6"),
    "success text": ("#1F653D", "#E1F0E6"),
    "warning text": ("#704500", "#FBEBC8"),
    "error text": ("#8E201B", "#F8DAD5"),
    "tree heading": ("#625B4F", "#EDE6D6"),
    "disabled control text": ("#625B4F", "#E9E3D5"),
    "link pulse idle text": ("#AAB5C2", "#10171F"),
    "sidebar notice": ("#AAB5C2", "#18212B"),
    "skipped diagnosis cue": ("#625B4F", "#F7F1E3"),
    "muted on card": ("#625B4F", "#FFFDF8"),
    "muted on map": ("#625B4F", "#F7F4EC"),
    "text on map": ("#1B2430", "#F7F4EC"),
    "success on card": ("#1F653D", "#FFFDF8"),
    "warning on card": ("#704500", "#FFFDF8"),
    "error on card": ("#8E201B", "#FFFDF8"),
    "warning row": ("#7A4B00", "#FDF0D5"),
    "error row": ("#8C1C13", "#FBE3E0"),
    "info chip": ("#4A4538", "#E8E3D6"),
    "white on success node": ("#FFFFFF", "#1F653D"),
    "white on warning node": ("#FFFFFF", "#704500"),
    "white on error node": ("#FFFFFF", "#8E201B"),
    "white on skipped marker": ("#FFFFFF", "#625B4F"),
    "white on router": ("#FFFFFF", "#243241"),
    "primary active button": ("#FFFFFF", "#76290F"),
    "ghost active button": ("#1B2430", "#EFE9DB"),
    "selected row": ("#1B2430", "#F6D9CF"),
    "idle pulse caption": ("#AAB5C2", "#10171F"),
    "busy pulse caption": ("#FF8A65", "#10171F"),
    "success pulse caption": ("#5EDC9A", "#10171F"),
    "warning pulse caption": ("#F2B84B", "#10171F"),
    "error pulse caption": ("#FF6B5E", "#10171F"),
}
