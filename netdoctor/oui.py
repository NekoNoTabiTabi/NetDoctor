"""Vendor lookup: map MAC-address prefixes (OUI) to vendor names.

The table is intentionally small - it holds widely used prefixes so the
feature works offline with no extra files. It is NOT the full IEEE registry;
unknown prefixes return "Unknown". Extend ``OUI_TABLE`` or load the IEEE
list if complete coverage is needed.
"""

from __future__ import annotations

from typing import Optional

OUI_TABLE = {
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "Oracle VirtualBox", "00:15:5D": "Microsoft Hyper-V",
    "52:54:00": "QEMU/KVM", "00:16:3E": "Xen",
    "B8:27:EB": "Raspberry Pi Foundation", "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading", "28:CD:C1": "Raspberry Pi Trading",
    "00:00:0C": "Cisco Systems", "00:03:93": "Apple", "00:0A:95": "Apple",
}


PRIVATE_LABEL = "Private/randomized address"


def _first_octet(mac: Optional[str]) -> Optional[int]:
    if not mac:
        return None
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        return int(parts[0], 16)
    except ValueError:
        return None


def is_randomized_mac(mac: Optional[str]) -> bool:
    """True if ``mac`` has the "locally administered" bit set.

    Phones and laptops use such random, per-network (sometimes rotating) MACs
    on Wi-Fi, so no vendor can be derived from the prefix. Virtual NICs from
    the table above (e.g. QEMU's 52:54:00) also set the bit, so a known prefix
    is looked up first by ``lookup_vendor``.
    """
    octet = _first_octet(mac)
    return octet is not None and bool(octet & 0x02)


def lookup_vendor(mac: Optional[str]) -> str:
    """Return the vendor for ``mac``, or a descriptive fallback."""
    octet = _first_octet(mac)
    if octet is None:
        return "Unknown"
    parts = mac.replace("-", ":").upper().split(":")
    prefix = ":".join(p.zfill(2) for p in parts[:3])
    if prefix in OUI_TABLE:
        return OUI_TABLE[prefix]
    return PRIVATE_LABEL if octet & 0x02 else "Unknown"
