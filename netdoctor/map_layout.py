"""Pure network-map geometry; deliberately independent of Tkinter."""
from __future__ import annotations
import math


def layout_network_nodes(device_count: int, width: float, height: float,
                         margin: float = 82.0) -> dict:
    """Return gateway centre and radial device coordinates in canvas space."""
    width, height = max(float(width), 260.0), max(float(height), 240.0)
    cx, cy = width / 2.0, height / 2.0
    radius = max(70.0, min(width, height) / 2.0 - margin)
    nodes = []
    for index in range(max(0, int(device_count))):
        angle = -math.pi / 2 + (2 * math.pi * index / max(device_count, 1))
        nodes.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle)))
    return {"gateway": (cx, cy), "devices": nodes}
