"""Checks on the location attached to a bundle (GeoJSON Point or Polygon, WGS84)."""

from __future__ import annotations

import math

EARTH_RADIUS_M = 6_371_008.8
# Plots larger than this should carry an outline (a polygon), not just a single point.
POLYGON_THRESHOLD_HA = 4.0


def _check_position(pos, where: str) -> list[str]:
    if not isinstance(pos, (list, tuple)) or len(pos) < 2:
        return [f"{where}: a position needs [longitude, latitude]"]
    lon, lat = pos[0], pos[1]
    if not all(isinstance(v, (int, float)) for v in (lon, lat)):
        return [f"{where}: longitude and latitude must be numbers"]
    errors = []
    if not -180 <= lon <= 180:
        errors.append(f"{where}: longitude {lon} is out of range")
    if not -90 <= lat <= 90:
        errors.append(f"{where}: latitude {lat} is out of range")
    return errors


def polygon_area_ha(ring: list) -> float:
    """Area of a closed lon/lat ring in hectares (spherical approximation, good to well under 1% at farm scale)."""
    total = 0.0
    for (lon1, lat1), (lon2, lat2) in zip(ring, ring[1:]):
        total += math.radians(lon2 - lon1) * (
            2 + math.sin(math.radians(lat1)) + math.sin(math.radians(lat2))
        )
    return abs(total * EARTH_RADIUS_M**2 / 2) / 10_000


def check_location(geometry: dict | None, declared_area_ha: float | None = None) -> tuple[list[str], list[str]]:
    """Return (errors, warnings) for a GeoJSON geometry."""
    errors: list[str] = []
    warnings: list[str] = []
    if geometry is None:
        return errors, ["no location attached"]
    gtype = geometry.get("type")
    coords = geometry.get("coordinates")

    if gtype == "Point":
        errors += _check_position(coords, "location")
        if declared_area_ha is not None and declared_area_ha > POLYGON_THRESHOLD_HA:
            warnings.append(
                f"plot is declared as {declared_area_ha:g} ha but only a point is given; "
                f"a plot over {POLYGON_THRESHOLD_HA:g} ha needs a polygon outline"
            )
        return errors, warnings

    if gtype == "Polygon":
        if not isinstance(coords, list) or not coords:
            return ["location: a Polygon needs at least one ring"], warnings
        outer = coords[0]
        if not isinstance(outer, list) or len(outer) < 4:
            return ["location: the outer ring needs at least 4 positions (first and last the same)"], warnings
        for i, pos in enumerate(outer):
            errors += _check_position(pos, f"location ring position {i}")
        if errors:
            return errors, warnings
        if list(outer[0][:2]) != list(outer[-1][:2]):
            errors.append("location: the outer ring is not closed (first and last positions differ)")
            return errors, warnings
        area = polygon_area_ha([p[:2] for p in outer])
        if area == 0:
            errors.append("location: the polygon has no area")
        elif declared_area_ha is not None and abs(area - declared_area_ha) > max(0.5, 0.1 * declared_area_ha):
            warnings.append(
                f"declared area {declared_area_ha:g} ha differs from the polygon's {area:.2f} ha"
            )
        return errors, warnings

    return [f"location: type {gtype!r} is not supported (use Point or Polygon)"], warnings
