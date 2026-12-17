"""UTC ordering for telemetry without losing nanosecond precision."""

from datetime import datetime, timezone


def parse_timestamp(value):
    """Convert an RFC 3339 UTC timestamp to integer nanoseconds since the epoch.

    Normalized captures can carry nanosecond precision (e.g. ``17:02:49.852317508Z``), which
    ``datetime`` would truncate to microseconds. Working in integer
    nanoseconds keeps ordering and window boundaries exact.
    """
    if not value.endswith("Z"):
        raise ValueError(f"timestamp must be UTC and end with 'Z': {value!r}")
    seconds_part, _, fraction = value[:-1].partition(".")
    if fraction and not fraction.isdigit():
        raise ValueError(f"invalid fractional seconds: {value!r}")
    if len(fraction) > 9:
        raise ValueError(f"more than nanosecond precision: {value!r}")
    moment = datetime.strptime(seconds_part, "%Y-%m-%dT%H:%M:%S")
    whole_seconds = int(moment.replace(tzinfo=timezone.utc).timestamp())
    # Right-pad the fraction to 9 digits so ".5" means 500 000 000 ns.
    return whole_seconds * 1_000_000_000 + int(fraction.ljust(9, "0") or 0)

