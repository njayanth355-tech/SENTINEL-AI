"""Collect local network-interface counters without inspecting packet contents."""

from datetime import datetime, timezone
from threading import Lock
from typing import Any, TypedDict

import psutil


_COUNTER_FIELDS = {
    "bytes_sent": "bytes_sent",
    "bytes_received": "bytes_recv",
    "packets_sent": "packets_sent",
    "packets_received": "packets_recv",
}
_previous_totals: dict[str, int] | None = None
_monitor_lock = Lock()


class NetworkSnapshot(TypedDict):
    timestamp: str
    interfaces: list[str]
    totals: dict[str, int | None]
    errors: list[str]


class SystemNetworkData(NetworkSnapshot):
    delta: dict[str, int | None]
    counter_resets: list[str]


def _read_totals(counters: Any) -> dict[str, int]:
    return {
        name: int(getattr(counters, psutil_name))
        for name, psutil_name in _COUNTER_FIELDS.items()
    }


def _sum_interface_totals(counters_by_interface: dict[str, Any]) -> dict[str, int]:
    totals = {name: 0 for name in _COUNTER_FIELDS}
    for counters in counters_by_interface.values():
        if counters is None:
            continue
        values = _read_totals(counters)
        for name, value in values.items():
            totals[name] += value
    return totals


def read_system_network_snapshot() -> NetworkSnapshot:
    """Read local counters and interface names without maintaining delta state."""
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    errors: list[str] = []
    interfaces: list[str] = []

    aggregate_counters = None
    interface_counters: dict[str, Any] = {}

    try:
        aggregate_counters = psutil.net_io_counters(pernic=False)
    except (psutil.Error, OSError, NotImplementedError) as exc:
        errors.append(f"Aggregate network counters unavailable ({type(exc).__name__}).")

    try:
        available_counters = psutil.net_io_counters(pernic=True)
        if available_counters is not None:
            interface_counters = dict(available_counters)
            interfaces = sorted(str(name) for name in interface_counters)
        else:
            errors.append("Per-interface network counters are unavailable.")
    except (psutil.Error, OSError, NotImplementedError) as exc:
        errors.append(f"Per-interface network counters unavailable ({type(exc).__name__}).")

    totals: dict[str, int] | None = None
    if aggregate_counters is not None:
        try:
            totals = _read_totals(aggregate_counters)
        except (AttributeError, TypeError, ValueError) as exc:
            errors.append(f"Aggregate counters could not be read ({type(exc).__name__}).")

    if totals is None and interface_counters:
        try:
            totals = _sum_interface_totals(interface_counters)
            errors.append("Totals are summed from available per-interface counters.")
        except (AttributeError, TypeError, ValueError) as exc:
            errors.append(f"Per-interface counters could not be read ({type(exc).__name__}).")

    if not interfaces:
        errors.append("No network interfaces are available.")

    result_totals: dict[str, int | None] = (
        totals
        if totals is not None
        else {name: None for name in _COUNTER_FIELDS}
    )
    return {
        "timestamp": timestamp,
        "interfaces": interfaces,
        "totals": result_totals,
        "errors": errors,
    }


def collect_system_network_data() -> SystemNetworkData:
    """Return local network totals and deltas from the previous valid reading."""
    global _previous_totals

    with _monitor_lock:
        snapshot = read_system_network_snapshot()
        totals = snapshot["totals"]
        counter_resets: list[str] = []
        deltas: dict[str, int | None] = {name: None for name in _COUNTER_FIELDS}

        if any(value is None for value in totals.values()):
            _previous_totals = None
        else:
            current_totals = {name: int(value) for name, value in totals.items()}
            if _previous_totals is not None:
                for name, current_value in current_totals.items():
                    previous_value = _previous_totals[name]
                    if current_value >= previous_value:
                        deltas[name] = current_value - previous_value
                    else:
                        counter_resets.append(name)
            _previous_totals = current_totals

        return {
            **snapshot,
            "delta": deltas,
            "counter_resets": counter_resets,
        }
