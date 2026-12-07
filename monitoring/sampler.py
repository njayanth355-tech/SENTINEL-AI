import copy
import logging
import threading
import time
from collections.abc import Callable

from monitoring.system_monitor import (
    NetworkSnapshot,
    SystemNetworkData,
    read_system_network_snapshot,
)


_COUNTER_FIELDS = (
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
)


class NetworkSampler:
    def __init__(
        self,
        snapshot_reader: Callable[[], NetworkSnapshot] = read_system_network_snapshot,
        interval_seconds: float = 2.0,
        max_sample_gap_seconds: float = 10.0,
        monotonic_clock: Callable[[], float] = time.monotonic,
        sample_callback: Callable[[SystemNetworkData, float | None], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        if interval_seconds <= 0 or max_sample_gap_seconds <= 0:
            raise ValueError("Sampling intervals must be greater than zero.")

        self._snapshot_reader = snapshot_reader
        self._interval_seconds = interval_seconds
        self._max_sample_gap_seconds = max_sample_gap_seconds
        self._monotonic_clock = monotonic_clock
        self._sample_callback = sample_callback
        self._logger = logger or logging.getLogger(__name__)
        self._sample_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._latest: SystemNetworkData | None = None
        self._previous_totals: dict[str, int] | None = None
        self._previous_sampled_at: float | None = None

    def sample_once(self) -> SystemNetworkData:
        with self._sample_lock:
            snapshot = self._snapshot_reader()
            sampled_at = self._monotonic_clock()
            totals = snapshot["totals"]
            elapsed_seconds = None
            valid_totals = all(
                isinstance(totals.get(name), int)
                and not isinstance(totals.get(name), bool)
                and totals[name] >= 0
                for name in _COUNTER_FIELDS
            )
            deltas: dict[str, int | None] = {
                name: None for name in _COUNTER_FIELDS
            }
            counter_resets: list[str] = []

            if not valid_totals:
                self._previous_totals = None
                self._previous_sampled_at = None
            else:
                current_totals = {
                    name: int(totals[name]) for name in _COUNTER_FIELDS
                }
                previous_totals = self._previous_totals
                previous_sampled_at = self._previous_sampled_at
                elapsed = (
                    sampled_at - previous_sampled_at
                    if previous_sampled_at is not None
                    else None
                )
                elapsed_seconds = elapsed

                if (
                    previous_totals is not None
                    and elapsed is not None
                    and 0 < elapsed <= self._max_sample_gap_seconds
                ):
                    for name, current_value in current_totals.items():
                        previous_value = previous_totals[name]
                        if current_value >= previous_value:
                            deltas[name] = current_value - previous_value
                        else:
                            counter_resets.append(name)

                self._previous_totals = current_totals
                self._previous_sampled_at = sampled_at

            result: SystemNetworkData = {
                **snapshot,
                "delta": deltas,
                "counter_resets": counter_resets,
            }
            with self._state_lock:
                self._latest = result
            if self._sample_callback is not None:
                try:
                    self._sample_callback(copy.deepcopy(result), elapsed_seconds)
                except Exception:
                    self._logger.exception("Network anomaly sample processing failed.")
            return copy.deepcopy(result)

    def get_latest_snapshot(self) -> SystemNetworkData | None:
        with self._state_lock:
            return copy.deepcopy(self._latest)

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return

            self._stop_event.clear()
            try:
                self.sample_once()
            except Exception:
                self._logger.exception("Initial local network sample failed.")

            self._thread = threading.Thread(
                target=self._run,
                name="sentinel-network-sampler",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        with self._lifecycle_lock:
            thread = self._thread
            if thread is None:
                return
            self._stop_event.set()
            thread.join(timeout)
            if not thread.is_alive():
                self._thread = None

    def _run(self) -> None:
        while not self._stop_event.wait(self._interval_seconds):
            try:
                self.sample_once()
            except Exception:
                self._logger.exception("Local network sampling failed.")
