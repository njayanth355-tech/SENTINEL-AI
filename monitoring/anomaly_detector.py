import math
import statistics
from collections import deque
from dataclasses import dataclass
from typing import Any

from monitoring.anomaly_config import AnomalyConfig, RATE_FIELDS
from monitoring.system_monitor import SystemNetworkData


_RATE_UNITS = {
    "bytes_sent": "bytes/s",
    "bytes_received": "bytes/s",
    "packets_sent": "packets/s",
    "packets_received": "packets/s",
}

_METRIC_TITLES = {
    "bytes_sent": "Unusually high outbound byte rate",
    "bytes_received": "Unusually high inbound byte rate",
    "packets_sent": "Unusually high outbound packet rate",
    "packets_received": "Unusually high inbound packet rate",
}


@dataclass(frozen=True)
class AnomalyTransition:
    kind: str
    anomaly_key: str
    rule_id: str
    metric: str
    severity: str
    title: str
    timestamp: str
    observed_rate: float
    baseline_median: float
    threshold: float
    evidence: dict[str, Any]


@dataclass
class _MetricState:
    rates: deque[float]
    high_streak: int = 0
    normal_streak: int = 0
    active: bool = False


class AnomalyDetector:
    STATE_VERSION = 1

    def __init__(self, config: AnomalyConfig | None = None) -> None:
        self.config = config or AnomalyConfig()
        self._states = {
            metric: _MetricState(
                rates=deque(maxlen=self.config.baseline_window_samples)
            )
            for metric in RATE_FIELDS
        }

    def process_sample(
        self,
        sample: SystemNetworkData,
        elapsed_seconds: float | None,
    ) -> list[AnomalyTransition]:
        if (
            elapsed_seconds is None
            or not math.isfinite(elapsed_seconds)
            or elapsed_seconds <= 0
            or elapsed_seconds > self.config.max_sample_gap_seconds
        ):
            self._reset_streaks()
            return []

        transitions = []
        resets = set(sample["counter_resets"])
        for metric in RATE_FIELDS:
            state = self._states[metric]
            delta = sample["delta"].get(metric)
            total = sample["totals"].get(metric)
            if (
                metric in resets
                or not self._valid_counter(delta)
                or not self._valid_counter(total)
            ):
                state.high_streak = 0
                state.normal_streak = 0
                continue

            rate = delta / elapsed_seconds
            if not math.isfinite(rate):
                state.high_streak = 0
                state.normal_streak = 0
                continue

            if len(state.rates) < self.config.warmup_samples:
                state.rates.append(rate)
                state.high_streak = 0
                state.normal_streak = 0
                continue

            median = statistics.median(state.rates)
            mad = statistics.median(abs(value - median) for value in state.rates)
            dispersion = 1.4826 * mad
            threshold = max(
                self.config.absolute_rate_floors[metric],
                median + self.config.mad_multiplier * dispersion,
            )
            timestamp = sample["timestamp"]

            if state.active:
                if rate <= threshold * self.config.clear_threshold_ratio:
                    state.normal_streak += 1
                    if state.normal_streak >= self.config.consecutive_normal_samples:
                        state.active = False
                        state.normal_streak = 0
                        state.high_streak = 0
                        state.rates.append(rate)
                        transitions.append(
                            self._make_transition(
                                "cleared", metric, rate, median, threshold, timestamp
                            )
                        )
                        continue
                else:
                    state.normal_streak = 0

                transitions.append(
                    self._make_transition(
                        "updated", metric, rate, median, threshold, timestamp
                    )
                )
                continue

            if rate > threshold:
                state.high_streak += 1
                if state.high_streak >= self.config.consecutive_breaches:
                    state.active = True
                    state.high_streak = 0
                    state.normal_streak = 0
                    transitions.append(
                        self._make_transition(
                            "opened", metric, rate, median, threshold, timestamp
                        )
                    )
                continue

            state.high_streak = 0
            state.rates.append(rate)

        return transitions

    def export_state(self) -> dict[str, Any]:
        return {
            "version": self.STATE_VERSION,
            "metrics": {
                metric: {
                    "rates": list(state.rates),
                    "active": state.active,
                    "high_streak": state.high_streak,
                    "normal_streak": state.normal_streak,
                }
                for metric, state in self._states.items()
            },
        }

    def restore_state(self, saved_state: dict[str, Any]) -> None:
        if saved_state.get("version") != self.STATE_VERSION:
            raise ValueError("Unsupported anomaly detector state version.")
        metrics = saved_state.get("metrics")
        if not isinstance(metrics, dict) or set(metrics) != set(RATE_FIELDS):
            raise ValueError("Anomaly detector state has invalid metric entries.")

        restored: dict[str, _MetricState] = {}
        for metric in RATE_FIELDS:
            saved_metric = metrics[metric]
            rates = saved_metric.get("rates")
            if not isinstance(rates, list) or not all(
                isinstance(rate, (int, float))
                and not isinstance(rate, bool)
                and math.isfinite(rate)
                and rate >= 0
                for rate in rates
            ):
                raise ValueError(f"Anomaly detector state for {metric} is invalid.")
            high_streak = saved_metric.get("high_streak", 0)
            normal_streak = saved_metric.get("normal_streak", 0)
            if (
                not isinstance(high_streak, int)
                or not isinstance(normal_streak, int)
                or high_streak < 0
                or normal_streak < 0
                or not isinstance(saved_metric.get("active"), bool)
            ):
                raise ValueError(f"Anomaly detector state for {metric} is invalid.")
            restored[metric] = _MetricState(
                rates=deque(
                    (float(rate) for rate in rates),
                    maxlen=self.config.baseline_window_samples,
                ),
                high_streak=high_streak,
                normal_streak=normal_streak,
                active=saved_metric["active"],
            )
        self._states = restored

    def _make_transition(
        self,
        kind: str,
        metric: str,
        rate: float,
        median: float,
        threshold: float,
        timestamp: str,
    ) -> AnomalyTransition:
        severity = (
            "High"
            if rate >= threshold * self.config.high_severity_multiple
            else "Medium"
        )
        return AnomalyTransition(
            kind=kind,
            anomaly_key=f"local-system:aggregate:{metric}",
            rule_id=f"local.network.{metric}.high_traffic",
            metric=metric,
            severity=severity,
            title=_METRIC_TITLES[metric],
            timestamp=timestamp,
            observed_rate=rate,
            baseline_median=median,
            threshold=threshold,
            evidence={
                "metric": metric,
                "observed_rate": round(rate, 3),
                "unit": _RATE_UNITS[metric],
                "baseline_median": round(median, 3),
                "threshold": round(threshold, 3),
                "sample_timestamp": timestamp,
            },
        )

    @staticmethod
    def _valid_counter(value: Any) -> bool:
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0
        )

    def _reset_streaks(self) -> None:
        for state in self._states.values():
            state.high_streak = 0
            state.normal_streak = 0
