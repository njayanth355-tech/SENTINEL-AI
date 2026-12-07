import math
import os
from dataclasses import dataclass, field
from typing import Mapping


RATE_FIELDS = (
    "bytes_sent",
    "bytes_received",
    "packets_sent",
    "packets_received",
)

DEFAULT_RATE_FLOORS = {
    "bytes_sent": 5 * 1024 * 1024,
    "bytes_received": 5 * 1024 * 1024,
    "packets_sent": 2500.0,
    "packets_received": 2500.0,
}


@dataclass(frozen=True)
class AnomalyConfig:
    warmup_samples: int = 30
    baseline_window_samples: int = 300
    mad_multiplier: float = 6.0
    consecutive_breaches: int = 3
    consecutive_normal_samples: int = 5
    clear_threshold_ratio: float = 0.8
    high_severity_multiple: float = 3.0
    max_sample_gap_seconds: float = 10.0
    absolute_rate_floors: Mapping[str, float] = field(
        default_factory=lambda: DEFAULT_RATE_FLOORS.copy()
    )

    @classmethod
    def from_environment(cls) -> "AnomalyConfig":
        defaults = cls()
        return cls(
            warmup_samples=int(
                os.getenv(
                    "SENTINEL_ANOMALY_WARMUP_SAMPLES",
                    str(defaults.warmup_samples),
                )
            ),
            baseline_window_samples=int(
                os.getenv(
                    "SENTINEL_ANOMALY_BASELINE_SAMPLES",
                    str(defaults.baseline_window_samples),
                )
            ),
            mad_multiplier=float(
                os.getenv(
                    "SENTINEL_ANOMALY_MAD_MULTIPLIER",
                    str(defaults.mad_multiplier),
                )
            ),
            consecutive_breaches=int(
                os.getenv(
                    "SENTINEL_ANOMALY_BREACH_SAMPLES",
                    str(defaults.consecutive_breaches),
                )
            ),
            consecutive_normal_samples=int(
                os.getenv(
                    "SENTINEL_ANOMALY_CLEAR_SAMPLES",
                    str(defaults.consecutive_normal_samples),
                )
            ),
            clear_threshold_ratio=float(
                os.getenv(
                    "SENTINEL_ANOMALY_CLEAR_RATIO",
                    str(defaults.clear_threshold_ratio),
                )
            ),
            high_severity_multiple=float(
                os.getenv(
                    "SENTINEL_ANOMALY_HIGH_MULTIPLIER",
                    str(defaults.high_severity_multiple),
                )
            ),
            max_sample_gap_seconds=float(
                os.getenv(
                    "SENTINEL_ANOMALY_MAX_GAP_SECONDS",
                    str(defaults.max_sample_gap_seconds),
                )
            ),
            absolute_rate_floors={
                metric: float(
                    os.getenv(
                        f"SENTINEL_ANOMALY_FLOOR_{metric.upper()}",
                        str(defaults.absolute_rate_floors[metric]),
                    )
                )
                for metric in RATE_FIELDS
            },
        )

    def __post_init__(self) -> None:
        if self.warmup_samples < 1:
            raise ValueError("warmup_samples must be positive.")
        if self.baseline_window_samples < self.warmup_samples:
            raise ValueError("baseline_window_samples must cover the warm-up.")
        if (
            not math.isfinite(self.mad_multiplier)
            or not math.isfinite(self.high_severity_multiple)
            or self.mad_multiplier <= 0
            or self.high_severity_multiple <= 1
        ):
            raise ValueError("Anomaly multipliers must be positive.")
        if self.consecutive_breaches < 1 or self.consecutive_normal_samples < 1:
            raise ValueError("Consecutive sample counts must be positive.")
        if not 0 < self.clear_threshold_ratio < 1:
            raise ValueError("clear_threshold_ratio must be between zero and one.")
        if (
            not math.isfinite(self.max_sample_gap_seconds)
            or self.max_sample_gap_seconds <= 0
        ):
            raise ValueError("max_sample_gap_seconds must be positive.")
        if set(self.absolute_rate_floors) != set(RATE_FIELDS):
            raise ValueError("A positive rate floor is required for every counter.")
        if any(
            not math.isfinite(value) or value <= 0
            for value in self.absolute_rate_floors.values()
        ):
            raise ValueError("Absolute rate floors must be positive.")
