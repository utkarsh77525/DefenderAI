"""
Watcher Agent  v2
-----------------
Tracks request counts, burst rate, time variance, and endpoint repeats.
Extracts ML features.
"""

import time
import numpy as np
from threading import Lock
from collections import deque, Counter

BURST_WINDOW_SECS = 10
MAX_HISTORY = 100

class WatcherAgent:
    def __init__(self):
        self._counts:     dict[str, int]           = {}
        self._windows:    dict[str, deque]         = {}
        self._endpoints:  dict[str, Counter]       = {}
        self._baselines:  dict[str, float]         = {}
        self._lock = Lock()

    def track(self, ip: str, endpoint: str) -> dict:
        """
        Record request and extract ML features.
        Returns features:
        - request_count
        - burst_rate
        - time_variance
        - endpoint_repeat_ratio
        - baseline
        """
        now = time.time()
        with self._lock:
            # --- total count ---
            self._counts[ip] = self._counts.get(ip, 0) + 1
            count = self._counts[ip]

            # --- sliding window for burst rate & time variance ---
            if ip not in self._windows:
                self._windows[ip] = deque(maxlen=MAX_HISTORY)
            win = self._windows[ip]
            win.append(now)
            
            # Count how many in burst window
            burst_rate = float(sum(1 for t in win if t >= now - BURST_WINDOW_SECS))
            
            # Baseline EMA calculation
            if ip not in self._baselines:
                self._baselines[ip] = burst_rate
            else:
                self._baselines[ip] = (self._baselines[ip] * 0.8) + (burst_rate * 0.2)

            # Time variance
            if len(win) > 1:
                intervals = [win[i] - win[i-1] for i in range(1, len(win))]
                time_variance = float(np.var(intervals))
            else:
                time_variance = 0.0

            # --- endpoints ---
            if ip not in self._endpoints:
                self._endpoints[ip] = Counter()
            self._endpoints[ip][endpoint] += 1
            
            most_common_ep = self._endpoints[ip].most_common(1)[0][1]
            total_eps = sum(self._endpoints[ip].values())
            repeat_ratio = most_common_ep / total_eps if total_eps > 0 else 0.0

        return {
            "request_count": count,
            "burst_rate": burst_rate,
            "time_variance": time_variance,
            "endpoint_repeat_ratio": repeat_ratio,
            "baseline": self._baselines[ip]
        }

    def risk_score(self, ip: str) -> int:
        """Fallback simple risk score (will be overridden by ML confidence mostly, but keeping for UI compatibility)"""
        with self._lock:
            count = self._counts.get(ip, 0)
            win = self._windows.get(ip, [])
            now = time.time()
            burst_rate = sum(1 for t in win if t >= now - BURST_WINDOW_SECS)
        return min(100, int(count * 0.8 + burst_rate * 1.5))

    def get_all_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def get_burst_rates(self) -> dict[str, int]:
        with self._lock:
            now = time.time()
            return {ip: sum(1 for t in win if t >= now - BURST_WINDOW_SECS) for ip, win in self._windows.items()}

    def get_baselines(self) -> dict[str, float]:
        with self._lock:
            return dict(self._baselines)

    def reset(self):
        with self._lock:
            self._counts.clear()
            self._windows.clear()
            self._endpoints.clear()
            self._baselines.clear()
