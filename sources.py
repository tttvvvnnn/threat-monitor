from __future__ import annotations

import json
import logging
import time
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import pandas as pd
import requests


def events(path: Path):
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        for number, line in enumerate(stream, 1):
            try:
                item = json.loads(line)
                kind = item["event_type"]
                if kind not in ("alert", "dns"):
                    continue
                dns = item.get("dns", {})
                if kind == "dns" and dns.get("type") != "query":
                    continue
                stamp = pd.Timestamp(item["timestamp"])
                if pd.isna(stamp):
                    raise ValueError
                minute = int(stamp.timestamp() // 60)
                points = {1: 20, 2: 10, 3: 5}[item["alert"]["severity"]] if kind == "alert" else 0
                yield str(ip_address(item["src_ip"])), minute, int(kind == "dns"), points
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                logging.warning("Пропущена повреждённая строка %d", number)


def analyze(path: Path, threshold: int) -> list[dict]:
    table = pd.DataFrame(events(path), columns=["ip", "minute", "dns", "points"])
    if table.empty:
        return []
    windows = table.groupby(["ip", "minute"]).agg(
        count=("dns", "size"), queries=("dns", "sum"), severity=("points", "max")
    )
    peaks = windows.groupby(level="ip").max()
    return peaks[(peaks.queries >= threshold) | (peaks.severity > 0)].reset_index().to_dict("records")


class Reputation:
    def __init__(self, key: str, interval: float, demo: dict | None = None):
        self.key = key
        self.interval = interval
        self.demo = demo
        self.next_request = 0.0
        self.stopped = False

    @lru_cache(maxsize=512)
    def lookup(self, ip: str) -> int | None:
        if self.demo is not None:
            return self.demo.get(ip)
        address = ip_address(ip)
        if not self.key or self.stopped or not address.is_global or address.is_multicast:
            return None
        time.sleep(max(0, self.next_request - time.monotonic()))
        self.next_request = time.monotonic() + self.interval
        try:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": self.key}, timeout=10, allow_redirects=False
            )
            if response.status_code in (401, 403, 429):
                self.stopped = True
                logging.warning("VirusTotal HTTP %d, запросы остановлены", response.status_code)
                return None
            response.raise_for_status()
            value = int(response.json()["data"]["attributes"]["last_analysis_stats"]["malicious"])
            if value < 0:
                raise ValueError
            return value
        except (requests.RequestException, ValueError, TypeError, KeyError, OverflowError) as exc:
            logging.warning("VirusTotal %s — %s", ip, type(exc).__name__)
            return None
