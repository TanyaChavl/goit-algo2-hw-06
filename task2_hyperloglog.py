import hashlib
import json
import math
import os
import re
import time
from typing import List

import pandas as pd

IP_PATTERN = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")


def _is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or not (0 <= int(part) <= 255):
            return False
    return True


def _extract_ip_from_line(line: str):
    line = line.strip()
    if not line:
        return None

    if line.startswith("{"):
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            return None
        ip = data.get("remote_addr")
        if not isinstance(ip, str) or ip == "":
            return None
        return ip

    match = IP_PATTERN.match(line)
    return match.group(1) if match else None


def load_ip_addresses(file_path: str) -> List[str]:
    ip_addresses: List[str] = []
    total_lines = 0
    skipped_lines = 0

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total_lines += 1
            ip = _extract_ip_from_line(line)

            if ip is not None and _is_valid_ipv4(ip):
                ip_addresses.append(ip)
            else:
                skipped_lines += 1

    print(
        f"Оброблено рядків: {total_lines}, з них коректних: {len(ip_addresses)}, "
        f"пропущено некоректних: {skipped_lines}"
    )
    return ip_addresses


class HyperLogLog:

    def __init__(self, p: int = 14):
        if not isinstance(p, int) or not (4 <= p <= 16):
            raise ValueError("p (точність) має бути цілим числом у діапазоні [4, 16]")
        self.p = p
        self.m = 1 << p  # кількість регістрів
        self.registers = [0] * self.m
        self.alpha = self._alpha(self.m)

    @staticmethod
    def _alpha(m: int) -> float:
        if m == 16:
            return 0.673
        if m == 32:
            return 0.697
        if m == 64:
            return 0.709
        return 0.7213 / (1 + 1.079 / m)

    def _hash32(self, item: str) -> int:
        digest = hashlib.sha1(item.encode("utf-8")).digest()
        return int.from_bytes(digest[:4], "big")

    @staticmethod
    def _rank(w: int, max_bits: int) -> int:
        r = 1
        while (w & 1) == 0 and r <= max_bits:
            r += 1
            w >>= 1
        return r

    def add(self, item: str) -> None:
        if not isinstance(item, str) or item == "":
            return
        x = self._hash32(item)
        idx = x & (self.m - 1)
        w = x >> self.p
        rank = self._rank(w, 32 - self.p)
        if rank > self.registers[idx]:
            self.registers[idx] = rank

    def count(self) -> float:
        m = self.m
        z = sum(2.0 ** (-r) for r in self.registers)
        estimate = self.alpha * m * m / z

        if estimate <= 2.5 * m:
            zeros = self.registers.count(0)
            if zeros > 0:
                estimate = m * math.log(m / zeros)
        elif estimate > (1 / 30) * (1 << 32):
            estimate = -(1 << 32) * math.log(1 - estimate / (1 << 32))

        return estimate


def exact_unique_count(ip_addresses: List[str]) -> int:
    return len(set(ip_addresses))


def hyperloglog_unique_count(ip_addresses: List[str], p: int = 14) -> float:
    hll = HyperLogLog(p=p)
    for ip in ip_addresses:
        hll.add(ip)
    return hll.count()


def compare_methods(file_path: str, p: int = 14) -> pd.DataFrame:
    ip_addresses = load_ip_addresses(file_path)

    start = time.perf_counter()
    exact = exact_unique_count(ip_addresses)
    exact_time = time.perf_counter() - start

    start = time.perf_counter()
    approx = hyperloglog_unique_count(ip_addresses, p=p)
    hll_time = time.perf_counter() - start

    error_pct = abs(approx - exact) / exact * 100 if exact else 0.0

    df = pd.DataFrame(
        {
            "Точний підрахунок": [float(exact), round(exact_time, 4)],
            "HyperLogLog": [round(approx, 1), round(hll_time, 4)],
        },
        index=["Унікальні елементи", "Час виконання (сек.)"],
    )

    print("\nРезультати порівняння:")
    print(df)
    print(f"\nВідносна похибка HyperLogLog: {error_pct:.2f}%")
    return df


if __name__ == "__main__":
    LOG_FILE = "lms-stage-access.log"

    if not os.path.exists(LOG_FILE):
        print(
            f"Файл '{LOG_FILE}' не знайдено у поточній директорії.\n"
            "Завантажте лог-файл за посиланням із завдання та покладіть його "
            "поруч зі скриптом, після чого запустіть цей файл повторно."
        )
    else:
        compare_methods(LOG_FILE)
