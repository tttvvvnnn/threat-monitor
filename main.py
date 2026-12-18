from __future__ import annotations

import argparse
import json
import logging
from bisect import bisect_right
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from dotenv import dotenv_values

from sources import Reputation, analyze

LEVELS = ["Низкий", "Средний", "Высокий", "Критический"]
ACTIONS = ["Журнал", "Предупреждение", "Уведомление", "Уведомление и имитация блокировки"]
COLORS = ["#14816f", "#db9e22", "#dd6537", "#ad284b"]
FIELDS = ["ip", "count", "queries", "severity", "malicious", "partial", "score", "level", "action", "mode"]


def assess(row: dict, malicious: int | None, limits: list[int]) -> dict:
    score = min((malicious or 0) * 5, 50) + min(row["count"] * 2, 30) + row["severity"]
    index = bisect_right(limits, score)
    return dict(row, malicious=malicious, partial=malicious is None,
                score=score, level=LEVELS[index], action=ACTIONS[index])


def save(rows: list[dict], mode: str, fmt: str) -> None:
    folder = Path("reports") / mode
    folder.mkdir(parents=True, exist_ok=True)
    table = pd.DataFrame(rows, columns=FIELDS)
    if fmt == "json":
        (folder / "report.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf8")
    else:
        table.to_csv(folder / "report.csv", index=False, encoding="utf-8-sig")
    top = table.sort_values("count", ascending=False).head()
    for name, title, labels, values, colors in [
        ("top_ips", "Пик событий за минуту · топ-5 IP", top.ip, top["count"], "#246383"),
        ("risk_distribution", "Число IP по уровню риска", LEVELS,
         [sum(table.level == level) for level in LEVELS], COLORS)
    ]:
        fig, ax = plt.subplots(figsize=(10, 4.5), layout="constrained")
        if rows:
            bars = ax.bar(range(len(labels)), values, color=colors, width=.6)
            ax.set_xticks(range(len(labels)), labels, rotation=15 if name == "top_ips" else 0)
            ax.bar_label(bars, padding=4)
            ax.set_ylim(0, max(values) * 1.25)
        else:
            ax.text(.5, .5, "Нет данных для отображения", ha="center")
        ax.set_title(title + "  /  " + mode.upper(), loc="left", pad=18, weight="bold")
        ax.spines[:].set_visible(False)
        ax.set_yticks([])
        fig.savefig(folder / (name + ".png"), dpi=160)
        plt.close(fig)


def main() -> None:
    cfg = {**dotenv_values(".env.example"), **dotenv_values(".env")}
    parser = argparse.ArgumentParser(description="Анализ Suricata и VirusTotal")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--logs", type=Path, default=cfg["LOG_PATH"])
    parser.add_argument("--threshold", type=int, default=cfg["DNS_THRESHOLD"])
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    args = parser.parse_args()
    limits = [int(cfg[k]) for k in ("MEDIUM", "HIGH", "CRITICAL")]
    if not (0 < limits[0] < limits[1] < limits[2] <= 100 and args.threshold > 0):
        parser.error("Проверьте пороги DNS и риска")
    logging.basicConfig(filename="monitor.log", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    mode = "demo" if args.demo else "live"
    logging.info("Запуск %s %s", mode, args.logs)
    try:
        candidates = analyze(args.logs, args.threshold)
    except OSError as exc:
        print("Ошибка чтения логов", exc)
        logging.error("%s", exc)
        return
    demo = None
    if args.demo:
        try:
            demo = json.loads(Path("data/virustotal_demo.json").read_text(encoding="utf8"))
        except (OSError, ValueError):
            logging.warning("Нет учебных ответов")
            demo = {}
    elif not cfg["VT_API_KEY"]:
        print("Нет ключа VirusTotal. Анализ только по логам.")
    client = Reputation(cfg["VT_API_KEY"], float(cfg["VT_INTERVAL"]), demo)
    rows = []
    for item in candidates:
        result = assess(item, client.lookup(item["ip"]), limits)
        result["mode"] = mode
        rows.append(result)
        message = "{ip} | {level} | {score} | {action}".format(**result)
        if result["partial"]:
            message += " | неполная оценка"
        logging.info(message)
        if result["level"] != LEVELS[0]:
            print(message)
    save(rows, mode, args.format)
    print(f"Режим {mode}. Найдено IP: {len(rows)}. Результаты в reports/{mode}/")


if __name__ == "__main__":
    main()
