import argparse
import json
import logging
import os
from datetime import timedelta
from pathlib import Path

from app.ingestion.dates import utc_datetime, utc_text
from app.ingestion.nvd import NvdClient
from app.ingestion.prepare import CVE, prepare
from app.ingestion.storage import read_json, snapshot_lock, write_json

RAW = Path("data/raw.json")
DATASET = Path("data/dataset.json")


def parser():
    root = argparse.ArgumentParser(description="Сбор и подготовка записей CVE из NVD")
    commands = root.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", help="загрузить исходный JSON из NVD")
    mode = collect.add_mutually_exclusive_group(required=True)
    mode.add_argument("--cve", help="один идентификатор CVE")
    mode.add_argument("--published", nargs=2, metavar=("START", "END"), help="интервал публикации")
    mode.add_argument("--modified", nargs=2, metavar=("START", "END"), help="интервал изменения")
    collect.add_argument("--page-size", type=int, default=2000)
    collect.add_argument("--limit", type=int)
    collect.add_argument("--output", type=Path, default=RAW)
    process = commands.add_parser("prepare", help="нормализовать записи и подготовить документы")
    process.add_argument("--input", type=Path, default=RAW)
    process.add_argument("--output", type=Path, default=DATASET)
    return root


def filters_for(args):
    if not 1 <= args.page_size <= 2000:
        raise ValueError("--page-size должен быть в диапазоне от 1 до 2000")
    if args.limit is not None and args.limit < 1:
        raise ValueError("--limit должен быть положительным")
    if args.cve is not None:
        identifier = args.cve.strip().upper()
        if not CVE.fullmatch(identifier):
            raise ValueError("некорректный идентификатор CVE")
        return {"cveIds": identifier}
    prefix = "pub" if args.published else "lastMod"
    start, end = (utc_datetime(value) for value in (args.published or args.modified))
    if not timedelta() < end - start <= timedelta(days=120):
        raise ValueError("конец интервала должен быть позже начала, интервал не более 120 дней")
    return {f"{prefix}StartDate": utc_text(start), f"{prefix}EndDate": utc_text(end)}


def prepare_file(source, output):
    if source.resolve() == output.resolve():
        raise ValueError("входной и выходной файлы должны различаться")
    raw = read_json(source)
    entries = raw.get("vulnerabilities") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise ValueError("в исходном JSON отсутствует массив vulnerabilities")
    with snapshot_lock(output):
        try:
            previous = read_json(output)
        except FileNotFoundError:
            previous = {"records": [], "documents": []}
        if not isinstance(previous, dict) or any(
            not isinstance(previous.get(key), list) for key in ("records", "documents")
        ):
            raise ValueError("некорректный снимок подготовленных данных")
        dataset, counts = prepare(entries, previous)
        write_json(output, dataset)
    return counts


def main(argv=None):
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if args.command == "collect":
            client = NvdClient(os.getenv("NVD_API_KEY"))
            raw = client.collect(filters_for(args), args.page_size, args.limit)
            write_json(args.output, raw)
            result = {"pages": raw["pages"], "received": len(raw["vulnerabilities"])}
        else:
            result = prepare_file(args.input, args.output)
    except (ValueError, KeyError, TypeError, OSError, OverflowError, RecursionError) as exc:
        logging.error("%s", exc)
        return 1
    print(json.dumps({**result, "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
