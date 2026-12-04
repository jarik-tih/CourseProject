from datetime import datetime, timezone


def utc_datetime(value):
    if not isinstance(value, str):
        raise ValueError("ожидалась дата ISO 8601")
    try:
        date = datetime.fromisoformat(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return date.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError("ожидалась дата ISO 8601 в диапазоне UTC") from exc


def utc_text(date, timespec="microseconds"):
    return date.isoformat(timespec=timespec).replace("+00:00", "Z")
