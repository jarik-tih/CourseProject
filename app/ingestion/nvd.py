import json
import logging
import time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
LOGGER = logging.getLogger(__name__)


class SourceError(ValueError):
    """Ответ NVD нельзя использовать для сбора."""


class NvdClient:
    def __init__(self, api_key=None):
        self.headers = {"Accept": "application/json", "User-Agent": "nvd-course-collector/1.0"}
        if api_key:
            self.headers["apiKey"] = api_key
        self.next_request = 0.0

    def _request(self, parameters):
        request = Request(f"{API_URL}?{urlencode(parameters)}", headers=self.headers)
        for attempt in range(3):
            time.sleep(max(0.0, self.next_request - time.monotonic()))
            self.next_request = time.monotonic() + 6.1
            try:
                with urlopen(request, timeout=30) as response:
                    return json.load(response)
            except HTTPError as exc:
                status = exc.code
                exc.close()
                message = f"NVD вернул HTTP {status}"
                if status != 429 and not 500 <= status < 600:
                    raise SourceError(message) from exc
            except (URLError, OSError, HTTPException) as exc:
                message = f"Ошибка подключения к NVD ({type(exc).__name__})"
            except (ValueError, RecursionError) as exc:
                raise SourceError("NVD вернул некорректный JSON") from exc
            if attempt < 2:
                LOGGER.warning("%s. Повтор запроса %d из 2", message, attempt + 1)
        raise SourceError(message)

    def collect(self, filters, page_size, limit=None):
        entries = []
        offset = 0
        pages = 0
        while True:
            remaining = page_size if limit is None else min(page_size, limit - len(entries))
            page = self._request({**filters, "startIndex": offset, "resultsPerPage": remaining})
            items, step, total = parse_page(page, offset)
            entries.extend(items[:remaining])
            pages += 1
            if offset + step >= total or (limit is not None and len(entries) >= limit):
                break
            offset += step
        return {"source": "NVD", "filters": filters, "pages": pages, "vulnerabilities": entries}


def parse_page(page, offset):
    if not isinstance(page, dict):
        raise SourceError("Ответ NVD должен быть объектом JSON")
    items = page.get("vulnerabilities")
    size = page.get("resultsPerPage")
    total = page.get("totalResults")
    start = page.get("startIndex")
    if (
        not isinstance(items, list)
        or any(type(value) is not int or value < 0 for value in (start, size, total))
        or start != offset
        or len(items) != min(size, max(0, total - offset))
        or (size == 0 and offset < total)
    ):
        raise SourceError(f"Некорректная или неполная страница NVD (startIndex={offset})")
    return items, size, total
