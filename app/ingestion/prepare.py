import re
import unicodedata
from textwrap import wrap

from .dates import utc_datetime, utc_text

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
CWE = re.compile(r"CWE-[0-9]+")
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
CHUNK_SIZE = 1200


def clean(value):
    if not isinstance(value, str):
        return ""
    text = unicodedata.normalize("NFC", value)
    text = "".join(
        char if unicodedata.category(char) not in {"Cc", "Cs"} else " " for char in text
    )
    return " ".join(text.split())


def objects(value):
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def cwe_codes(cve):
    return sorted({
        value
        for weakness in objects(cve.get("weaknesses"))
        for item in objects(weakness.get("description"))
        if CWE.fullmatch(value := clean(item.get("value")))
    })


def cvss_scores(metrics):
    scores = []
    if not isinstance(metrics, dict):
        return scores
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in objects(metrics.get(version)):
            data = metric.get("cvssData")
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if type(score) not in (int, float) or not 0 <= score <= 10:
                continue
            scores.append({
                "version": clean(data.get("version")) or version.removeprefix("cvssMetric"),
                "score": score,
                "severity": clean(data.get("baseSeverity") or metric.get("baseSeverity")) or None,
                "source": clean(metric.get("source")) or None,
                "type": clean(metric.get("type")) or None,
            })
    return scores


def affected_products(configurations):
    products = []
    pending = list(objects(configurations))
    while pending:
        node = pending.pop()
        if node.get("negate") is True:
            continue
        pending.extend(objects(node.get("nodes")))
        pending.extend(objects(node.get("children")))
        for match in objects(node.get("cpeMatch")):
            criteria = clean(match.get("criteria"))
            if match.get("vulnerable") is not True or not criteria:
                continue
            product = {"criteria": criteria}
            for key in (
                "matchCriteriaId", "versionStartIncluding", "versionStartExcluding",
                "versionEndIncluding", "versionEndExcluding",
            ):
                value = clean(match.get(key))
                if value:
                    product[key] = value
            if product not in products:
                products.append(product)
    return sorted(products, key=lambda product: sorted(product.items()))


def normalize(entry):
    cve = entry.get("cve") if isinstance(entry, dict) else None
    if not isinstance(cve, dict):
        raise ValueError("отсутствует объект cve")
    cve_id = clean(cve.get("id")).upper()
    if not CVE.fullmatch(cve_id):
        raise ValueError("отсутствует корректный идентификатор CVE")

    descriptions = [
        (item.get("lang") == "en", clean(item.get("value")))
        for item in objects(cve.get("descriptions"))
    ]
    descriptions = sorted(descriptions, key=lambda item: item[0], reverse=True)
    description = next((value for _, value in descriptions if value), "")
    if not description:
        raise ValueError("отсутствует текстовое описание")

    dates = {}
    for key in ("published", "lastModified"):
        try:
            dates[key] = utc_text(utc_datetime(cve.get(key)))
        except ValueError as exc:
            raise ValueError(f"поле {key}: {exc}") from exc

    cwe = cwe_codes(cve)
    cvss = cvss_scores(cve.get("metrics"))
    products = affected_products(cve.get("configurations"))
    references = sorted({
        url for item in objects(cve.get("references"))
        if (url := clean(item.get("url"))).startswith(("https://", "http://"))
    })
    text = [cve_id, description]
    if cwe:
        text.append("CWE: " + ", ".join(cwe))
    if cvss:
        text.append("CVSS: " + ", ".join(
            f"{item['version']} {item['score']} {item['severity'] or ''}".rstrip() for item in cvss
        ))
    if products:
        text.append("CPE: " + ", ".join(product["criteria"] for product in products))
    return {
        "cve_id": cve_id,
        "description": description,
        "published": dates["published"],
        "last_modified": dates["lastModified"],
        "status": clean(cve.get("vulnStatus")) or None,
        "cwe": cwe,
        "cvss": cvss,
        "affected_products": products,
        "references": references,
        "source_url": DETAIL_URL + cve_id,
        "text": "\n".join(text),
    }


def make_documents(record):
    # Короткая запись остаётся одним документом. Длинная делится по границам слов.
    chunks = [record["text"]]
    if len(record["text"]) > CHUNK_SIZE:
        chunks = wrap(record["text"], width=CHUNK_SIZE, break_on_hyphens=False)
    cve_id = record["cve_id"]
    return [
        {
            "document_id": f"{cve_id}:{number}",
            "cve_id": cve_id,
            "source_url": record["source_url"],
            "last_modified": record["last_modified"],
            "chunk_number": number,
            "text": text,
        }
        for number, text in enumerate(chunks, 1)
    ]


def prepare(entries, previous):
    batch = {}
    rejected = []
    duplicates = 0
    for position, entry in enumerate(entries):
        try:
            record = normalize(entry)
        except ValueError as exc:
            rejected.append({"raw_position": position, "reason": str(exc)})
            continue
        cve_id = record["cve_id"]
        current = batch.get(cve_id)
        if current:
            duplicates += 1
            if record["last_modified"] <= current["last_modified"]:
                continue
        batch[cve_id] = record

    records = {record["cve_id"]: record for record in previous["records"]}
    documents = {}
    for document in previous["documents"]:
        documents.setdefault(document["cve_id"], []).append(document)
    counts = dict(received=len(entries), rejected=len(rejected), duplicates=duplicates,
                  inserted=0, updated=0, unchanged=0)
    for cve_id, record in batch.items():
        saved = records.get(cve_id)
        # В хранилище остаётся только свежая версия каждой CVE.
        if saved and record["last_modified"] <= saved["last_modified"]:
            counts["unchanged"] += 1
            continue
        counts["updated" if saved else "inserted"] += 1
        records[cve_id] = record
        documents[cve_id] = make_documents(record)

    ids = sorted(records)
    dataset = {
        "records": [records[cve_id] for cve_id in ids],
        "documents": [item for cve_id in ids for item in documents[cve_id]],
        "rejected": rejected,
    }
    counts.update(records=len(ids), documents=len(dataset["documents"]))
    return dataset, counts
