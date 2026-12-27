"""Ekspor hasil scan ke SARIF 2.1.0 (untuk CI / GitHub code scanning)."""
import re

LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
         "LOW": "note", "INFO": "note"}
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5",
                     "LOW": "3.0", "INFO": "0.0"}


def _slug(title):
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:60] or "finding"


def build(url, rows, payload, version="3.0"):
    rules, seen = [], set()
    for f in rows:
        rid = _slug(f["title"])
        if rid in seen:
            continue
        seen.add(rid)
        rule = {
            "id": rid,
            "name": f["title"][:80],
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": (f.get("detail") or "")[:500]},
            "defaultConfiguration": {"level": LEVEL.get(f["sev"], "note")},
            "properties": {
                "security-severity": SECURITY_SEVERITY.get(f["sev"], "0.0"),
                "tags": ["security", f["sev"].lower()],
            },
        }
        if f.get("fix"):
            rule["help"] = {"text": f["fix"]}
            rule["helpUri"] = ""
        rules.append(rule)

    results = []
    for f in rows:
        loc_uri = f.get("path") or url
        res = {
            "ruleId": _slug(f["title"]),
            "level": LEVEL.get(f["sev"], "note"),
            "message": {"text": f"{f['title']} — {f.get('detail', '')}"[:1000]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc_uri},
                },
                "logicalLocations": [{"fullyQualifiedName": f.get("path") or url}],
            }],
            "properties": {
                "severity": f["sev"],
                "confidence": f.get("confidence", "suspected"),
                "count": f.get("count", 1),
            },
        }
        if f.get("proof"):
            res["properties"]["proof"] = f["proof"]
        if f.get("ml"):
            res["properties"]["ml"] = f["ml"]
        results.append(res)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "VULNEX",
                "version": str(version),
                "informationUri": "https://github.com/",
                "rules": rules,
            }},
            "originalUriBaseIds": {"SRCROOT": {"uri": url}},
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": payload.get("scanned_at", ""),
                "properties": {"tests": payload.get("tests_run", 0)},
            }],
        }],
    }