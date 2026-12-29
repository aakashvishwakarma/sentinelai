import hashlib
import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import Request, urlopen

from .rules import RulesBundleError, load_rules_bundle

SOURCE_URLS = {
    "owasp_llm_top_10_2026": "https://genai.owasp.org/top-10-for-llm-applications-2026/",
    "mitre_atlas": "https://api.github.com/repos/mitre-atlas/atlas-data/commits/main",
    "nist_ai_rmf": "https://www.nist.gov/itl/ai-risk-management-framework",
}


def _fetch(url, fetcher=urlopen):
    request = Request(url, headers={"User-Agent": "SentinelAI-Rules-Updater/1.0"})
    response = fetcher(request, timeout=15)
    if hasattr(response, "read"):
        return response.read()
    return response


def fetch_source_versions(fetcher=urlopen):
    versions = {}
    for name, url in SOURCE_URLS.items():
        content = _fetch(url, fetcher)
        if name == "mitre_atlas":
            payload = json.loads(content.decode("utf-8"))
            versions[name] = payload["sha"]
        else:
            versions[name] = hashlib.sha256(content).hexdigest()
    return versions


def update_rules_bundle(path=None, fetcher=urlopen):
    path = Path(
        path
        or os.getenv("SENTINELAI_RULES_BUNDLE_PATH")
        or (Path.home() / ".sentinelai" / "rules_bundle.json")
    )
    try:
        bundle = load_rules_bundle(str(path))
    except (OSError, json.JSONDecodeError, RulesBundleError):
        bundle = load_rules_bundle()
    bundle["source_versions"] = fetch_source_versions(fetcher)
    bundle["generated_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_suffix(".json.tmp")
    staged.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    load_rules_bundle(str(staged))
    staged.replace(path)
    return bundle


def start_background(on_update=None, interval=None, fetcher=urlopen):
    interval = interval or int(os.getenv("SENTINELAI_RULES_UPDATE_INTERVAL", "86400"))

    def worker():
        while True:
            try:
                update_rules_bundle(fetcher=fetcher)
                if on_update:
                    on_update()
            except (
                OSError,
                json.JSONDecodeError,
                RulesBundleError,
                KeyError,
                UnicodeDecodeError,
                TimeoutError,
            ) as exc:
                print(f"SentinelAI rules update failed: {exc}")
            time.sleep(interval)

    thread = threading.Thread(target=worker, daemon=True, name="sentinelai-rules-updater")
    thread.start()
    return thread
