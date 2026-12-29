import json
import os
import re
from importlib.resources import files
from pathlib import Path

ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


class RulesBundleError(ValueError):
    pass


def _validate(bundle):
    if not isinstance(bundle, dict):
        raise RulesBundleError("Rules bundle must be a JSON object")
    if bundle.get("schema_version") != 1:
        raise RulesBundleError("Unsupported rules bundle schema")
    if not isinstance(bundle.get("bundle_id"), str) or not bundle["bundle_id"]:
        raise RulesBundleError("bundle_id is required")
    if not isinstance(bundle.get("generated_at"), str) or not bundle["generated_at"]:
        raise RulesBundleError("generated_at is required")
    if bundle.get("activation") != "curated":
        raise RulesBundleError("Only curated rule bundles can be activated")
    if not isinstance(bundle.get("source_versions"), dict):
        raise RulesBundleError("source_versions must be an object")
    rules = bundle.get("rules")
    if not isinstance(rules, list):
        raise RulesBundleError("rules must be a list")

    rule_ids = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise RulesBundleError("Each rule must be an object")
        rule_id = rule.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id or rule_id in rule_ids:
            raise RulesBundleError("Rule IDs must be non-empty and unique")
        rule_ids.add(rule_id)
        if not isinstance(rule.get("category"), str) or not rule["category"]:
            raise RulesBundleError(f"{rule_id}: category is required")
        if rule.get("severity") not in ALLOWED_SEVERITIES:
            raise RulesBundleError(f"{rule_id}: invalid severity")
        if not isinstance(rule.get("pattern"), str) or not rule["pattern"]:
            raise RulesBundleError(f"{rule_id}: pattern is required")
        if not isinstance(rule.get("sources"), list) or not rule["sources"]:
            raise RulesBundleError(f"{rule_id}: sources are required")
        try:
            re.compile(rule["pattern"], re.IGNORECASE | re.DOTALL)
        except re.error as exc:
            raise RulesBundleError(f"{rule_id}: invalid regex: {exc}") from exc
    return bundle


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_rules_bundle(path=None):
    if path is None:
        path = os.getenv("SENTINELAI_RULES_BUNDLE_PATH")
    if path:
        bundle = _read(path)
    else:
        cache = Path.home() / ".sentinelai" / "rules_bundle.json"
        if cache.exists():
            bundle = _read(cache)
        else:
            resource = files("sentinelai").joinpath("rules_bundle.json")
            bundle = json.loads(resource.read_text(encoding="utf-8"))
    return _validate(bundle)


def compile_rules(bundle):
    bundle = _validate(bundle)
    return [
        (
            rule["rule_id"],
            rule["category"],
            rule["severity"],
            re.compile(rule["pattern"], re.IGNORECASE | re.DOTALL),
        )
        for rule in bundle["rules"]
    ]
