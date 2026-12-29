import json

from sentinelai.rules import RulesBundleError, compile_rules, load_rules_bundle
from sentinelai.rules_updater import update_rules_bundle


def test_package_bundle_loads_and_compiles():
    bundle = load_rules_bundle()
    rules = compile_rules(bundle)
    assert len(rules) == 4
    assert {rule[0] for rule in rules} == {"PI001", "PI002", "PI003", "PI004"}


def test_invalid_regex_rejected(tmp_path):
    bundle = load_rules_bundle()
    bundle["rules"][0]["pattern"] = "["
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(bundle))
    try:
        load_rules_bundle(str(path))
    except RulesBundleError:
        return
    raise AssertionError("invalid regex was accepted")


def test_updater_updates_source_versions(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(load_rules_bundle()))

    def fetcher(request, timeout):
        url = request.full_url
        if "api.github.com" in url:
            return b'{"sha":"mitre-sha"}'
        return b"official-page-content"

    bundle = update_rules_bundle(str(path), fetcher)
    assert bundle["source_versions"]["mitre_atlas"] == "mitre-sha"
    assert len(bundle["source_versions"]["owasp_llm_top_10_2026"]) == 64
    assert json.loads(path.read_text())["source_versions"] == bundle["source_versions"]
