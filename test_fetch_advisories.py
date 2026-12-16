"""Check the crawler without a network or an API key:  python test_fetch_advisories.py"""

import fetch_advisories as fa

STACK = [
    {"name": "Tomcat", "vendor": "apache", "product": "tomcat", "version": "9.0.80", "cpe": "cpe:tomcat"},
    {"name": "Log4j", "vendor": "apache", "product": "log4j", "version": "2.14.1",
     "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core"},
]
DOWN = set()  # URLs that "fail" in the current test


def fake_get_json(url, params=None, body=None, headers=None, tries=2):
    if url in DOWN:
        raise OSError("offline")
    if url in fa.KEV_URLS:
        return {"catalogVersion": "test", "count": 1, "vulnerabilities": [{
            "cveID": "CVE-2023-45648", "vendorProject": "Apache", "product": "Tomcat", "dateAdded": "2026-12-16",
            "dueDate": "2026-12-19", "requiredAction": "Patch.", "shortDescription": "Request <b>smuggling</b>."}]}
    if url == fa.NVD_URL:  # two pages
        cve = ["CVE-2023-45648", "CVE-2024-0001"][params["startIndex"]]
        return {"resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"cve": {
            "id": cve, "descriptions": [{"lang": "en", "value": "From NVD"}],
            "metrics": {"other": [{"source": "no cvssData here"}], "cvssMetricV31": [{"cvssData": {"version": "3.1", "baseScore": 7.5}}]}}}]}
    if url == fa.OSV_URL:
        return {"vulns": [{"id": "GHSA-x", "aliases": ["CVE-2021-44228"], "summary": "Log4Shell", "affected": [{
            "package": {"name": body["package"]["name"]}, "ranges": [{"events": [{"fixed": "2.15.0"}]}]}]}]}
    if url == fa.EPSS_URL:
        return {"data": [{"cve": c, "epss": "0.5"} for c in params["cve"].split(",")]}
    return {"containers": {"cna": {"descriptions": [], "affected": [{"product": "Apache Tomcat", "versions": [
        {"status": "affected", "version": "9.0.0-M1", "lessThanOrEqual": "9.0.81"}]}]}}}


fa.get_json = fake_get_json
fa.time.sleep = lambda seconds: None

# Version ranges. None means "not certain", which must never read as "safe".
for version, spec, expected in (
    ("9.0.80", {"version": "9.0.0-M1", "lessThanOrEqual": "9.0.81"}, True),
    ("9.0.82", {"version": "9.0.0-M1", "lessThanOrEqual": "9.0.81"}, False),
    ("9.8p1", {"version": "8.5p1", "lessThanOrEqual": "9.7p1"}, False),
    ("13.1-48.47", {"version": "13.1", "lessThan": "49.15"}, True),
    ("13.1-49.15", {"version": "13.1", "lessThan": "49.15"}, False),
    ("9.0.80", {"version": "0", "lessThan": "*"}, None),
    ("9.0.80", {"version": "n/a"}, None),
):
    assert fa.in_range(version, spec) is expected, (version, spec)
assert fa.match_version("1.0", []) == fa.VERIFY

# All sources up: the same CVE from two sources becomes one finding.
found, health = fa.collect(STACK)
by_cve = {f["cve"]: f for f in found}
assert len(found) == 3 and all(s.startswith("ok") for s in health.values()), health
assert by_cve["CVE-2023-45648"]["sources"] == ["CISA KEV", "NIST NVD", "CVE List"]
assert by_cve["CVE-2021-44228"]["status"] == fa.AFFECTED and "2.15.0" in by_cve["CVE-2021-44228"]["affected"]
assert "<b>" not in by_cve["CVE-2023-45648"]["summary"]

# First run, then a quiet run, then one new CVE at the top.
digest, known, new, _ = fa.build_digest(found, health, None, 15)
assert "first run" in digest and new == 3
assert fa.build_digest(found, health, known, 15)[2] == 0
older = {tag for tag in known if "CVE-2024-0001" not in tag}
digest, _, new, _ = fa.build_digest(found, health, older, 15)
assert new == 1 and digest.index("CVE-2024-0001") < digest.index("CVE-2023-45648")

# A known CVE is news again when it becomes exploited.
before = {tag for tag in known if not tag.endswith("|exploited")}
assert "now known to be exploited" in fa.build_digest(found, health, before, 15)[0]

# A state file from the earlier crawler (CVE|name|version) creates no news after the upgrade.
old = fa.upgrade_seen({tag.rsplit("|", 1)[0] for tag in known})
assert fa.build_digest(found, health, old, 15)[2] == 0

# A failed source is reported, creates no false news, and does not stop the run.
DOWN.add(fa.NVD_URL)
found, health = fa.collect(STACK)
digest, _, new, _ = fa.build_digest(found, health, known, 15)
assert health["NIST NVD"].startswith("FAILED") and "incomplete" in digest and new == 0

print("All crawler tests passed.")
