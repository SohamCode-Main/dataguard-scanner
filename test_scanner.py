import pytest

from scanner import UnsafeURLError, analyze_page, assert_public_host, normalize_url, score_report

HTML = """
<html><body>
  <a href="/privacy">Privacy Policy</a>
  <div id="cookie-banner">We use cookies</div>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
</body></html>
"""


def test_normalize_adds_https():
    assert normalize_url("example.com") == "https://example.com"


def test_rejects_non_http_scheme():
    with pytest.raises(UnsafeURLError):
        normalize_url("ftp://example.com")


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"])
def test_blocks_non_public_hosts(host):
    with pytest.raises(UnsafeURLError):
        assert_public_host(host)


def test_analyze_detects_features():
    facts = analyze_page(HTML, "https://example.com/", {"Strict-Transport-Security": "max-age=1"}, [])
    assert facts["privacy_policy_url"] == "https://example.com/privacy"
    assert facts["cookie_banner"] is True
    assert "Google Tag Manager" in facts["trackers"]
    assert facts["security_headers"]["hsts"] is True


def test_consent_blocked_scripts_are_not_counted_as_trackers():
    html = '<script type="text/plain" src="https://connect.facebook.net/x.js"></script>'
    facts = analyze_page(html, "https://example.com/", {}, [])
    assert facts["trackers"] == []


def test_score_penalises_trackers_without_consent():
    facts = analyze_page(
        '<script src="https://www.google-analytics.com/a.js"></script>',
        "https://example.com/", {}, [],
    )
    score, findings = score_report(facts)
    assert any(f["title"].startswith("Trackers load with no consent") for f in findings)
    assert score < 40


def test_cookie_policy_link_ignores_articles_about_cookies():
    html = (
        '<a href="/travel/article/the-oldest-bakery-still-makes-the-oldest-cookies">'
        "The oldest bakery in the US still makes the country's oldest cookies</a>"
        '<a href="/usingthebbc/cookies/">Cookies</a>'
    )
    facts = analyze_page(html, "https://www.bbc.com/", {}, [])
    assert facts["cookie_policy_url"] == "https://www.bbc.com/usingthebbc/cookies/"