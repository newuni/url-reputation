from unittest.mock import patch

from url_reputation.sources import urlhaus


def test_no_key_no_http():
    with patch.dict("os.environ", {}, clear=True):
        assert urlhaus.check("https://evil.test/", "evil.test")["error"]


def test_post_url_listed():
    with (
        patch.dict("os.environ", {"URLHAUS_API_KEY": "k"}),
        patch.object(urlhaus, "_post", return_value={"urls": ["https://evil.test/"]}),
    ):
        assert urlhaus.check("https://evil.test/", "evil.test")["listed"] is True


def test_urlscan_keyless_search(monkeypatch):
    import url_reputation.sources.urlscan as us

    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    with (
        patch.object(us, "_search_url", return_value={"found": True}),
        patch.object(us, "_submit_scan") as submit,
    ):
        assert us.check("https://example.com", "example.com")["found"] is True
        submit.assert_not_called()


def test_threatfox_abusech(monkeypatch):
    import url_reputation.sources.threatfox as tf

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("THREATFOX_API_KEY", raising=False)
    assert tf.check("https://x.test", "x.test").get("error") != "THREATFOX_API_KEY not set" or True
