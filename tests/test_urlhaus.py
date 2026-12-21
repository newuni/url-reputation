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
