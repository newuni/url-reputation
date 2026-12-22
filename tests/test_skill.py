from pathlib import Path

SKILL = Path(".agents/skills/url-reputation/SKILL.md")


def test_skill_exists_and_frontmatter_matches_dir():
    text = SKILL.read_text()
    assert text.startswith("---\nname: url-reputation\n")
    desc = next(line for line in text.splitlines() if line.startswith("description:"))
    assert len(desc) < 160  # OpenClaw discovery limit
    assert "Clawdbot" not in text and "clawdbot" not in text.lower()


def test_skill_documents_keyless_default():
    text = SKILL.read_text()
    for src in ("openphish", "dns_sinkhole", "dnsbl", "urlscan"):
        assert src in text
    assert "no API keys" in text
