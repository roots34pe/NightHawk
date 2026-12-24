from __future__ import annotations

from pathlib import Path

import yaml


AGENTS_DIR = Path(__file__).resolve().parents[1] / ".claude" / "agents"
EXPECTED_AGENTS = {
    "nighthawk-vulnerability-researcher",
    "nighthawk-linux-privesc-researcher",
    "nighthawk-windows-privesc-researcher",
    "nighthawk-hypothesis-validator",
}
READ_ONLY_TOOLS = {"Read", "Grep", "Glob", "WebSearch", "WebFetch"}


def _read_agent(path: Path) -> tuple[dict[str, object], str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    _, frontmatter, body = text.split("---", 2)
    metadata = yaml.safe_load(frontmatter)
    assert isinstance(metadata, dict)
    return metadata, body


def test_agent_definitions_are_complete_and_read_only() -> None:
    files = sorted(AGENTS_DIR.glob("*.md"))
    assert {path.stem for path in files} == EXPECTED_AGENTS

    for path in files:
        metadata, body = _read_agent(path)
        assert metadata.get("name") == path.stem
        description = metadata.get("description")
        assert isinstance(description, str)
        assert "use proactively" in description.lower()
        assert metadata.get("model") == "inherit"
        assert isinstance(metadata.get("maxTurns"), int)
        assert metadata["maxTurns"] > 0

        raw_tools = metadata.get("tools")
        assert isinstance(raw_tools, str)
        tools = {item.strip() for item in raw_tools.split(",")}
        assert tools
        assert tools <= READ_ONLY_TOOLS
        assert not {"Bash", "Write", "Edit", "NotebookEdit"}.intersection(tools)
        assert len(body) > 300
