"""The release workflow stages every operator-documentation update."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

DOCS = ("README.md", "docs/installation.md")



def test_release_workflow_commits_installation_reference_updates():
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    add = next(line for line in workflow.splitlines() if "git add core/config/" in line)
    assert all(name in add.split() for name in DOCS)

