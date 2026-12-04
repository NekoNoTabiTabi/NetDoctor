"""Small offline keyword retrieval over the team's editable project notes."""
from __future__ import annotations
import re
from pathlib import Path

DEFAULT_KNOWLEDGE_PATH = Path(__file__).resolve().parent.parent / "docs" / "project_knowledge.md"
_STOP = {"the", "a", "an", "is", "are", "do", "does", "how", "what", "why", "it", "our", "we", "you", "this", "that", "and", "to", "of", "in", "for", "from", "on", "color", "colour", "feature", "features", "tool", "tools", "project", "team", "experience", "application", "app", "add", "added", "use", "used", "using", "work", "works", "working"}


def _tokens(value: str) -> set[str]:
    return {x for x in re.findall(r"[a-z0-9]+", value.lower()) if len(x) > 1 and x not in _STOP}


def retrieve_answer(question: str, path: Path | str = DEFAULT_KNOWLEDGE_PATH) -> str:
    text = Path(path).read_text(encoding="utf-8")
    entries = re.split(r"(?=^## Q: )", text, flags=re.M)
    q_tokens = _tokens(question)
    best, best_score = None, 0
    for entry in entries:
        if not entry.startswith("## Q: "):
            continue
        header, _, body = entry.partition("\n")
        tokens = _tokens(header + " " + body)
        score = len(q_tokens & tokens)
        if score > best_score:
            best, best_score = body.strip(), score
    return best if best and best_score >= 1 else "I don't have that in our notes."
