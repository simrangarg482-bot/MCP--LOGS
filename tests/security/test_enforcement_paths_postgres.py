"""P6 on real PostgreSQL, the paths above the store: hybrid search as the agents
call it, growing result limits, the exact fallback, reranker input and the
citations of an answer. Same planted world as `test_enforcement_postgres.py`.

The embedding model, the language model and the cross-encoder are fakes; the
fake cross-encoder records every text it is asked to score.
"""

from __future__ import annotations

import re

import pytest
from langchain_core.messages import AIMessage

from app.agents import access as agent_access
from app.agents import service as agents_service
from app.agents.retrieval import reranking
from app.retrieval import service as retrieval_service
from app.retrieval.pgvector import telemetry
from app.shared.config.settings import get_settings
from tests.database.test_roles_migration_postgres import _fetch, pytestmark  # noqa: F401
from tests.security.test_enforcement_postgres import (  # noqa: F401  (fixture)
    GENERAL,
    SCOPES,
    _forbidden,
    enforced,
    expected,
    found,
)
from tests.security.world import QUERY


async def _search(app, who, fn, **kwargs):
    async def run(session, actor):
        filters = await agent_access.search_filters(session, actor, permission_codes=actor.permissions)
        return await fn(session, QUERY, filters, kwargs.pop("top_k", 100), **kwargs)

    return await app.call(who, run)


@pytest.mark.parametrize("who", list(SCOPES))
async def test_hybrid_search_returns_exactly_what_may_be_read(enforced, who) -> None:
    fused = await _search(enforced, who, retrieval_service.search)
    assert found(fused) == expected(who, GENERAL), f"{who} all collections"

    signals = await _search(enforced, who, retrieval_service.search_with_signals)
    assert found(signals.chunks) == expected(who, GENERAL), f"{who} with signals"
    assert (signals.top_dense_similarity is None) is (not expected(who, GENERAL))

    for collection in (*GENERAL, "incidents"):
        results = await _search(
            enforced, who, retrieval_service.search, collection=collection, include_metadata=True
        )
        assert found(results) == expected(who, (collection,)), f"{who} {collection}"
        # nothing about another project arrives through the attached metadata either
        assert not [m for m in _forbidden(who) if m in str([r.metadata for r in results])]


@pytest.mark.parametrize("who", ["knows_a", "restricted_b", "a_only"])
async def test_growing_the_result_limit_never_widens_access(enforced, who) -> None:
    permitted = found(await _search(enforced, who, retrieval_service.search))
    previous = 0
    for top_k in (1, 2, 3, 5, 8, 13, 100):
        results = await _search(enforced, who, retrieval_service.search, top_k=top_k)
        assert found(results) <= permitted, (who, top_k)
        assert len(results) == min(top_k, len(permitted)), (who, top_k)
        assert len(results) >= previous
        previous = len(results)


@pytest.mark.parametrize("top_k,falls_back", [(1, False), (100, True)])
async def test_both_the_approximate_and_the_exact_pass_are_restricted(
    enforced, monkeypatch, top_k, falls_back
) -> None:
    fallbacks: list[str] = []
    monkeypatch.setattr(telemetry, "record_exact_fallback", lambda **kw: fallbacks.append(kw["path"]))
    for collection in (None, "documentation"):
        results = await _search(
            enforced, "knows_a", retrieval_service.search, top_k=top_k, collection=collection
        )
        assert results and found(results) <= expected("knows_a", GENERAL)
    assert bool(fallbacks) is falls_back, fallbacks


class _CitingLLM:
    """Answers from the numbered context and cites every item of it."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def with_config(self, *args, **kwargs):
        return self

    async def ainvoke(self, messages, *args, **kwargs):
        text = "\n".join(str(getattr(m, "content", m)) for m in messages)
        self.prompts.append(text)
        if "VERDICT: SUFFICIENT" in text:  # the evidence check that precedes generation
            return AIMessage(content="VERDICT: SUFFICIENT")
        if "ONLY the numbered" in text:
            numbers = sorted({int(n) for n in re.findall(r"^\[(\d+)\]", text, flags=re.MULTILINE)})
            return AIMessage(content=f"Checkout failure {''.join(f'[{n}]' for n in numbers)}.")
        return AIMessage(content="yes" if "yes" in text.lower() else "ok")


@pytest.mark.parametrize("who", ["knows_a", "restricted_b"])
async def test_reranker_input_citations_and_prompts_hold_only_permitted_text(
    enforced, monkeypatch, who
) -> None:
    scored: list[str] = []

    class Model:
        def predict(self, pairs):
            scored.extend(content for _query, content in pairs)
            return [5.0 for _ in pairs]

    llm = _CitingLLM()
    settings = get_settings()
    monkeypatch.setattr(settings, "agent_reranking_enabled", True)
    monkeypatch.setattr(settings, "confidence_threshold", 0.0)  # take the answer route
    monkeypatch.setattr(reranking, "_get_model", lambda: Model())
    monkeypatch.setattr("app.agents.service.get_llm", lambda: llm)

    response = await enforced.call(
        who, lambda s, a: agents_service.answer_question(s, QUERY, None, a)
    )

    assert scored, "the reranker was not exercised"
    assert response.route_taken == "answer" and response.citations, response
    forbidden = _forbidden(who)
    for label, payload in (
        ("reranker input", " ".join(scored)),
        ("prompts", " ".join(llm.prompts)),
        ("response", response.model_dump_json()),
    ):
        assert not [m for m in forbidden if m in payload], f"{who} {label}"
    readable = {
        row["document_id"]
        for table in ("documentation", "code", "conversations")
        for row in await _fetch(
            enforced.database, f"SELECT document_id, content FROM {table}_chunks"
        )
        if any(marker in row["content"] for marker in expected(who, GENERAL))
    }
    assert {c.document_id for c in response.citations} <= readable
