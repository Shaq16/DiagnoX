"""
Security Knowledge Base (Agentic RAG) for DiagnoX.

Integrates ChromaDB to store, index, and retrieve curated cybersecurity knowledge,
OWASP vulnerability remediation guides, and penetration testing methodologies.
Provides contextual grounding for the agent's planning, hypothesis formation,
and verification loops.
"""

import logging
from pathlib import Path
from typing import Any, Optional

import chromadb
from chromadb.config import Settings as ChromaSettings
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

from diagno_x.config import settings

logger = logging.getLogger("diagno_x.rag.knowledge_base")


class SecurityKnowledgeBase:
    """Vector database-backed security knowledge base for agentic RAG."""

    def __init__(
        self,
        persist_directory: Optional[str] = None,
        collection_name: str = "security_knowledge",
    ) -> None:
        """Initialize ChromaDB client and embedding function."""
        self.persist_directory = Path(persist_directory or settings.chroma_full_path)
        self.persist_directory.mkdir(parents=True, exist_ok=True)
        self.collection_name = collection_name
        self.embedding_fn = DefaultEmbeddingFunction()

        self._client = chromadb.PersistentClient(
            path=str(self.persist_directory),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        self._collection = self._client.get_or_create_collection(
            name=self.collection_name,
            embedding_function=self.embedding_fn,
        )

    def initialize(self) -> int:
        """Load knowledge documents from markdown files and populate ChromaDB if empty.

        Returns:
            Number of chunks loaded or already present.
        """
        existing_count = self._collection.count()
        if existing_count > 0:
            logger.info(f"Knowledge base already initialized with {existing_count} chunks.")
            return existing_count

        docs_dir = Path(__file__).parent / "security_knowledge"
        if not docs_dir.exists():
            logger.warning(f"Security knowledge directory not found: {docs_dir}")
            return 0

        chunks_added = 0
        doc_files = list(docs_dir.glob("*.md"))

        documents = []
        metadatas = []
        ids = []

        for doc_file in doc_files:
            try:
                content = doc_file.read_text(encoding="utf-8")
                # Split document into logical section chunks by headers
                sections = self._chunk_markdown(content, source_name=doc_file.stem)
                for i, chunk in enumerate(sections):
                    doc_id = f"{doc_file.stem}_chunk_{i}"
                    documents.append(chunk["text"])
                    metadatas.append(chunk["metadata"])
                    ids.append(doc_id)
            except Exception as e:
                logger.error(f"Failed to load knowledge document {doc_file}: {e}")

        if documents:
            self._collection.add(
                documents=documents,
                metadatas=metadatas,
                ids=ids,
            )
            chunks_added = len(documents)
            logger.info(f"Indexed {chunks_added} security knowledge chunks into ChromaDB.")

        return chunks_added

    def _chunk_markdown(self, text: str, source_name: str) -> list[dict[str, Any]]:
        """Split markdown content into contextual chunks of roughly 500-1000 characters."""
        lines = text.split("\n")
        chunks: list[dict[str, Any]] = []
        current_chunk: list[str] = []
        current_header = source_name
        current_size = 0

        for line in lines:
            if line.startswith("#"):
                # Header encountered: flush existing chunk if large enough
                if current_size > 200:
                    chunk_text = "\n".join(current_chunk).strip()
                    if chunk_text:
                        chunks.append({
                            "text": chunk_text,
                            "metadata": {"source": source_name, "section": current_header},
                        })
                    current_chunk = []
                    current_size = 0
                current_header = line.lstrip("#").strip()

            current_chunk.append(line)
            current_size += len(line) + 1

            if current_size >= 800:
                chunk_text = "\n".join(current_chunk).strip()
                if chunk_text:
                    chunks.append({
                        "text": chunk_text,
                        "metadata": {"source": source_name, "section": current_header},
                    })
                current_chunk = []
                current_size = 0

        if current_chunk:
            chunk_text = "\n".join(current_chunk).strip()
            if chunk_text:
                chunks.append({
                    "text": chunk_text,
                    "metadata": {"source": source_name, "section": current_header},
                })

        return chunks

    def query(self, query_text: str, n_results: int = 4) -> list[dict[str, Any]]:
        """Query the security knowledge base using semantic search.

        Args:
            query_text: Natural language security question or category keyword.
            n_results: Maximum number of chunks to return.

        Returns:
            List of dictionaries with 'text', 'metadata', and 'distance'.
        """
        try:
            results = self._collection.query(
                query_texts=[query_text],
                n_results=min(n_results, max(1, self._collection.count())),
            )
            hits = []
            if results and results.get("documents"):
                docs = results["documents"][0]
                metas = results.get("metadatas", [[]])[0]
                dists = results.get("distances", [[]])[0] if results.get("distances") else [0.0] * len(docs)

                for doc, meta, dist in zip(docs, metas, dists):
                    hits.append({
                        "text": doc,
                        "metadata": meta,
                        "distance": dist,
                    })
            return hits
        except Exception as e:
            logger.error(f"Error querying knowledge base: {e}")
            return []

    def get_relevant_context(self, vulnerability_category: str) -> str:
        """Convenience method returning a synthesized string of relevant knowledge."""
        hits = self.query(vulnerability_category, n_results=3)
        if not hits:
            return f"No specialized knowledge found for category: {vulnerability_category}"
        return "\n\n---\n\n".join(h["text"] for h in hits)

    # ------------------------------------------------------------------ #
    #  Agentic retrieval: the agent controls the query, grades the
    #  relevance of what comes back, and re-queries / falls back when the
    #  retrieved context is weak. Returns both the context and a retrieval
    #  log so the decision is observable in the agent trace.
    # ------------------------------------------------------------------ #

    #: ChromaDB's default embedding model returns squared-L2 distances in
    #: roughly [0, 2] for normalised vectors. Lower = more relevant. A hit
    #: at or below this threshold is treated as relevant.
    RELEVANCE_DISTANCE_THRESHOLD: float = 1.15

    def agentic_retrieve(
        self,
        query_text: str,
        n_results: int = 3,
        fallback_query: Optional[str] = None,
    ) -> dict[str, Any]:
        """Retrieve knowledge the way an agent should: query, grade, re-query.

        1. Run the agent-formed query.
        2. Grade relevance using the best hit's distance.
        3. If the result set is empty or graded weak, reformulate once with a
           broader fallback query and re-grade.

        Args:
            query_text: The query the agent decided to issue.
            n_results: Number of chunks to retrieve.
            fallback_query: Broader query to try if the first result is weak.
                            Defaults to a generic OWASP web-security query.

        Returns:
            Dict with 'context' (str), 'hits' (list), and 'log' (dict describing
            the query, grading decision, and any re-query) for observability.
        """
        fallback_query = fallback_query or (
            "OWASP top 10 web application vulnerabilities testing and remediation"
        )

        def _best_distance(hits: list[dict[str, Any]]) -> float:
            dists = [h.get("distance") for h in hits if h.get("distance") is not None]
            return min(dists) if dists else float("inf")

        # Step 1 + 2: initial query and relevance grading
        hits = self.query(query_text, n_results=n_results)
        best = _best_distance(hits)
        relevant = bool(hits) and best <= self.RELEVANCE_DISTANCE_THRESHOLD

        log: dict[str, Any] = {
            "query": query_text,
            "n_hits": len(hits),
            "best_distance": round(best, 4) if best != float("inf") else None,
            "relevant": relevant,
            "requeried": False,
            "fallback_query": None,
            "grade": "relevant" if relevant else "weak",
        }

        # Step 3: re-query with a broader formulation when context is weak
        if not relevant:
            log["requeried"] = True
            log["fallback_query"] = fallback_query
            fb_hits = self.query(fallback_query, n_results=n_results)
            fb_best = _best_distance(fb_hits)
            # Keep whichever set is stronger (lower distance).
            if fb_hits and (not hits or fb_best < best):
                hits = fb_hits
                best = fb_best
            log["best_distance_after_requery"] = round(best, 4) if best != float("inf") else None
            log["grade"] = "relevant" if best <= self.RELEVANCE_DISTANCE_THRESHOLD else "weak-after-requery"

        context = "\n\n---\n\n".join(h["text"] for h in hits) if hits else ""
        return {"context": context, "hits": hits, "log": log}
