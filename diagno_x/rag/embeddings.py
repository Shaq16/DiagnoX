"""
Embedding function wrapper for DiagnoX RAG system.

Uses ChromaDB's built-in default embedding function so no
additional model downloads are required.
"""

from typing import Any

from chromadb.utils.embedding_functions import DefaultEmbeddingFunction


class DiagnoXEmbeddingFunction:
    """Wrapper around ChromaDB's DefaultEmbeddingFunction.

    Provides a consistent interface for generating embeddings
    across the DiagnoX RAG system. Uses ChromaDB's built-in
    all-MiniLM-L6-v2 model (downloaded automatically on first use).

    Example:
        >>> ef = DiagnoXEmbeddingFunction()
        >>> embeddings = ef(["sql injection attack"])
    """

    def __init__(self) -> None:
        """Initialize the embedding function."""
        self._ef = DefaultEmbeddingFunction()

    def __call__(self, input: list[str]) -> list[list[float]]:
        """Generate embeddings for a list of texts.

        Args:
            input: List of text strings to embed.

        Returns:
            List of embedding vectors (list of floats).
        """
        return self._ef(input)

    def embed_query(self, query: str) -> list[float]:
        """Embed a single query string."""
        return self._ef([query])[0]

    def embed_documents(self, documents: list[str]) -> list[list[float]]:
        """Embed a list of text documents."""
        return self._ef(documents)

    def name(self) -> str:
        """Return the name of this embedding function."""
        return "diagno_x_default_embeddings"


def get_embedding_function() -> DiagnoXEmbeddingFunction:
    """Factory function to get the standard embedding function.

    Returns:
        A DiagnoXEmbeddingFunction instance.
    """
    return DiagnoXEmbeddingFunction()
