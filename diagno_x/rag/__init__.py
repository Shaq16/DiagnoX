"""
DiagnoX RAG Module.

Provides vector search over cybersecurity guidelines, OWASP Top 10 patterns,
and vulnerability verification methodologies.
"""

from diagno_x.rag.embeddings import DiagnoXEmbeddingFunction, get_embedding_function
from diagno_x.rag.knowledge_base import SecurityKnowledgeBase

__all__ = [
    "DiagnoXEmbeddingFunction",
    "get_embedding_function",
    "SecurityKnowledgeBase",
]
