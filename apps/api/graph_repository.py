"""Lazy environment-backed Neo4j repository for read-only graph surfaces."""

from __future__ import annotations

import os
from threading import Lock


class LazyNeo4jSnapshotRepository:
    """Create the Neo4j driver only when a graph request actually arrives."""

    def __init__(
        self,
        uri: str,
        user: str,
        password: str,
        *,
        database: str = "neo4j",
    ) -> None:
        self.uri = uri
        self.user = user
        self.password = password
        self.database = database
        self._graph = None
        self._lock = Lock()

    @classmethod
    def from_env(cls) -> "LazyNeo4jSnapshotRepository":
        return cls(
            os.environ.get("NOXALYT_NEO4J_URI") or "bolt://127.0.0.1:17687",
            os.environ.get("NOXALYT_NEO4J_USER", "neo4j"),
            os.environ.get("NOXALYT_NEO4J_PASSWORD", "noxalyt-local-dev"),
            database=os.environ.get("NOXALYT_NEO4J_DATABASE", "neo4j"),
        )

    def _connection(self):
        with self._lock:
            if self._graph is None:
                from noxalyt.knowledge.graph import Neo4jKnowledgeGraph

                self._graph = Neo4jKnowledgeGraph(
                    self.uri,
                    self.user,
                    self.password,
                    database=self.database,
                )
            return self._graph

    def snapshot(self, *, max_nodes: int, max_edges: int, scope: str | None = None):
        return self._connection().snapshot(
            max_nodes=max_nodes,
            max_edges=max_edges,
            scope=scope,
        )

    def close(self) -> None:
        with self._lock:
            graph = self._graph
            self._graph = None
        if graph is not None:
            graph.close()


__all__ = ["LazyNeo4jSnapshotRepository"]
