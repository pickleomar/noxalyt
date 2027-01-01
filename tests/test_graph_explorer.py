"""Knowledge Graph Explorer snapshots, filters, expansion, and projection tests."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.knowledge import (
    InMemoryKnowledgeGraph,
    ObservedEntity,
    ObservedRelationship,
    ingest_directory,
)
from noxalyt.knowledge.explorer import (
    GraphNotFoundError,
    GraphValidationError,
    KnowledgeGraphExplorer,
)
from noxalyt.knowledge.projection import project_events, project_jsonl_files


T1 = "2027-01-01T10:00:00Z"
T2 = "2027-01-01T10:05:00Z"
T3 = "2027-01-01T10:10:00Z"


def sample_events():
    return [
        {
            "event_id": "evt-ssh-1",
            "timestamp": T1,
            "service": "ssh",
            "host": "ssh-server",
            "source_ip": "10.0.0.5",
            "username": "alice",
            "outcome": "success",
            "raw_ref": {"path": "data/samples/ssh/raw/login-sequence.txt", "line": 1},
            "raw_payload": "password=never-copy-this",
            "command": "cat /etc/shadow",
        },
        {
            "event_id": "evt-ssh-2",
            "timestamp": T2,
            "service": "ssh",
            "host": "ssh-server",
            "source_ip": "10.0.0.5",
            "username": "bob",
            "outcome": "failed",
            "raw_ref": {"path": "data/samples/ssh/raw/login-sequence.txt", "line": 3},
            "body": "raw body must not be projected",
        },
        {
            "event_id": "evt-nginx-1",
            "timestamp": T1,
            "service": "web-nginx",
            "host": "web-nginx",
            "source_ip": "10.0.0.9",
            "request_id": "req-1",
            "event_type": "http_access",
            "raw_ref": {"path": "data/local/web/raw/nginx.jsonl", "line": 1},
        },
        {
            "event_id": "evt-web-1",
            "timestamp": T2,
            "service": "web-app",
            "host": "web-app",
            "username": "carol",
            "request_id": "req-1",
            "event_type": "login_success",
            "raw_ref": {"path": "data/local/web/raw/app.jsonl", "line": 2},
        },
    ]


class GraphExplorerTests(unittest.TestCase):
    def setUp(self):
        self.graph = InMemoryKnowledgeGraph()
        self.graph.ingest_corpus(
            ingest_directory(
                ROOT / "data/knowledge/sources",
                created_at="2026-12-24T00:00:00+00:00",
            )
        )
        self.entities = [
            ObservedEntity(
                "account", "account:alice", "alice", ("evt-1",),
                T1, T2,
                {"privileged": True, "department": "soc"},
                ("data/samples/ssh/raw/login-sequence.txt:1",),
            ),
            ObservedEntity(
                "ip", "ip:10.0.0.5", "10.0.0.5", ("evt-1",), T1, T1,
                {"source": "edge"}, (),
            ),
            ObservedEntity("host", "host:h1", "h1", ("evt-1",), T1, T1, {"os": "linux"}, ()),
            ObservedEntity("host", "host:h2", "h2", ("evt-2",), T2, T2, {"os": "linux"}, ()),
            ObservedEntity("role", "role:admin", "admin", ("evt-2",), T2, T2, {"privileged": True}, ()),
        ]
        self.relationships = [
            ObservedRelationship(
                "ip:10.0.0.5", "authenticated_as", "account:alice", ("evt-1",),
                ("data/samples/ssh/raw/login-sequence.txt:1",), T1,
                properties={"outcome": "success", "event_count": 2},
                first_seen=T1, last_seen=T2,
            ),
            ObservedRelationship(
                "account:alice", "authenticated_on", "host:h1", ("evt-1",), (), T1,
                properties={"service": "ssh"},
            ),
            ObservedRelationship(
                "account:alice", "authenticated_on", "host:h2", ("evt-2",), (), T2,
                properties={"service": "ssh"},
            ),
            ObservedRelationship(
                "account:alice", "assigned_role", "role:admin", ("evt-2",), (), T2,
                properties={"source": "iam"},
            ),
        ]
        self.graph.ingest_observed("case:1", self.entities, self.relationships)
        self.explorer = KnowledgeGraphExplorer(self.graph)

    def test_snapshot_has_stable_ids_fields_and_provenance(self):
        snapshot = self.explorer.snapshot()
        self.assertFalse(snapshot.truncated)
        nodes = snapshot.node_map()
        self.assertIn("observed:account:alice", nodes)
        self.assertIn("observed:host:h1", nodes)
        self.assertIn("reference:T1110", nodes)
        self.assertTrue(any(node.entity_type == "Document" and node.id.startswith("document:") for node in snapshot.nodes))
        alice = nodes["observed:account:alice"]
        self.assertEqual(alice.properties["department"], "soc")
        self.assertEqual(alice.first_seen, T1)
        self.assertEqual(alice.last_seen, T2)
        self.assertEqual(alice.source_refs, ("data/samples/ssh/raw/login-sequence.txt:1",))
        observed_edges = [edge for edge in snapshot.relationships if edge.scope == "observed"]
        self.assertEqual(len(observed_edges), 4)
        self.assertTrue(all(edge.id.startswith("rel_") for edge in observed_edges))
        self.assertTrue(all(not edge.id.startswith("e") for edge in observed_edges))
        auth = next(edge for edge in observed_edges if edge.type == "AUTHENTICATED_AS")
        self.assertEqual(auth.source_id, "observed:ip:10.0.0.5")
        self.assertEqual(auth.target_id, "observed:account:alice")
        self.assertEqual(auth.properties["outcome"], "success")
        self.assertEqual(auth.first_seen, T1)
        self.assertEqual(auth.last_seen, T2)
        self.assertEqual(auth.evidence_ids, ("evt-1",))

        observed_only = self.explorer.snapshot(scope="observed")
        self.assertTrue(all(node.scope == "observed" for node in observed_only.nodes))
        reference_only = self.explorer.snapshot(scope="reference")
        self.assertTrue(all(node.scope == "reference" for node in reference_only.nodes))
        self.assertTrue(all(edge.scope == "reference" for edge in reference_only.relationships))

        output = json.dumps([
            self.explorer.catalog(),
            self.explorer.search_entities("alice"),
            self.explorer.get_entity("observed:account:alice"),
            self.explorer.expand(["observed:account:alice"]),
        ], sort_keys=True)
        self.assertNotIn("elementId", output)
        self.assertNotIn("element_id", output)

    def test_rejects_unsafe_or_invalid_observed_fields(self):
        from noxalyt.knowledge import KnowledgeGraphError

        base = [ObservedEntity("host", "host:x", "x", ("evt-x",))]
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case:x",
                [ObservedEntity("host", "host:y", "y", ("evt-y",), properties={"note": "password: supersecret"})],
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case:x",
                [ObservedEntity("host", "host:z", "z", ("evt-z",), first_seen="not-a-time")],
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case:x", base,
                [ObservedRelationship("host:x", "connected_to", "host:x", ("evt-x",), (), "2027-01-01T10:00:00")],
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case:x",
                [ObservedEntity("host", "host:x", "x", ("evt-x",), properties={"nested": {"bad": True}})],
            )

    def test_search_filters_pagination_and_properties(self):
        result = self.explorer.search_entities("alice")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["items"][0]["id"], "observed:account:alice")
        self.assertEqual(result["items"][0]["degree"]["total"], 4)
        self.assertEqual(result["items"][0]["properties"]["department"], "soc")

        filtered = self.explorer.search_entities(
            "", types=["Host"], properties={"os": "linux"}, scope="observed"
        )
        self.assertEqual({item["id"] for item in filtered["items"]}, {"observed:host:h1", "observed:host:h2"})

        privileged = self.explorer.search_entities(
            "", types=["Account", "Role"], properties={"privileged": "true"}
        )
        self.assertEqual(
            {item["id"] for item in privileged["items"]},
            {"observed:account:alice", "observed:role:admin"},
        )

        time_bounded = self.explorer.search_entities(
            "", scope="observed", time_from="2027-01-01T10:04:00Z", time_to="2027-01-01T10:06:00Z"
        )
        self.assertEqual(
            {item["id"] for item in time_bounded["items"]},
            {"observed:account:alice", "observed:host:h2", "observed:role:admin"},
        )
        page = self.explorer.search_entities("", scope="observed", limit=2, offset=1)
        self.assertEqual(len(page["items"]), 2)
        self.assertEqual(page["total"], 5)

        with self.assertRaises(GraphValidationError):
            self.explorer.search_entities("", limit=0)
        with self.assertRaises(GraphValidationError):
            self.explorer.search_entities("", time_from="bad-time")
        with self.assertRaises(GraphValidationError):
            self.explorer.search_entities(
                "", time_from="2027-01-01T11:00:00Z", time_to="2027-01-01T10:00:00Z"
            )
        with self.assertRaises(GraphValidationError):
            self.explorer.search_entities("", properties={"bad key!": "x"})

    def test_entity_relationships_and_provenance(self):
        detail = self.explorer.get_entity("observed:account:alice", scope="observed")
        self.assertEqual(detail["entity"]["name"], "alice")
        self.assertEqual(detail["relationship_total"], 4)
        types = {item["type"] for item in detail["relationships"]}
        self.assertEqual(types, {"AUTHENTICATED_AS", "AUTHENTICATED_ON", "ASSIGNED_ROLE"})
        edge = next(item for item in detail["relationships"] if item["type"] == "AUTHENTICATED_AS")
        self.assertEqual(edge["source"]["name"], "10.0.0.5")
        self.assertEqual(edge["target"]["name"], "alice")
        self.assertEqual(edge["evidence_ids"], ["evt-1"])
        self.assertEqual(edge["properties"]["event_count"], 2)

        listed = self.explorer.list_relationships(
            "observed:account:alice", direction="out", types=["authenticated_on"],
            scope="observed", limit=1,
        )
        self.assertEqual(listed["total"], 2)
        self.assertEqual(len(listed["items"]), 1)
        filtered = self.explorer.list_relationships(
            "observed:account:alice", scope="observed",
            properties={"service": "ssh"}, time_from=T2, time_to=T2,
        )
        self.assertEqual([item["target_id"] for item in filtered["items"]], ["observed:host:h2"])

        auth = next(item for item in detail["relationships"] if item["type"] == "AUTHENTICATED_AS")
        fetched = self.explorer.get_relationship(auth["id"])
        self.assertEqual(fetched["id"], auth["id"])
        with self.assertRaises(GraphNotFoundError):
            self.explorer.get_relationship("rel_missing")
        with self.assertRaises(GraphNotFoundError):
            self.explorer.get_entity("observed:missing", scope="observed")
        with self.assertRaises(GraphValidationError):
            self.explorer.list_relationships("observed:account:alice", direction="sideways")

    def test_expand_depth_direction_filters_and_limits(self):
        expanded = self.explorer.expand(
            ["observed:account:alice"], depth=2, direction="both", scope="observed"
        )
        self.assertFalse(expanded["truncated"])
        self.assertEqual(expanded["counts"], {"nodes": 5, "relationships": 4})
        self.assertEqual(
            {node["id"] for node in expanded["nodes"]},
            {
                "observed:account:alice", "observed:ip:10.0.0.5",
                "observed:host:h1", "observed:host:h2", "observed:role:admin",
            },
        )
        one_hop_out = self.explorer.expand(
            ["observed:account:alice"], depth=1, direction="out",
            relationship_types=["AUTHENTICATED_ON"], scope="observed",
        )
        self.assertEqual(one_hop_out["counts"]["relationships"], 2)
        self.assertEqual(
            {node["id"] for node in one_hop_out["nodes"]},
            {"observed:account:alice", "observed:host:h1", "observed:host:h2"},
        )
        filtered = self.explorer.expand(
            ["observed:account:alice"], depth=1, direction="out", scope="observed",
            properties={"service": "ssh"}, entity_types=["Host"],
        )
        self.assertEqual(filtered["counts"]["relationships"], 2)

        tiny = self.explorer.expand(
            ["observed:account:alice"], depth=1, scope="observed", max_nodes=2, max_edges=1
        )
        self.assertTrue(tiny["truncated"])
        self.assertLessEqual(tiny["counts"]["nodes"], 2)
        self.assertLessEqual(tiny["counts"]["relationships"], 1)

        with self.assertRaises(GraphNotFoundError):
            self.explorer.expand(["observed:missing"])
        with self.assertRaises(GraphValidationError):
            self.explorer.expand(["observed:account:alice"], depth=4)
        with self.assertRaises(GraphValidationError):
            self.explorer.expand([], depth=1)

    def test_catalog_and_connected_entities(self):
        catalog = self.explorer.catalog()
        self.assertEqual(catalog["totals"]["truncated"], False)
        scopes = {item["scope"] for item in catalog["entity_types"]}
        self.assertEqual(scopes, {"observed", "reference"})
        observed_types = {item["type"]: item["count"] for item in catalog["entity_types"] if item["scope"] == "observed"}
        self.assertEqual(observed_types["Account"], 1)
        self.assertEqual(observed_types["Host"], 2)
        connected = self.explorer.connected_entities(scope="observed", limit=3)
        top = connected["items"][0]
        self.assertEqual(top["id"], "observed:account:alice")
        self.assertEqual(top["degree"], {"in": 1, "out": 3, "total": 4})
        self.assertEqual(connected["total"], 5)
        hosts_only = self.explorer.connected_entities(scope="observed", types=["Host"])
        self.assertEqual({item["type"] for item in hosts_only["items"]}, {"Host"})

    def test_projection_is_normalized_and_evidence_backed(self):
        entities, relationships = project_events("case:proj", sample_events())
        by_key = {entity.key: entity for entity in entities}
        self.assertIn("host:ssh-server", by_key)
        self.assertIn("account:alice", by_key)
        self.assertIn("ip:10.0.0.5", by_key)
        self.assertIn("ip:10.0.0.9", by_key)
        serialized = json.dumps([entity.__dict__ for entity in entities] + [rel.__dict__ for rel in relationships]).lower()
        self.assertNotIn("never-copy-this", serialized)
        self.assertNotIn("etc/shadow", serialized)
        self.assertNotIn("raw body", serialized)
        self.assertNotIn("raw_payload", serialized)
        for entity in entities:
            self.assertTrue(entity.evidence_ids)
            self.assertIsNotNone(entity.first_seen)
        runs = {(rel.source_key, rel.relationship_type, rel.target_key): rel for rel in relationships}
        auth_source = runs[("ip:10.0.0.5", "authenticated_as", "account:alice")]
        self.assertEqual(auth_source.properties["event_count"], 1)
        self.assertEqual(auth_source.evidence_ids, ("evt-ssh-1",))
        failed = runs[("ip:10.0.0.5", "failed_authentication", "account:bob")]
        self.assertEqual(failed.properties["outcome"], "failed")
        web_auth = runs[("ip:10.0.0.9", "authenticated_as", "account:carol")]
        self.assertEqual(web_auth.evidence_ids, ("evt-web-1",))
        self.assertIn(("ip:10.0.0.9", "connected_to", "host:web-app"), runs)
        self.assertEqual(
            project_events("case:proj", sample_events())[0][0].key,
            entities[0].key,
        )

    def test_projection_orders_variable_width_timestamps_chronologically(self):
        events = [
            {
                "event_id": "evt-late",
                "timestamp": "2027-01-01T20:35:36.291319Z",
                "service": "web-nginx",
                "host": "web-nginx",
                "source_ip": "10.0.0.9",
                "event_type": "http_access",
                "raw_ref": {"path": "data/local/web/raw/nginx.jsonl", "line": 2},
            },
            {
                "event_id": "evt-early",
                "timestamp": "2027-01-01T20:35:36Z",
                "service": "web-nginx",
                "host": "web-nginx",
                "source_ip": "10.0.0.9",
                "event_type": "http_access",
                "raw_ref": {"path": "data/local/web/raw/nginx.jsonl", "line": 1},
            },
        ]
        entities, relationships = project_events("case:timestamps", events)
        ip = next(entity for entity in entities if entity.key == "ip:10.0.0.9")
        self.assertEqual(ip.first_seen, "2027-01-01T20:35:36Z")
        self.assertEqual(ip.last_seen, "2027-01-01T20:35:36.291319Z")
        graph = InMemoryKnowledgeGraph()
        self.assertEqual(
            graph.ingest_observed("case:timestamps", entities, relationships),
            {"entities": len(entities), "relationships": len(relationships)},
        )

    def test_projection_accepts_large_evidence_backed_provenance_sets(self):
        events = [
            {
                "event_id": f"evt-bulk-{index}",
                "timestamp": f"2027-01-01T10:00:{index % 60:02d}Z",
                "service": "web-app",
                "host": "web-app",
                "source_ip": "10.0.0.9",
                "username": "bulk-user",
                "event_type": "login_success",
                "outcome": "success",
                "raw_ref": {"path": "data/local/web/raw/application.jsonl", "line": index + 1},
            }
            for index in range(100)
        ]
        entities, relationships = project_events("case:bulk", events)
        host = next(entity for entity in entities if entity.key == "host:web-app")
        self.assertEqual(len(host.source_refs), 100)
        graph = InMemoryKnowledgeGraph()
        summary = graph.ingest_observed("case:bulk", entities, relationships)
        self.assertEqual(summary["entities"], len(entities))
        self.assertEqual(summary["relationships"], len(relationships))

    def test_projection_real_normalized_sample_without_raw_values(self):
        entities, relationships = project_jsonl_files(
            "case:sample", [ROOT / "data/samples/ssh/normalized/ssh-events.jsonl"]
        )
        self.assertTrue(entities)
        self.assertTrue(relationships)
        self.assertTrue(all(entity.evidence_ids for entity in entities))
        self.assertTrue(all(rel.evidence_ids for rel in relationships))
        self.assertTrue(all(rel.first_seen for rel in relationships))
        combined = json.dumps([entity.__dict__ for entity in entities]).lower()
        self.assertNotIn("accepted password", combined)
        self.assertNotIn("raw_sha256", combined)


if __name__ == "__main__":
    unittest.main()
