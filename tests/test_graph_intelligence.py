"""Deterministic Graph Intelligence rule engine tests."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.graph_intelligence import (
    GraphIntelligenceNotFoundError,
    GraphIntelligenceService,
    GraphIntelligenceValidationError,
    RULES,
)
from noxalyt.knowledge import InMemoryKnowledgeGraph, ObservedEntity, ObservedRelationship


T0 = "2027-01-01T10:00:00Z"
T1 = "2027-01-01T10:01:00Z"
T2 = "2027-01-01T10:02:00Z"
T3 = "2027-01-01T10:03:00Z"
T4 = "2027-01-01T10:04:00Z"
T5 = "2027-01-01T10:05:00Z"
T6 = "2027-01-01T10:06:00Z"
T_LATE = "2027-01-01T12:00:00Z"


class GraphIntelligenceTests(unittest.TestCase):
    def test_rule_catalog_is_explicit_and_versioned(self):
        service = GraphIntelligenceService(InMemoryKnowledgeGraph())
        catalog = service.rule_catalog()
        self.assertEqual(catalog["total"], len(RULES))
        self.assertEqual(catalog["total"], 9)
        ids = {rule["id"] for rule in catalog["items"]}
        self.assertIn("struct.rare_edges", ids)
        self.assertIn("sec.credential_reuse", ids)
        for rule in catalog["items"]:
            self.assertTrue(rule["version"])
            self.assertIn(rule["category"], {"structural", "security"})
            self.assertTrue(rule["parameters"])
            self.assertTrue(rule["data_requirements"])
            self.assertTrue(rule["description"])

    def test_empty_or_missing_graph_returns_insufficient_data_honestly(self):
        service = GraphIntelligenceService(InMemoryKnowledgeGraph())
        result = service.evaluate()
        self.assertEqual(result["items"], [])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["snapshot"]["nodes"], 0)
        for rule in result["rules"]:
            self.assertEqual(rule["status"], "insufficient_data", rule["id"])
            self.assertTrue(rule["reason"])
            self.assertFalse(rule["data_gaps"] == [] and rule["status"] == "matched")

    def _structural_graph(self):
        graph = InMemoryKnowledgeGraph()
        entities = [
            ObservedEntity("ip", "ip:10.0.0.1", "10.0.0.1", ("evt-c1",), T0, T5),
            ObservedEntity("ip", "ip:10.0.0.2", "10.0.0.2", ("evt-c2",), T0, T1),
            ObservedEntity("ip", "ip:10.0.0.3", "10.0.0.3", ("evt-c3",), T0, T1),
        ]
        relationships = []
        for index in range(1, 7):
            entities.append(
                ObservedEntity(
                    "host", f"host:h{index}", f"h{index}",
                    (f"evt-h{index}",), T0, T0,
                )
            )
            relationships.append(
                ObservedRelationship(
                    "ip:10.0.0.1", "connected_to", f"host:h{index}",
                    (f"evt-h{index}",), (), f"2027-01-01T10:0{index}:00Z" if index < 6 else T5,
                    properties={"service": "ssh"},
                )
            )
        relationships.extend([
            ObservedRelationship("ip:10.0.0.2", "connected_to", "host:h1", ("evt-c2",), (), T1),
            ObservedRelationship("ip:10.0.0.3", "connected_to", "host:h2", ("evt-c3",), (), T1),
            ObservedRelationship("ip:10.0.0.2", "communicated_with", "host:h3", ("evt-rare",), (), T1),
        ])
        graph.ingest_observed("case:struct", entities, relationships)
        return graph

    def test_structural_rules_explain_relationships_evidence_counts_and_parameters(self):
        service = GraphIntelligenceService(self._structural_graph())
        result = service.evaluate(scope="observed")
        rules = {rule["id"]: rule for rule in result["rules"]}
        self.assertEqual(rules["struct.rare_edges"]["status"], "matched")
        self.assertEqual(rules["struct.degree_outliers"]["status"], "matched")
        self.assertEqual(rules["struct.bridge_entities"]["status"], "matched")
        self.assertEqual(rules["struct.temporal_bursts"]["status"], "matched")
        for rule in result["rules"]:
            if rule["category"] == "security" and rule["id"] != "sec.cross_boundary_entity":
                self.assertEqual(rule["status"], "insufficient_data")
                self.assertTrue(rule["data_gaps"])
        self.assertEqual(rules["sec.cross_boundary_entity"]["status"], "no_match")

        rare = [item for item in result["items"] if item["rule_id"] == "struct.rare_edges"]
        self.assertTrue(rare)
        rare_type = next(item for item in rare if item["variant"] == "rare_relationship_type")
        self.assertEqual(rare_type["relationships"][0]["type"], "COMMUNICATED_WITH")
        self.assertEqual(rare_type["parameters"], {"max_frequency": 2})
        self.assertEqual(rare_type["counts"]["relationships"], 1)
        self.assertTrue(rare_type["evidence_ids"])
        self.assertIn("rare-edge threshold", rare_type["reasoning"])

        degree = [item for item in result["items"] if item["rule_id"] == "struct.degree_outliers"]
        center = next(item for item in degree if "observed:ip:10.0.0.1" in item["entity_ids"])
        self.assertEqual(center["parameters"]["min_peer_group"], 3)
        self.assertEqual(center["counts"]["degree"], 6)
        self.assertEqual(center["counts"]["relationships"], 6)
        self.assertGreaterEqual(center["counts"]["threshold"], center["parameters"]["min_degree"])
        self.assertTrue(center["relationships"])
        self.assertIn("median degree", center["reasoning"])

        bridges = [item for item in result["items"] if item["rule_id"] == "struct.bridge_entities"]
        self.assertTrue(any("observed:ip:10.0.0.1" in item["entity_ids"] for item in bridges))
        for item in bridges:
            self.assertGreater(item["counts"]["components_after_removal"], 1)
            self.assertGreater(item["counts"]["incident_relationships"], 0)
            self.assertEqual(item["parameters"], {"min_component_size": 3})

        bursts = [item for item in result["items"] if item["rule_id"] == "struct.temporal_bursts"]
        burst = next(item for item in bursts if "observed:ip:10.0.0.1" in item["entity_ids"])
        self.assertGreaterEqual(burst["counts"]["bucket_edges"], 3)
        self.assertGreaterEqual(burst["counts"]["burst_ratio"], 2.0)
        self.assertIn("15-minute UTC bucket", burst["reasoning"])
        self.assertIsNotNone(burst["window"]["from"])
        self.assertIsNotNone(burst["window"]["to"])

        # Repeated evaluation is deterministic in finding IDs and content except generated_at.
        again = service.evaluate(scope="observed")
        self.assertEqual(
            [(item["id"], item["rule_id"], item["counts"]) for item in result["items"]],
            [(item["id"], item["rule_id"], item["counts"]) for item in again["items"]],
        )
        output = json.dumps(result)
        self.assertNotIn("elementId", output)
        self.assertNotIn("element_id", output)

    def test_time_window_filters_structural_evidence_and_handles_no_data(self):
        service = GraphIntelligenceService(self._structural_graph())
        outside = service.evaluate(
            scope="observed",
            time_from="2027-01-01T11:00:00Z",
            time_to="2027-01-01T11:30:00Z",
        )
        self.assertEqual(outside["window"], {
            "from": "2027-01-01T11:00:00Z", "to": "2027-01-01T11:30:00Z"
        })
        self.assertEqual(outside["total"], 0)
        rules = {rule["id"]: rule for rule in outside["rules"]}
        self.assertEqual(rules["struct.rare_edges"]["status"], "insufficient_data")
        self.assertEqual(rules["struct.temporal_bursts"]["status"], "insufficient_data")
        with self.assertRaises(GraphIntelligenceValidationError):
            service.evaluate(time_from="2027-01-01T11:00:00Z", time_to="2027-01-01T10:00:00Z")
        with self.assertRaises(GraphIntelligenceValidationError):
            service.evaluate(scope="bogus")
        with self.assertRaises(GraphIntelligenceValidationError):
            service.evaluate(rule_id="rule.not_real")
        with self.assertRaises(GraphIntelligenceValidationError):
            service.evaluate(limit=0)

    def _security_graph(self):
        graph = InMemoryKnowledgeGraph()
        alpha_entities = [
            ObservedEntity("ip", "ip:10.0.0.5", "10.0.0.5", ("evt-ip1",), T0, T3),
            ObservedEntity("ip", "ip:10.0.0.6", "10.0.0.6", ("evt-ip2",), T0, T3),
            ObservedEntity("account", "account:alice", "alice", ("evt-a1",), T0, T3),
            ObservedEntity("account", "account:bob", "bob", ("evt-b1",), T0, T2),
            ObservedEntity("host", "host:h1", "h1", ("evt-h1",), T0, T0),
            ObservedEntity("host", "host:h2", "h2", ("evt-h2",), T0, T1),
            ObservedEntity("role", "role:admin", "admin", ("evt-role",), T0, T2, {"privileged": True}),
            ObservedEntity("domain", "domain:one.example", "one.example", ("evt-d1",), T0, T2),
            ObservedEntity("domain", "domain:two.example", "two.example", ("evt-d2",), T0, T2),
            ObservedEntity("ip", "ip:203.0.113.10", "203.0.113.10", ("evt-svc",), T0, T2),
        ]
        alpha_rels = [
            ObservedRelationship("ip:10.0.0.5", "authenticated_as", "account:alice", ("evt-1",), (), T0),
            ObservedRelationship("ip:10.0.0.5", "authenticated_as", "account:bob", ("evt-2",), (), T1),
            ObservedRelationship("ip:10.0.0.6", "authenticated_as", "account:alice", ("evt-3",), (), T2),
            ObservedRelationship("account:alice", "authenticated_on", "host:h1", ("evt-4",), (), T0),
            ObservedRelationship("account:alice", "authenticated_on", "host:h2", ("evt-5",), (), T1),
            ObservedRelationship("account:bob", "assigned_role", "role:admin", ("evt-6",), (), T2),
            ObservedRelationship("domain:one.example", "resolved_to", "ip:203.0.113.10", ("evt-7",), (), T0),
            ObservedRelationship("domain:two.example", "resolved_to", "ip:203.0.113.10", ("evt-8",), (), T2),
        ]
        graph.ingest_observed("case:alpha", alpha_entities, alpha_rels)
        beta_entities = [
            ObservedEntity("account", "account:alice", "alice", ("evt-beta-1",), T3, T3),
            ObservedEntity("host", "host:h3", "h3", ("evt-beta-1",), T3, T3),
        ]
        beta_rels = [
            ObservedRelationship("account:alice", "authenticated_on", "host:h3", ("evt-beta-1",), (), T3),
        ]
        graph.ingest_observed("case:beta", beta_entities, beta_rels)
        return graph

    def test_security_rules_detect_observable_patterns_with_evidence(self):
        service = GraphIntelligenceService(self._security_graph())
        result = service.evaluate(scope="observed")
        rules = {rule["id"]: rule for rule in result["rules"]}
        for rule_id in (
            "sec.credential_reuse",
            "sec.lateral_movement",
            "sec.privilege_escalation",
            "sec.cross_domain_dns",
            "sec.cross_boundary_entity",
        ):
            self.assertEqual(rules[rule_id]["status"], "matched", rule_id)
            self.assertGreater(rules[rule_id]["finding_count"], 0)

        credential = [item for item in result["items"] if item["rule_id"] == "sec.credential_reuse"]
        variants = {item["variant"] for item in credential}
        self.assertEqual(variants, {"shared_source", "account_source_spread"})
        shared = next(item for item in credential if item["variant"] == "shared_source")
        self.assertIn("observed:ip:10.0.0.5", shared["entity_ids"])
        self.assertEqual(shared["counts"]["distinct_accounts"], 2)
        self.assertEqual(set(shared["evidence_ids"]), {"evt-1", "evt-2"})
        self.assertIn("no password, hash, token", shared["reasoning"])
        spread = next(item for item in credential if item["variant"] == "account_source_spread")
        self.assertIn("observed:account:alice", spread["entity_ids"])
        self.assertEqual(spread["counts"]["distinct_sources"], 2)

        lateral = [item for item in result["items"] if item["rule_id"] == "sec.lateral_movement"]
        self.assertEqual(len(lateral), 1)
        finding = lateral[0]
        self.assertEqual(finding["scope"], "observed")
        self.assertEqual(finding["counts"]["distinct_hosts"], 3)
        self.assertEqual(finding["counts"]["relationships"], 3)
        self.assertEqual(set(finding["evidence_ids"]), {"evt-4", "evt-5", "evt-beta-1"})
        self.assertIn("observed:host:h1", finding["reasoning"])
        self.assertLess(finding["reasoning"].index("observed:host:h1"), finding["reasoning"].index("observed:host:h2"))
        self.assertLess(finding["reasoning"].index("observed:host:h2"), finding["reasoning"].index("observed:host:h3"))
        self.assertTrue(finding["relationships"])
        self.assertIsNone(finding["relationships"][0].get("raw_payload"))

        privilege = [item for item in result["items"] if item["rule_id"] == "sec.privilege_escalation"]
        self.assertEqual(len(privilege), 1)
        self.assertEqual(privilege[0]["counts"]["assignments"], 1)
        self.assertEqual({item["type"] for item in privilege[0]["relationships"]}, {"ASSIGNED_ROLE"})
        self.assertIn("privileged", privilege[0]["reasoning"])
        role_entity = next(item for item in privilege[0]["entities"] if item["type"] == "Role")
        self.assertEqual(role_entity["properties"], {"privileged": True})

        dns = [item for item in result["items"] if item["rule_id"] == "sec.cross_domain_dns"]
        self.assertEqual(len(dns), 1)
        self.assertEqual(dns[0]["counts"]["distinct_domains"], 2)
        self.assertEqual(set(dns[0]["evidence_ids"]), {"evt-7", "evt-8"})

        boundary = [item for item in result["items"] if item["rule_id"] == "sec.cross_boundary_entity"]
        self.assertEqual(len(boundary), 1)
        self.assertEqual(boundary[0]["counts"]["distinct_case_boundaries"], 2)
        self.assertEqual(set(boundary[0]["case_ids"]), {"case:alpha", "case:beta"})
        self.assertIn("case:alpha", boundary[0]["reasoning"])
        self.assertIn("case:beta", boundary[0]["reasoning"])

        for finding in result["items"]:
            self.assertTrue(finding["reasoning"])
            self.assertTrue(finding["parameters"])
            self.assertTrue(finding["evidence_ids"])
            self.assertTrue(finding["relationships"])
            self.assertTrue(finding["relationship_ids"])
            self.assertEqual(finding["status"], "matched")

    def test_security_rules_never_use_reference_scope(self):
        graph = InMemoryKnowledgeGraph()
        service = GraphIntelligenceService(graph)
        result = service.evaluate(scope="reference")
        for rule in result["rules"]:
            if rule["category"] == "security":
                self.assertEqual(rule["status"], "insufficient_data")
                self.assertEqual(rule["finding_count"], 0)
                self.assertTrue(rule["data_gaps"])

    def test_privilege_escalation_requires_observable_privileged_role_metadata(self):
        graph = InMemoryKnowledgeGraph()
        entities = [
            ObservedEntity("account", "account:alice", "alice", ("evt-1",), T0, T0),
            ObservedEntity("role", "role:unknown", "unknown", ("evt-1",), T0, T0),
        ]
        relationships = [
            ObservedRelationship("account:alice", "assigned_role", "role:unknown", ("evt-1",), (), T0),
        ]
        graph.ingest_observed("case:x", entities, relationships)
        result = GraphIntelligenceService(graph).evaluate(rule_id="sec.privilege_escalation")
        self.assertEqual(result["rules"][0]["status"], "insufficient_data")
        self.assertIn("no observed Role is marked", result["rules"][0]["reason"])
        self.assertEqual(result["items"], [])

    def test_lateral_movement_reports_insufficient_data_without_timestamps(self):
        graph = InMemoryKnowledgeGraph()
        entities = [
            ObservedEntity("account", "account:alice", "alice", ("evt-1",)),
            ObservedEntity("host", "host:h1", "h1", ("evt-1",)),
            ObservedEntity("host", "host:h2", "h2", ("evt-2",)),
        ]
        relationships = [
            ObservedRelationship("account:alice", "authenticated_on", "host:h1", ("evt-1",)),
            ObservedRelationship("account:alice", "authenticated_on", "host:h2", ("evt-2",)),
        ]
        graph.ingest_observed("case:x", entities, relationships)
        result = GraphIntelligenceService(graph).evaluate(rule_id="sec.lateral_movement")
        self.assertEqual(result["rules"][0]["status"], "insufficient_data")
        self.assertIn("no timestamps", result["rules"][0]["reason"])
        self.assertEqual(result["items"], [])

    def test_finding_lookup_and_not_found(self):
        service = GraphIntelligenceService(self._security_graph())
        result = service.evaluate(scope="observed")
        finding = result["items"][0]
        fetched = service.get_finding(finding["id"], scope="observed")
        self.assertEqual(fetched["finding"], finding)
        self.assertIsNotNone(fetched["rule"])
        with self.assertRaises(GraphIntelligenceNotFoundError):
            service.get_finding("gif_missing", scope="observed")


if __name__ == "__main__":
    unittest.main()
