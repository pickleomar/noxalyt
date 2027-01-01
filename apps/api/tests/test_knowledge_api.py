import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.auth import LocalAuth
from apps.api.main import ROOT, create_app
from noxalyt.knowledge import InMemoryKnowledgeGraph, ObservedEntity, ObservedRelationship


T0 = "2027-01-01T10:00:00Z"
T1 = "2027-01-01T10:05:00Z"


def build_graph():
    graph = InMemoryKnowledgeGraph()
    entities = [
        ObservedEntity("account", "account:alice", "alice", ("evt-1",), T0, T1, {"privileged": True}),
        ObservedEntity("account", "account:bob", "bob", ("evt-2",), T0, T0, {"department": "soc"}),
        ObservedEntity("ip", "ip:10.0.0.5", "10.0.0.5", ("evt-1",), T0, T0, {"role": "source"}),
        ObservedEntity("host", "host:h1", "h1", ("evt-1",), T0, T0, {"os": "linux"}),
        ObservedEntity("host", "host:h2", "h2", ("evt-2",), T1, T1, {"os": "linux"}),
        ObservedEntity("role", "role:admin", "admin", ("evt-2",), T0, T0, {"privileged": True}),
    ]
    relationships = [
        ObservedRelationship("ip:10.0.0.5", "authenticated_as", "account:alice", ("evt-1",), (), T0),
        ObservedRelationship("ip:10.0.0.5", "authenticated_as", "account:bob", ("evt-2",), (), T0),
        ObservedRelationship("account:alice", "authenticated_on", "host:h1", ("evt-1",), (), T0),
        ObservedRelationship("account:alice", "authenticated_on", "host:h2", ("evt-2",), (), T1),
        ObservedRelationship("account:bob", "assigned_role", "role:admin", ("evt-2",), (), T1),
    ]
    graph.ingest_observed("case:api", entities, relationships)
    return graph


class KnowledgeAndIntelligenceApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "batch"
        self.data.mkdir()
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        raw = self.root / "data/samples/ssh/raw/login-sequence.txt"
        raw.parent.mkdir(parents=True)
        shutil.copy(ROOT / "data/samples/ssh/raw/login-sequence.txt", raw)
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.db = self.root / "cases.sqlite3"
        self.web = self.root / "web"
        (self.web / "assets").mkdir(parents=True)
        (self.web / "index.html").write_text("<html><body>Noxalyt console shell</body></html>", encoding="utf-8")
        self.graph = build_graph()
        self.client = self.new_client()

    def new_client(self, *, database=None, auth=None, graph_repository=None):
        client = TestClient(create_app(
            self.data,
            database or self.db,
            self.root,
            web_dir=self.web,
            graph_repository=graph_repository or self.graph,
            auth=auth,
        ))
        self.addCleanup(client.close)
        return client

    def test_session_auth_roles_and_new_surfaces(self):
        session = self.client.get("/api/session")
        self.assertEqual(session.status_code, 200)
        self.assertEqual(session.json(), {
            "auth_enabled": False,
            "actor": "local-admin",
            "role": "admin",
            "permissions": {"view": True, "analyze": True, "admin": True},
        })

        auth = LocalAuth.from_mapping({
            "viewer-token": {"actor": "viewer-1", "role": "viewer"},
            "analyst-token": {"actor": "analyst-1", "role": "analyst"},
        })
        authed = self.new_client(database=self.root / "authed.sqlite3", auth=auth)
        missing = authed.get("/api/session")
        self.assertEqual(missing.status_code, 401)
        self.assertIn("Bearer", missing.headers.get("www-authenticate", ""))
        viewer_headers = {"Authorization": "Bearer viewer-token"}
        viewer = authed.get("/api/session", headers=viewer_headers)
        self.assertEqual(viewer.status_code, 200)
        self.assertEqual(viewer.json()["role"], "viewer")
        self.assertFalse(viewer.json()["permissions"]["analyze"])
        self.assertFalse(viewer.json()["permissions"]["admin"])
        self.assertEqual(authed.get("/api/knowledge/types", headers=viewer_headers).status_code, 200)
        self.assertEqual(authed.get("/api/graph-intelligence/rules", headers=viewer_headers).status_code, 200)
        self.assertEqual(authed.get("/api/llmops/runs", headers=viewer_headers).status_code, 200)
        self.assertEqual(authed.get("/api/knowledge/types").status_code, 401)
        self.assertEqual(authed.get("/api/graph-intelligence/findings").status_code, 401)
        forbidden = authed.post(
            f"/api/alerts/{self.alert['alert_id']}/case", headers=viewer_headers
        )
        self.assertEqual(forbidden.status_code, 403)
        analyst_headers = {"Authorization": "Bearer analyst-token"}
        analyst = authed.get("/api/session", headers=analyst_headers)
        self.assertEqual(analyst.json()["role"], "analyst")
        self.assertTrue(analyst.json()["permissions"]["analyze"])
        opened = authed.post(f"/api/alerts/{self.alert['alert_id']}/case", headers=analyst_headers)
        self.assertEqual(opened.status_code, 201)

    def test_knowledge_explorer_endpoints_and_validation(self):
        catalog = self.client.get("/api/knowledge/types", params={"scope": "observed"})
        self.assertEqual(catalog.status_code, 200)
        self.assertEqual(catalog.json()["totals"]["nodes"], 6)
        self.assertEqual(catalog.json()["totals"]["relationships"], 5)

        entities = self.client.get("/api/knowledge/entities", params={
            "q": "alice", "entity_type": "Account", "scope": "observed",
            "property": "privileged:true", "from": T0, "to": T1,
        })
        self.assertEqual(entities.status_code, 200)
        self.assertEqual(entities.json()["total"], 1)
        alice_id = entities.json()["items"][0]["id"]
        self.assertEqual(alice_id, "observed:account:alice")

        detail = self.client.get(f"/api/knowledge/entities/{alice_id}", params={"scope": "observed"})
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["relationship_total"], 3)

        relationships = self.client.get(
            f"/api/knowledge/entities/{alice_id}/relationships",
            params={"direction": "out", "relationship_type": "AUTHENTICATED_ON", "scope": "observed"},
        )
        self.assertEqual(relationships.status_code, 200)
        self.assertEqual(relationships.json()["total"], 2)
        rel_id = relationships.json()["items"][0]["id"]
        single = self.client.get(f"/api/knowledge/relationships/{rel_id}")
        self.assertEqual(single.status_code, 200)
        self.assertEqual(single.json()["id"], rel_id)

        expanded = self.client.post("/api/knowledge/expand", json={
            "entity_ids": [alice_id], "depth": 1, "direction": "both", "scope": "observed",
            "max_nodes": 20, "max_edges": 30,
        })
        self.assertEqual(expanded.status_code, 200)
        self.assertEqual(expanded.json()["counts"], {"nodes": 4, "relationships": 3})

        connected = self.client.get("/api/knowledge/connected", params={
            "scope": "observed", "entity_type": "Host", "limit": 10,
        })
        self.assertEqual(connected.status_code, 200)
        self.assertEqual({item["type"] for item in connected.json()["items"]}, {"Host"})

        self.assertEqual(self.client.get("/api/knowledge/entities", params={"limit": 0}).status_code, 422)
        self.assertEqual(self.client.get("/api/knowledge/entities", params={"from": "bad"}).status_code, 422)
        self.assertEqual(self.client.get("/api/knowledge/entities", params={"property": "bad"}).status_code, 422)
        self.assertEqual(self.client.get("/api/knowledge/entities/observed:missing").status_code, 404)
        self.assertEqual(self.client.get("/api/knowledge/relationships/rel_missing").status_code, 404)
        self.assertEqual(self.client.post("/api/knowledge/expand", json={}).status_code, 422)
        self.assertEqual(self.client.post("/api/knowledge/expand", json={
            "entity_ids": [alice_id], "depth": 4,
        }).status_code, 422)
        self.assertEqual(self.client.post("/api/knowledge/expand", json={
            "entity_ids": [alice_id], "unexpected": True,
        }).status_code, 422)
        self.assertEqual(self.client.post("/api/knowledge/expand", json={
            "entity_ids": ["observed:missing"],
        }).status_code, 404)

    def test_graph_intelligence_endpoints_and_validation(self):
        rules = self.client.get("/api/graph-intelligence/rules")
        self.assertEqual(rules.status_code, 200)
        self.assertEqual(rules.json()["total"], 9)
        self.assertEqual(rules.json()["default_scope"], "observed")

        findings = self.client.get("/api/graph-intelligence/findings", params={"scope": "observed"})
        self.assertEqual(findings.status_code, 200)
        body = findings.json()
        self.assertIn("items", body)
        self.assertIn("rules", body)
        self.assertIn("snapshot", body)
        self.assertGreater(body["total"], 0)
        statuses = {rule["id"]: rule["status"] for rule in body["rules"]}
        self.assertEqual(statuses["sec.credential_reuse"], "matched")
        self.assertEqual(statuses["sec.lateral_movement"], "matched")
        security = self.client.get("/api/graph-intelligence/findings", params={"category": "security"})
        self.assertEqual(security.status_code, 200)
        self.assertTrue(all(item["category"] == "security" for item in security.json()["items"]))
        self.assertTrue(all(rule["category"] == "security" for rule in security.json()["rules"]))

        finding_id = body["items"][0]["id"]
        detail = self.client.get(f"/api/graph-intelligence/findings/{finding_id}", params={"scope": "observed"})
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["finding"]["id"], finding_id)
        self.assertIsNotNone(detail.json()["rule"])
        self.assertEqual(
            self.client.get("/api/graph-intelligence/findings/gif_missing").status_code, 404
        )

        self.assertEqual(self.client.get("/api/graph-intelligence/findings", params={"scope": "bad"}).status_code, 422)
        self.assertEqual(self.client.get("/api/graph-intelligence/findings", params={"rule_id": "no.such.rule"}).status_code, 422)
        self.assertEqual(self.client.get("/api/graph-intelligence/findings", params={"category": "bad"}).status_code, 422)
        self.assertEqual(self.client.get("/api/graph-intelligence/findings", params={"from": "bad-time"}).status_code, 422)
        self.assertEqual(self.client.get("/api/graph-intelligence/findings", params={
            "from": "2027-01-02T00:00:00Z", "to": "2027-01-01T00:00:00Z",
        }).status_code, 422)

    def test_unavailable_graph_repository_returns_503_without_internal_details(self):
        class BrokenRepository:
            def snapshot(self, *, max_nodes, max_edges, scope=None):
                raise RuntimeError("internal secret connection detail")

        client = self.new_client(database=self.root / "broken.sqlite3", graph_repository=BrokenRepository())
        for path in ("/api/knowledge/types", "/api/graph-intelligence/findings"):
            response = client.get(path)
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("internal secret connection detail", response.text)

    def test_spa_routes_cover_console_paths(self):
        for path in (
            "/", "/alerts", "/observations", "/cases", "/cases/example",
            "/knowledge", "/graph-intelligence", "/llmops", "/llmops/run-id",
            "/alerts/example", "/observations/example",
        ):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertIn("Noxalyt console shell", response.text)
        self.assertEqual(self.client.get("/api/session").status_code, 200)


if __name__ == "__main__":
    unittest.main()
