![Noxalyt high-level design](diagrams/noxalytHLD.png)


# Noxalyt architecture reading guide

## 1. What the diagram represents

The diagram describes the proposed logical architecture of Noxalyt. It connects a monitored lab, a monitoring and detection layer, an analyst application, AI investigation, knowledge retrieval, controlled response, and research and LLMOps.

The analyst investigates alerts generated from activity in the lab. The AI gathers evidence and relevant knowledge, produces findings, and proposes actions. An approved response can change the lab, which produces further telemetry that helps verify the outcome.

Each box names a responsibility. Several components can run on the same machine. A later deployment design will assign components to hosts, containers, networks, and storage services.

## 2. How to read the notation

| Visual element                         | How to interpret it                                          |
| -------------------------------------- | ------------------------------------------------------------ |
| Large pale-blue container with a title | A functional area grouping related responsibilities          |
| Rectangle inside a container           | A service, workflow, interface, or processing component      |
| Cylinder                               | Persistent storage                                           |
| Solid arrow                            | Operational data transfer, a request, or a controlled action |
| Arrowheads at both ends                | An exchange represented in both directions                   |
| Dashed arrow                           | An evaluation, configuration, metrics, or audit flow         |
| Text beside an arrow                   | The data or operation carried by that connection             |
| Blue or purple processing boxes        | Analyst application, monitoring, or AI responsibilities      |
| Green boxes                            | Knowledge preparation and retrieval                          |
| Orange boxes                           | Response authorization and execution                         |
| Yellow box                             | Training, evaluation, and experimental comparisons           |

Follow the source box, connection label, and destination arrowhead together. A line crossing another line does not by itself establish a connection. Long lines around the diagram connect distant components. Their positions do not indicate execution order.

Some call arrows summarize a request and its returned result. For example, a search request to the evidence store returns matching events to the caller. The diagram does not draw a separate return arrow for every call.

## 3. Recommended reading order

1. Begin with **Monitored infrastructure**, at the top right.
2. Follow **Alerts and evidence references** into **Analyst application**.
3. Follow **Start or resume investigation** into **AI investigation**.
4. Follow the investigation tool gateway toward operational evidence and **Knowledge and retrieval**.
5. Follow findings back to the case store and analyst application.
6. Follow a structured action proposal into **Controlled response**.
7. Follow the restricted lab operation back to the monitored infrastructure.
8. Read the dashed connections to **Research and LLMOps** last.

This order follows an incident through the system. The full architecture includes preparation and evaluation activities that happen at other times.

## 4. What each functional area does

### Monitored infrastructure

**Controlled lab** contains the hosts, accounts, services, and telemetry sources used for testing. Your manual pentests happen here. The phrase "attack simulations" can include attacks you reproduce manually. Normal user activity and maintenance also belong here so the system encounters benign events.

**Monitoring and detection** collects events, normalizes their structure, and applies detection rules or correlation logic. It produces alerts associated with supporting evidence.

**Operational evidence** preserves original and normalized logs, network events, and asset inventory. Evidence IDs let findings refer to exact records. Timestamps support event ordering and correlation. The clock and timestamp conventions will need to be defined during implementation.

### Analyst application

**Dashboard & API** provides the analyst's entry point. The dashboard displays alerts, investigation results, and graph views. The API handles requests and enforces authentication and role-based access control, or RBAC.

**Case and workflow state** stores the investigation record. It contains evidence-linked findings, progress checkpoints, proposed actions, approval decisions, and execution receipts. A checkpoint records enough progress to support resuming a workflow.

The operational evidence store holds source events. The case store holds the investigation's interpretation, progress, and decisions.

### AI investigation

**Stateful investigation workflow** coordinates triage, investigation, enrichment, assessment, explanations, and response recommendations. "Stateful" means it retains investigation progress between steps. The single-agent and multi-agent modes provide alternative ways to organize this work for comparison.

**SLM serving** runs the selected small language model and prompt versions. It returns generated analysis or structured outputs. Base and fine-tuned variants, quantization, caching, and batching are experimental options represented in the diagram.

**Investigation tool gateway** exposes permitted evidence and retrieval operations. It validates tool arguments, scopes access, and applies call limits and timeouts. Its investigation tools are read-only. A proposed response follows the separate approval and execution path.

The workflow can alternate between model calls and tool calls. An investigation may need several rounds of evidence gathering before it can produce supported findings.

### Knowledge and retrieval

**Knowledge and intelligence sources** provide reference information such as MITRE ATT&CK, vulnerability information, threat intelligence, and runbooks. ATT&CK describes adversary behavior, CVE identifies published vulnerabilities, and CWE categorizes software weaknesses.

**Knowledge ingestion** validates source material, redacts secrets where required, splits documents into passages, computes embeddings, and links entities. Provenance records where information came from and which version was used.

**Vector index** supports semantic retrieval of approved knowledge passages.

**Knowledge graph** stores entities and relationships with source and evidence references. It can connect hosts, users, IPs, alerts, and relevant security knowledge. The connection from operational evidence supplies observed entities and relationships. Model-generated hypotheses should remain identifiable as investigation findings until reviewed.

**Retrieval service** supports vector, graph, and hybrid retrieval. The tool gateway uses it to obtain relevant context and explore relationships. Retrieved material returns with references that the workflow can use in its findings.

### Controlled response

**Policy & approval gate** receives a structured action proposal from the workflow and an approval or rejection from the analyst application. It validates the action, target, and parameters, requires approval for that exact proposal, and revalidates before execution. The approval decision is persisted in the case record.

**Sandbox response executor** performs an approved operation through restricted adapters. Allow-listing defines the supported operations. Least privilege restricts the executor's permissions. Retry deduplication prevents a repeated request from accidentally executing the same operation twice.

The executor records its execution receipt and verified outcome in the case store. Further telemetry from the lab provides evidence about the action's effect. A failed operation must remain distinguishable from a successful one.

### Research and LLMOps

**Training and evaluation** manages experimental comparisons using versioned models, prompts, datasets, and configurations. It uses separate training, validation, and test sets. The diagram includes comparisons across models, retrieval strategies, numerical precision, cache settings, and agent organization, together with quality, performance, and security tests.

The **Replay inputs and collect results** connection lets the evaluation process exercise the application with recorded inputs. **Select versioned configuration** identifies which system variant a run uses.

**Audit & experiment results** stores redacted prompts, context, tool traces, configuration versions, failures, approval records, execution records, and measurements. These records help explain what the system did and compare experimental runs.

This area provides an explicit improvement process. Collecting more logs does not automatically fine-tune the model. Model training, knowledge updates, prompt changes, and rule changes are separate, versioned operations.

## 5. Follow the four main paths

### Path A. Produce an alert

1. A person performs normal activity or a defined attack in the lab.
2. Host agents and network sensors produce telemetry.
3. Monitoring collects and normalizes the telemetry.
4. Events are preserved in operational evidence storage.
5. Detection logic generates an alert with evidence references.
6. The application makes the alert available to the analyst.

### Path B. Investigate the alert

1. The analyst starts or resumes an investigation through the application.
2. The workflow obtains the case context and uses the selected model.
3. The tool gateway searches relevant operational evidence.
4. When enabled, retrieval supplies relevant passages and graph relationships.
5. The workflow combines the returned evidence and knowledge into findings.
6. Findings and checkpoints are saved in the case record for analyst review.

For a No-RAG experiment, the model still receives the incident evidence defined by the evaluation protocol. Reference knowledge retrieval is bypassed. Comparing retrieval modes requires recording which evidence and context each run received.

### Path C. Approve, execute, and verify a response

1. The workflow submits a structured proposal with an action, target, and parameters.
2. The analyst reviews the proposal and its supporting evidence.
3. The application forwards the approval or rejection for that exact proposal.
4. The policy gate validates the proposal and records the decision without executing it.
5. A separate execution request revalidates approval and content hash before any action.
6. An approved and validated action reaches the sandbox executor, which records an idempotent receipt.
7. When a real lab adapter exists, telemetry from the affected environment verifies the result.

A rejection leaves a recorded decision without authorizing execution. If the proposed target or parameters change, approval must apply to the revised proposal before execution. In Phase 4 the only enabled action is the deterministic `sandbox_noop` on `stub-sandbox`; no real lab state is changed.

### Path D. Evaluate and improve a version

1. Select a versioned configuration and a defined dataset split.
2. Replay the relevant inputs through the application.
3. Collect investigation outputs, evidence references, tool traces, and timings.
4. Compare the results with reviewed expected findings and permitted actions.
5. Record quality, performance, and security results.
6. Make a specific change and evaluate the resulting version.

Held-out expected answers remain outside model context and retrieval sources. Training and development examples can inform improvements, while the held-out test set measures performance on cases reserved for evaluation.

## 6. Distinguish the five data stores

| Store | Main contents | Question it helps answer |
| --- | --- | --- |
| Operational evidence | Logs, network events, asset inventory, evidence IDs | What was observed? |
| Case and workflow state | Findings, checkpoints, proposals, decisions, receipts | What is the investigation's current state? |
| Vector index | Searchable knowledge passages and source metadata | Which reference passages are relevant? |
| Knowledge graph | Entities and relationships linked to sources or evidence | How are the relevant entities connected? |
| Audit and experiment results | Traces, versions, metrics, decisions, failures | What did the system do, and how well did it perform? |

These stores represent different logical responsibilities. Their physical database and storage technologies remain implementation choices.

## 7. Read the main metrics

| Label | Meaning |
| --- | --- |
| Quality | Correctness and usefulness, measured using defined tasks and scoring rules |
| Faithfulness | Whether the generated claims are supported by the supplied evidence and context |
| Retrieval quality | Whether the retrieval process finds the information needed for a case |
| Latency | Time taken for a defined operation, such as inference or a complete investigation |
| TTFT | Time to first token from the model |
| Throughput | Work completed per unit of time, such as generated tokens per second or investigations per minute |
| Memory | Resource consumption under the specified model and workload |
| Action correctness | Whether a proposed or executed action matches the evidence, approved scope, target, and expected behavior |

Inference performance and complete investigation performance should be measured separately because investigations also spend time querying tools and retrieving data.

## 8. Walk through one example

An SSH account receives repeated failed logins followed by a successful login.

The lab produces authentication events. Monitoring generates an alert and links the relevant records. The analyst starts an investigation. The workflow searches surrounding authentication activity, asset information, and any available process or network evidence. Retrieval can supply relevant investigation guidance and attack-technique information.

The resulting case should distinguish the observed login events from hypotheses about compromise. A successful login alone does not establish that data was stolen. If additional evidence is missing, the investigation should state that limitation.

The workflow may propose a supported containment operation. If that operation exists in the lab's allow-list and the analyst approves the exact proposal, the executor can perform it. The execution receipt and subsequent telemetry record whether the operation succeeded and what changed.

## 9. Questions to ask when tracing a connection

1. Which component initiates this exchange?
2. What data or operation does the label describe?
3. Which source or evidence references accompany the data?
4. Where is the result persisted?
5. Does this connection gather information or change the lab?
6. If it changes the lab, where is approval checked?
7. Which trace or telemetry will show success or failure?

Use the diagram to answer these at the responsibility level. Define concrete API schemas, database models, detection rules, deployment networks, and approval-state transitions in the detailed design.