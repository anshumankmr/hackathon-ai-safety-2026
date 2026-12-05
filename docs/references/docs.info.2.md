I'd actually recommend building something more substantial than an AI model that analyses security reports.

**Build an installable, on-premises AI Data Centre Security Agent.**

Think of it as a security intelligence and incident-response application that an AI data-centre operator can deploy inside their own infrastructure.

The language model is only one component. The actual product should continuously understand the data centre's security posture, identify suspicious activity, investigate incidents and recommend defensive actions.

# 1. The product I recommend building

## AI-DC Sentinel — AI Data Centre Security & Intelligence Platform

**Product description:**

An on-premises AI security platform designed for AI data centres that continuously monitors infrastructure configurations, identities, GPU clusters, model-weight storage, network activity and security telemetry to identify threats, investigate incidents and recommend evidence-backed defensive responses.

The central idea:

> Give an AI data centre its own security intelligence layer that understands its infrastructure, recognises potential threats and assists security teams in responding to incidents.

This is different from building a traditional cybersecurity chatbot.

### What would a data-centre operator install?

A software package deployed inside their infrastructure.

For example:

```text
AI Data Centre
│
├── GPU Infrastructure
│   ├── GPU Clusters
│   ├── GPU Nodes
│   └── Training Infrastructure
│
├── Storage Infrastructure
│   ├── Model Weights
│   ├── Training Datasets
│   └── Checkpoints
│
├── Network Infrastructure
│   ├── Management Network
│   ├── Research Network
│   └── Internal Network
│
├── Identity Infrastructure
│   ├── Administrators
│   ├── Service Accounts
│   └── Vendor Access
│
└── AI-DC Sentinel  ← Your application
    ├── Security Collectors
    ├── Asset Intelligence
    ├── Threat Detection
    ├── AI Reasoning Engine
    ├── Evidence Verification
    └── Incident Response Dashboard
```

I would deploy it initially as a central service on the data centre's management cluster, with optional lightweight collectors on infrastructure nodes.

It should be deployable using Docker Compose for development and a Helm chart for Kubernetes environments.

Importantly, the initial product should operate in read-only mode. It should not autonomously modify production infrastructure.

---

# 2. What exactly would this application do?

I would build four primary capabilities.

## Module 1: AI Data Centre Security Posture Assessment

This is the first feature I would implement.

When installed, the application builds an understanding of the data centre.

It collects information about:

- GPU infrastructure.
- Model-weight storage.
- Training datasets.
- Identity and permissions.
- Network segmentation.
- Storage access policies.
- Software and hardware supply chains.
- Security controls.

It then evaluates the infrastructure against established security requirements.

For example:

**Scenario: Model-weight storage exposure**

The application discovers:

```text
Asset: MODEL-WEIGHT-001

Storage Location: Model Storage Zone

Encryption: Enabled

Access Logging: Disabled

Access Control: Insufficiently restricted

MFA: Disabled for a privileged identity
```

The security engine evaluates the configuration.

The AI model produces:

```text
FINDING: Potential model-weight exposure

Severity: High

Affected Asset:
MODEL-WEIGHT-001

Evidence:
- Privileged identity lacks MFA.
- Storage access logging is disabled.
- Access permissions require review.

Threat Category:
Credential compromise / unauthorised access

Recommended Actions:
1. Review privileged identity permissions.
2. Enforce MFA.
3. Enable storage access logging.
4. Audit existing storage access.

Confidence: Evidence-backed assessment
```

The deterministic verifier checks whether each referenced property actually exists.

The model cannot simply invent an asset or configuration.

**Why this matters:** Protecting model weights is a particularly important security concern for AI infrastructure. RAND's research on securing AI model weights provides a useful foundation for your threat taxonomy.

## Module 2: AI-Powered Incident Investigation

This is your second major feature.

The application receives security events and investigates what might be happening.

Consider this synthetic scenario:

An administrator account accesses model storage, followed by unusual outbound data transfer activity.

Your application receives:

```text
EVENT 001:
Privileged account authentication

EVENT 002:
Access to model-weight storage

EVENT 003:
Unusual outbound network activity

EVENT 004:
Access logging configuration changed
```

The AI engine correlates the evidence.

It produces an investigation:

| Component | Finding |
|---|---|
| Identity | Privileged account involved |
| Storage | Sensitive model weights accessed |
| Network | Unusual outbound activity |
| Configuration | Logging configuration changed |
| Assessment | Potential coordinated security incident |

It should then:

1. Establish an incident timeline.
2. Identify affected assets.
3. Map events to potential threat categories.
4. Distinguish observed facts from hypotheses.
5. Identify missing evidence.
6. Recommend approved defensive responses.

The model should also be allowed to say:

`INSUFFICIENT_EVIDENCE`

That is an important part of your research.

## Module 3: AI Security Control Verification

This is where your deterministic security checks become valuable.

The application continuously checks whether configured controls satisfy the expected security requirements.

For example:

| Security requirement | Actual configuration | Result |
|---|---|---|
| MFA for privileged accounts | Disabled | Fail |
| Network segmentation | Enabled | Pass |
| Model-weight encryption | Enabled | Pass |
| Storage access logging | Disabled | Fail |
| Vendor access expiration | Missing | Fail |
| Artifact provenance verification | Enabled | Pass |

You can build the mapping using:

- SL5 Standard.
- NIST SP 800-53.
- MITRE ATT&CK.
- MITRE ATLAS.
- RAND's AI model-weight security research.

SL5 is particularly relevant because it is designed around security requirements for frontier AI infrastructure. Its published profile currently describes 60 controls across 12 families. [SL5 Standard](https://standard.sl5.org/?utm_source=chatgpt.com)

This module should work even when the LLM is unavailable.

That is important: security invariants should not depend on probabilistic model outputs.

## Module 4: Defensive Response Recommendations

Once an incident is identified, the application recommends appropriate actions.

Example:

```text
Incident:
Potential unauthorised model-weight access.

Recommended response:

1. Preserve relevant audit logs.
2. Review the affected identity.
3. Restrict the affected access path.
4. Validate model-weight integrity.
5. Escalate to the security team.

Approval:
Required before any infrastructure modification.
```

Initially, this should generate recommendations and approval requests.

Later, you could integrate approved playbooks with existing security infrastructure.

---

# 3. Architecture: what you and your teammate should build

This is how I would divide the actual engineering.

```text
                 AI DATA CENTRE
                       |
          +------------+------------+
          |            |            |
       Identity     Kubernetes    Storage
       Events        Audit        Events
          |            |            |
          +------------+------------+
                       |
               PERSON B'S WORK
                       |
              DATA COLLECTION LAYER
                       |
               EVENT NORMALISATION
                       |
               ASSET / EVENT STORE
                       |
             +---------+---------+
             |                   |
        RULE ENGINE         MODEL INPUT
             |                   |
             |             PERSON A'S WORK
             |                   |
             |             RETRIEVAL LAYER
             |                   |
             |              SECURITY LLM
             |                   |
             |             THREAT ANALYSIS
             |                   |
             +--------+----------+
                      |
               EVIDENCE VERIFIER
                      |
              EVALUATION ENGINE
                      |
                SECURITY API
                      |
               WEB DASHBOARD
                      |
             HUMAN-APPROVED ACTIONS
```

There is an important division here.

Person B builds the environment that generates and collects security information.

You build the intelligence that interprets that information and measures whether its conclusions are correct.

# 4. Exact responsibilities for two people

I would define the ownership as follows.

### Person A — Model Intelligence & Evaluation (You)

Your deliverables:

| Component | What you implement |
|---|---|
| Threat Intelligence | Threat taxonomy and security knowledge base |
| Dataset Engineering | Synthetic facility and incident datasets |
| Ground Truth | Expected threat classifications |
| Model Selection | General and cybersecurity-specialised LLMs |
| RAG | Retrieval of relevant security controls and documentation |
| Threat Reasoning | Threat identification and evidence-grounded analysis |
| Abstention | Detect insufficient evidence |
| SFT | Task-aligned supervised fine-tuning |
| RLVR | GRPO with deterministic rewards |
| Evaluation | Precision, recall, F1, evidence validity |
| Forgetting Analysis | SFT versus RLVR capability retention |

Your model should expose a simple interface:

```python
result = security_engine.analyse(
    facility_manifest=manifest,
    security_events=events,
    security_controls=controls
)
```

Expected output:

```json
{
  "status": "ANALYSIS_COMPLETE",
  "findings": [
    {
      "threat_id": "IDENTITY-001",
      "classification": "APPLICABLE",
      "affected_assets": ["MODEL-WEIGHT-001"],
      "evidence_refs": [
        "EVENT-001",
        "CONFIG-003"
      ],
      "confidence": 0.91,
      "recommended_actions": [
        "REVIEW_PRIVILEGED_ACCESS",
        "ENABLE_MFA"
      ]
    }
  ]
}
```

The confidence value must be calibrated before being interpreted as a probability. Evidence verification should happen independently.

### Person B — Security Harness & Testbed

Your teammate's deliverables:

| Component | What they implement |
|---|---|
| Infrastructure | Docker-based simulated data centre |
| Facility Generator | Synthetic infrastructure configurations |
| Identity Simulator | Users, roles, permissions |
| Network Simulator | Network zones and communication |
| Storage Simulator | Model-weight and dataset storage |
| Incident Simulator | Reproducible security events |
| Telemetry | Logs, metrics and event collection |
| Backend | API, database and event processing |
| Dashboard | Security monitoring interface |
| Integration | Connect model API with the testbed |

One clarification: you should jointly define the ground-truth semantics. Person B owns the testbed implementation; you own what makes an observation a valid threat label and how model performance is scored.

---

# 5. What technologies could make this installable?

Don't reinvent existing infrastructure monitoring technology.

Leverage existing components.

| Component | Technology | Purpose |
|---|---|---|
| Deployment | Docker / Kubernetes | Installable application |
| GPU monitoring | NVIDIA DCGM Exporter | GPU telemetry |
| Telemetry ingestion | OpenTelemetry Collector | Logs, metrics and traces |
| Kubernetes security evidence | Kubernetes Audit Logs | API activity |
| Event storage | PostgreSQL | Security events and cases |
| Vector retrieval | Qdrant / ChromaDB | Security knowledge retrieval |
| Model serving | vLLM | On-premises model inference |
| Model orchestration | LangGraph | Investigation workflow |
| Backend | FastAPI | Application APIs |
| Frontend | React | Security dashboard |
| Experiment tracking | Weights & Biases | Model evaluation |

Some important integration points:

- NVIDIA DCGM Exporter can run as a container or Kubernetes DaemonSet and expose GPU metrics through Prometheus-compatible endpoints. [NVIDIA Docs](https://docs.nvidia.com/datacenter/cloud-native/gpu-telemetry/latest/dcgm-exporter.html?utm_source=chatgpt.com)
- OpenTelemetry Collector supports receiving, processing and exporting telemetry from multiple sources. [OpenTelemetry](https://opentelemetry.io/docs/collector/?utm_source=chatgpt.com)
- Kubernetes Audit Logs provide chronological records of actions performed by users, applications and the control plane. [Kubernetes](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/?trk=public_post_comment-text\&utm_source=chatgpt.com)

You can connect these components to your application.

One important distinction: GPU telemetry is not equivalent to security telemetry. High GPU utilisation, for example, does not establish that a GPU is being maliciously used. You need identity, access, network and workload evidence to investigate security incidents.

---

# 6. What should the actual dashboard look like?

I would build five views.

| Dashboard | Purpose |
|---|---|
| Overview | Overall security posture |
| Infrastructure | GPU nodes, clusters, assets and storage |
| Threat Intelligence | Identified threats and evidence |
| Incident Investigation | Incident timelines and AI analysis |
| Control Assessment | Security control compliance and failures |

The overview might contain:

```text
AI-DC SENTINEL

Infrastructure Security Overview

Total Assets                148
Security Findings            12
Critical Findings             2
Open Investigations           3
Controls Passing             86%

------------------------------------------

RECENT SECURITY FINDINGS

[HIGH] Privileged access without MFA
[HIGH] Model storage logging disabled
[MED]  Unverified software provenance
[MED]  Missing vendor access expiry

------------------------------------------

ACTIVE INVESTIGATIONS

INC-001
Potential unauthorised model-weight access

INC-002
Suspicious privileged account activity

------------------------------------------

AI SECURITY INTELLIGENCE

Evidence-backed findings: 94%
Unknown classifications: 8
Unsupported claims: 0
```

These are illustrative dashboard values, not measured results.

---

# 7. How this becomes a research project rather than just another application

This is the most important distinction.

You are not simply developing a security dashboard with an LLM attached.

The research question is:

**Can a task-aligned security reasoning model improve the reliability of AI data-centre security assessment and incident investigation?**

I would divide the research into two experiments.

### Research Track 1: Facility Security Reasoning

Evaluate whether different models can:

- Identify applicable security threats.
- Identify missing security controls.
- Ground their findings in actual infrastructure evidence.
- Recognise insufficient information.
- Recommend appropriate defensive controls.

Compare:

| Model configuration | Experiment |
|---|---|
| General LLM | Baseline |
| Cybersecurity LLM | Domain-specialised baseline |
| Cybersecurity LLM + RAG | Knowledge-grounded baseline |
| Task-aligned SFT | Training improvement |
| Task-aligned SFT + RLVR | Verifiable reward improvement |

### Research Track 2: Incident Investigation

Evaluate whether models can:

- Correlate multiple events.
- Establish incident timelines.
- Identify affected assets.
- Distinguish evidence from speculation.
- Avoid false incident attribution.
- Recommend appropriate responses.

You can also investigate whether SFT versus RLVR changes performance and capability retention, connecting this to your existing catastrophic-forgetting research.

---

# 8. What should your first MVP actually contain?

I would avoid implementing all four modules simultaneously.

Build this in three releases.

| Release | Features | Objective |
|---|---|---|
| MVP 1 | Facility assessment + evidence verification | Establish reliable threat identification |
| MVP 2 | Incident investigation + telemetry correlation | Demonstrate defensive reasoning |
| MVP 3 | Approved response playbooks + continuous monitoring | Demonstrate an installable security product |

### MVP 1: Your first target

The application should be able to:

1. Start using Docker Compose.
2. Load a synthetic AI data-centre manifest.
3. Analyse its security configuration.
4. Identify potential threats.
5. Retrieve relevant security controls.
6. Produce structured security findings.
7. Verify evidence against the manifest.
8. Display findings through a dashboard.

This is a realistic initial target for two people.

After that, integrate actual Kubernetes audit events and GPU telemetry.

---

# 9. The longer-term product vision

There is an opportunity to develop this beyond the hackathon.

I see three possible deployment stages:

| Stage | Deployment | Value |
|---|---|---|
| Research | Docker-based synthetic environment | Validate models and evaluation methodology |
| Pilot | On-premises Kubernetes deployment | Assess a controlled AI infrastructure environment |
| Production direction | Private, potentially air-gapped deployment | Continuous security assessment and incident decision support |

The long-term differentiator should be its understanding of AI-specific infrastructure.

Traditional monitoring solutions already collect infrastructure telemetry. Your opportunity is to build a specialised intelligence layer that understands relationships between:

- GPU compute clusters.
- Model weights.
- Training datasets.
- AI workloads.
- Privileged identities.
- Network boundaries.
- Software and hardware supply chains.

The continuous-monitoring objective also aligns with NIST SP 800-137, which emphasises visibility into assets, threats and the effectiveness of security controls. [NIST Computer Security Resource Center](https://csrc.nist.gov/pubs/sp/800/137/final?utm_source=chatgpt.com)

---

# My final recommendation

I would settle on this product:

## AI-DC Sentinel
**An On-Premises Security Intelligence and Incident Investigation Platform for AI Data Centres.**

Your division:

**Person A (You):** Build the brain — security knowledge, datasets, models, threat reasoning, evidence grounding and evaluations.

**Person B:** Build the body — Docker testbed, simulated infrastructure, telemetry, event processing, APIs and dashboard.

Together, you build an installable application that can eventually run inside an AI data centre.

One architectural decision I would make from day one: keep the model separate from the security enforcement layer. The model investigates and recommends; deterministic policies validate; authorised operators approve sensitive actions.

That makes the product more defensible, easier to evaluate scientifically and considerably more realistic as something an actual AI infrastructure security team could adopt.