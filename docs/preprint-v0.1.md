# SUNRISE: Proof-Carrying Adversarial Intelligence for Authorization-Bounded and Evidence-Driven Cybersecurity Testing

**A Research Framework and Initial Prototype Evaluation**

**Author:** Adiguna Sopyan  
**Affiliation:** Independent Researcher  
**Project:** SUNRISE  
**Version:** 0.1 — Research Preprint  
**Date:** 29 December 2026

---

## Abstract

The increasing autonomy and complexity of digital systems create a need for cybersecurity testing approaches that extend beyond conventional vulnerability detection and periodic security assessment. Adversarial testing can reveal weaknesses that remain hidden under passive monitoring; however, autonomous or semi-autonomous testing also introduces risks involving authorization ambiguity, uncontrolled scope expansion, insufficient accountability, and unverifiable execution claims.

This paper introduces Proof-Carrying Adversarial Intelligence (PCAI), a proposed framework for authorization-bounded, evidence-driven adversarial cybersecurity testing. The framework is instantiated through SUNRISE, a research prototype designed to combine adversarial hypothesis generation, adaptive planning, safe exploitation simulation, defense challenge mechanisms, and evidence-oriented learning.

The central proposition is that an adversarial testing action should not be considered valid merely because it can be executed. It should also satisfy explicit authorization, scope, policy, approval, and risk constraints, while producing evidence that allows its execution and outcome to be independently examined.

SUNRISE is organized into five architectural components: the Attack Hypothesis Engine, Adaptive Adversarial Planner, Safe Exploitation Simulator, Defense Challenge Engine, and Evidence and Learning Engine. Its authorization model follows a fail-closed principle: an action is permitted only when identity, scope, policy, approval, and risk conditions are satisfied.

Initial offline validation on bare-metal Windows infrastructure using Python 3.11 produced 69 successful regression tests and 26 successful focused adversarial and policy fixtures. These results demonstrate initial software-level validation of selected policy and simulation components. They do not demonstrate successful live penetration testing, production identity integration, or operational readiness against external targets.

The paper presents PCAI as a research direction rather than an established security standard. It defines the framework's design principles, architecture, initial evaluation, limitations, and a roadmap for further empirical validation.

**Keywords:** Proof-Carrying Adversarial Intelligence; cybersecurity; adversarial testing; penetration testing; security automation; authorization-bound execution; evidence-driven security; AI security; fail-closed policy enforcement.

---

## 1. Introduction

Cybersecurity has traditionally relied on a combination of preventive controls, monitoring, vulnerability assessment, incident response, and periodic penetration testing. These practices remain essential, but the growing complexity of interconnected and increasingly autonomous systems creates additional challenges.

Security controls may appear correct under ordinary operating conditions while failing under adversarial conditions. Misconfigured permissions, unexpected interactions between components, insufficient boundary enforcement, and unanticipated execution paths can create weaknesses that conventional monitoring does not reveal.

Security testing therefore requires the ability to challenge assumptions about system behavior.

Existing technical guidance provides important foundations for structured security assessment. NIST Special Publication 800-115 describes methods for planning and conducting information security testing, analyzing findings, and developing mitigation strategies (Scarfone et al., 2008). MITRE ATT&CK provides a structured knowledge base of adversary tactics and techniques based on observed behavior. OWASP's Web Security Testing Guide provides practical methodologies for evaluating web applications and services.

These resources establish valuable foundations. However, an additional architectural question emerges when adversarial testing becomes increasingly automated:

*How can an intelligent security-testing system reason about adversarial actions while ensuring that every action remains authorized, bounded, accountable, and supported by verifiable evidence?*

This paper explores that question through Proof-Carrying Adversarial Intelligence (PCAI).

PCAI is proposed as a design framework in which adversarial testing actions are accompanied by explicit authorization conditions and evidence requirements. The framework is implemented as an initial research prototype named SUNRISE.

### 1.1 Research Problem

Automated adversarial testing presents several interrelated problems:

1. An action may be technically executable but not authorized.
2. A target may be reachable but outside the permitted scope.
3. A planning component may propose actions that exceed the approved risk budget.
4. A successful test may lack sufficient evidence to establish what actually happened.
5. A policy decision may be correct in isolation but absent from the actual execution path.

These problems indicate that security testing cannot be evaluated exclusively through technical success rates.

A robust testing architecture must also evaluate the validity of authorization, execution boundaries, and evidence integrity.

### 1.2 Research Objectives

This research has five objectives:

1. Define the conceptual foundations of Proof-Carrying Adversarial Intelligence.
2. Design an architecture that integrates adversarial reasoning with explicit authorization constraints.
3. Develop a fail-closed authorization model for bounded testing actions.
4. Evaluate selected prototype components through offline regression and adversarial fixtures.
5. Establish a roadmap for production integration and controlled empirical validation.

### 1.3 Research Contributions

The paper makes four preliminary contributions:

- A conceptual definition of PCAI as an evidence-oriented approach to adversarial security testing.
- A five-component reference architecture for implementing PCAI.
- An authorization predicate that constrains proposed testing actions before execution.
- An initial prototype evaluation with explicitly bounded claims and reproducible evidence references.

The contributions are architectural and experimental at the prototype level. This paper does not claim that PCAI is a universally validated methodology or that SUNRISE has demonstrated superiority over established penetration-testing systems.

---

## 2. Related Work

### 2.1 Technical Information Security Assessment

NIST SP 800-115 provides guidance for planning, conducting, and evaluating technical information security assessments. It discusses testing techniques, assessment procedures, and the relationship between findings and mitigation strategies.

SUNRISE builds upon the broader principle that security testing requires structured planning and evaluation. Its proposed extension is to make authorization and evidence requirements explicit components of the action lifecycle.

### 2.2 Adversary Knowledge and Threat Modeling

MITRE ATT&CK organizes adversarial behavior into tactics, techniques, and sub-techniques derived from real-world observations.

Such knowledge structures can support the generation of attack hypotheses and the organization of adversarial test scenarios.

SUNRISE does not attempt to replace ATT&CK. Instead, adversary knowledge bases may serve as external references for hypothesis generation and scenario classification.

### 2.3 Web Application Security Testing

The OWASP Web Security Testing Guide provides structured guidance for testing web applications and services, including authentication, authorization, configuration, and input-handling controls.

SUNRISE can be designed to use established testing methodologies as references while introducing additional controls around action authorization, bounded execution, and evidence generation.

### 2.4 Research Gap and Positioning

The relevant research and practitioner landscape already includes penetration-testing frameworks, automated security validation, adversary emulation, and breach-and-attack simulation.

Accordingly, PCAI should not be interpreted as the invention of adversarial testing or automated security assessment.

Its proposed research focus is narrower:

*The explicit coupling of adversarial action proposals with authorization predicates, bounded execution conditions, and evidence requirements.*

The degree to which this combination represents a distinct contribution requires systematic comparison with existing systems and further academic investigation.

---

## 3. Conceptual Framework: Proof-Carrying Adversarial Intelligence

### 3.1 Definition

Proof-Carrying Adversarial Intelligence is proposed as an architectural approach in which an adversarial testing action must carry sufficient contextual information to establish:

- Why the action is being proposed.
- Which identity authorizes it.
- Which target and resources are within scope.
- Which policy conditions permit the action.
- Which approval is required.
- Which risk constraints apply.
- What evidence must be retained.

The word *proof* refers to verifiable evidence and authorization records, not a claim of mathematical proof of system security.

### 3.2 Core Principles

PCAI is based on six principles.

**1. Explicit authorization.** Testing must be supported by an identifiable and valid authorization context.

**2. Exact scope.** The system must operate only within explicitly defined targets and permitted actions.

**3. Fail-closed enforcement.** Missing, invalid, ambiguous, or unverifiable authorization conditions must result in denial.

**4. Bounded execution.** Testing actions must respect request limits, time limits, response limits, and risk budgets.

**5. Evidence accountability.** Testing decisions and outcomes should produce records that can be inspected and independently evaluated.

**6. Controlled learning.** Test outcomes may improve future hypotheses and defensive recommendations, but must not silently expand authorization or operational privileges.

### 3.3 Authorization Predicate

Let a proposed action be represented by *a*, and its authorization context by *c*.

An action is eligible for execution only if:

> Permit(a, c) = I(c) ∧ S(a, c) ∧ P(a, c) ∧ A(a, c) ∧ R(a, c)

Where:

- I(c): identity validity.
- S(a, c): exact scope authorization.
- P(a, c): policy compliance.
- A(a, c): required approval validity.
- R(a, c): risk constraints satisfied.

If any condition is false or cannot be verified:

> Permit(a, c) = 0

This predicate represents a proposed logical model. Its effectiveness in a deployed system depends on correct implementation and enforcement at the actual execution boundary.

### 3.4 Separation of Reasoning and Execution

PCAI distinguishes between generating an action proposal and authorizing its execution.

An intelligence component may propose a test, but it must not independently grant itself permission to execute that test.

The authorization and enforcement components must remain independent of the planning component.

This separation reduces the risk that an intelligent planner can expand its own privileges through reasoning alone.

---

## 4. SUNRISE System Architecture

SUNRISE is an initial research implementation of the PCAI concept.

The architecture contains five primary components.

### 4.1 Attack Hypothesis Engine

The Attack Hypothesis Engine identifies potential weaknesses and develops structured test hypotheses.

Its inputs may include:

- System architecture descriptions.
- Explicitly authorized asset inventories.
- Security configurations.
- Threat models.
- Established adversary knowledge bases.
- Previous test findings.

Its output is a structured hypothesis rather than an automatically authorized operation.

### 4.2 Adaptive Adversarial Planner

The Adaptive Adversarial Planner evaluates candidate test strategies against the approved testing context.

It considers:

- Target eligibility.
- Permitted testing methods.
- Policy restrictions.
- Request and time budgets.
- Potential operational impact.
- Required approvals.

The planner must not treat technical reachability as authorization.

### 4.3 Safe Exploitation Simulator

The Safe Exploitation Simulator evaluates potential attack paths in controlled environments.

Its purpose is to examine whether a hypothesized weakness is plausible without automatically converting every hypothesis into a live exploitation attempt.

The component may use synthetic fixtures, controlled test environments, and mocked interfaces.

### 4.4 Defense Challenge Engine

The Defense Challenge Engine evaluates whether security controls behave as expected under approved adversarial scenarios.

Examples include:

- Testing authorization boundary enforcement.
- Evaluating rejection of out-of-scope actions.
- Testing invalid approval handling.
- Checking request and time-budget enforcement.
- Evaluating fail-closed behavior.

### 4.5 Evidence and Learning Engine

The Evidence and Learning Engine records decisions, test outcomes, and supporting artifacts.

Evidence may include:

- Test identifiers.
- Policy decisions.
- Execution metadata.
- Relevant timestamps.
- Result classifications.
- Artifact hashes.
- Failure explanations.
- Reproducibility information.

Evidence integrity should be supported by cryptographic mechanisms where appropriate. A hash alone, however, does not establish the truthfulness of the underlying event or the identity of the actor.

### 4.6 Architectural Flow

The proposed operational sequence is:

1. Generate an attack hypothesis.
2. Develop a bounded test proposal.
3. Evaluate authorization and policy conditions.
4. Require approval where applicable.
5. Execute only through an enforced and constrained execution boundary.
6. Collect evidence.
7. Evaluate results.
8. Produce defensive recommendations and controlled learning outputs.

A failure at the authorization stage must prevent the action from reaching the execution boundary.

---

## 5. Methodology

### 5.1 Research Design

This study adopts a design-oriented software research approach supported by prototype implementation and offline testing.

The evaluation focuses on selected software-level properties:

- Policy decision correctness.
- Scope restriction behavior.
- Fail-closed responses.
- Adversarial fixture handling.
- Regression stability.
- Evidence artifact generation.

The research does not attempt to measure real-world vulnerability discovery rates or compare live exploitation performance.

### 5.2 Experimental Environment

The initial prototype validation was conducted on bare-metal Windows infrastructure using Python 3.11.

The reported test environment included:

- A dedicated SUNRISE working directory.
- An isolated campaign verification workspace.
- Python 3.11 runtime.
- Offline unit and adversarial fixture tests.
- Synthetic test inputs and mocked interfaces.

The tests did not send requests to external campaign targets.

### 5.3 Campaign 002: GitHub Bug Bounty Readiness

Campaign 002 was established as a preparation profile for a potential authorized GitHub security-testing campaign.

Its profile includes explicit restrictions such as:

- Exact hostname allowlisting.
- HTTPS-only requests.
- GET-only operation.
- No credential or cookie transmission by default.
- No external redirects.
- Maximum request count of three.
- Minimum interval between requests of ten seconds.
- Maximum response size of 262,144 bytes.
- Maximum total execution time of thirty seconds.
- No scanning mode.
- No unauthorized access to other users' data.
- No state-changing operations.

These restrictions are part of the offline policy profile. They should not be interpreted as proof that a production executor already enforces every restriction.

The campaign remains in preparation-only status.

---

## 6. Experimental Results

### 6.1 Full Offline Regression

The complete offline regression suite produced:

| Metric | Result |
|---|---|
| Tests passed | 69 |
| Tests failed | 0 |
| Runtime | Python 3.11.9 |
| Environment | Bare-metal Windows |
| Compilation check | Passed |
| Worktree status | Clean |

The results establish that the tested software components passed the reported regression suite in the specified environment.

They do not establish correctness under all possible inputs or operational conditions.

### 6.2 Focused Adversarial and Policy Fixtures

A separate focused test run produced:

| Test group | Tests passed |
|---|---|
| Active testing fixtures | 8/8 |
| Attack-path fixtures | 8/8 |
| GitHub bounty policy fixtures | 10/10 |
| **Total** | **26/26** |

The fixtures examined selected adversarial and policy-handling scenarios using synthetic data and mocked interfaces.

No GitHub target traffic was generated during this validation.

### 6.3 Evidence Integrity

The reported test artifacts were stored on the NUC verification environment.

**Regression evidence**

Path: `C:\UMBRA_CORE\workspaces\SUNRISE-CAMPAIGN-002-EVIDENCE-CMD165\regression.json`

SHA-256: `bb5cf450408ef4b5cd4c09511109d475e1dcadbb40d6be8fec163a69769b7dd8`

**Adversarial fixture evidence**

Path: `C:\UMBRA_CORE\workspaces\SUNRISE-CAMPAIGN-002-ADVERSARIAL-CMD166\adversarial-fixtures.json`

SHA-256: `e0d45aa9bb12b5ae713ac7f9510225b1059d6d777c62959818f90ba58749fbf8`

These hashes identify the reported artifacts and allow subsequent integrity checks if the original files are made available. Both artifacts are attached to this Zenodo record together with a machine-readable checksum manifest (SHA256SUMS.json).

They do not independently prove the correctness of the testing environment or the authenticity of every recorded event.

### 6.4 Interpretation

The initial results support three limited conclusions:

1. Selected policy and adversarial fixture tests pass in the reported offline environment.
2. The tested components demonstrate initial fail-closed behavior under the covered conditions.
3. The prototype has a foundation for continued integration and controlled evaluation.

The results do not establish:

- Successful live-target penetration testing.
- Production RootKey identity integration.
- Production executor-level enforcement.
- Resistance to every adversarial bypass.
- Superiority over existing penetration-testing or security-validation tools.
- Production readiness.

---

## 7. Security and Governance Model

A central requirement of PCAI is that intelligence and authorization remain separate.

The system must not be permitted to expand its own operational authority merely because its planner identifies a potentially useful test.

### 7.1 Identity Integrity

Production deployment requires a verified cryptographic identity provider.

A declared authority name or stored fingerprint is insufficient by itself to establish cryptographic identity.

The system must verify the actual public-key binding and require valid signatures for protected authorization operations.

Private signing material must remain within its authorized signer boundary.

### 7.2 Execution Enforcement

Authorization checks must be enforced at the actual execution boundary.

A policy module that exists in a repository but is not invoked by the active executor cannot be considered an effective production security control.

### 7.3 Evidence Integrity

Evidence records should support:

- Tamper detection.
- Traceability.
- Reproducibility.
- Clear attribution.
- Verification of relevant authorization decisions.

Cryptographic signing and durable evidence storage are important future integration requirements.

### 7.4 Operational Safety

SUNRISE is intended for authorized security testing.

The framework explicitly excludes uncontrolled scope expansion, destructive activity, unauthorized access to third-party data, and execution that exceeds the approved testing context.

---

## 8. Limitations

This research is an early-stage prototype study.

Several limitations must be acknowledged.

First, the evaluation is offline. The test suites use synthetic fixtures and mocked interfaces. They do not establish performance against real production targets.

Second, production identity integration is incomplete. The production RootKey signer has not been verified as integrated into the SUNRISE authorization path.

Third, executor enforcement is incomplete. The production NUC execution path has not been demonstrated to enforce the full proposed authorization model.

Fourth, the empirical sample is limited. Passing a finite number of regression and adversarial fixtures does not demonstrate comprehensive security.

Fifth, comparative evaluation has not been conducted. No controlled comparison against established security-testing frameworks has been completed.

Sixth, the PCAI framework remains a proposal. Its terminology, formal model, and implementation requirements require further research, review, and refinement.

These limitations define the boundary between the current prototype and the intended architecture.

---

## 9. Future Research

The next research phase should focus on five areas.

### 9.1 Cryptographic Authorization Integration

Implement and verify production identity binding, signature validation, authorization expiry, and one-use approval mechanisms.

### 9.2 Execution-Boundary Enforcement

Integrate authorization checks into the actual production executor and verify that no alternative execution route can bypass them.

### 9.3 Controlled Live-Target Evaluation

Conduct testing only against assets for which explicit written authorization and applicable program requirements have been established.

Evaluate policy correctness, request-budget compliance, evidence completeness, and operational impact.

### 9.4 Comparative Evaluation

Compare SUNRISE with established security-testing and adversary-emulation approaches using clearly defined evaluation criteria.

Potential dimensions include:

- Authorization enforcement.
- Scope precision.
- Evidence reproducibility.
- Policy failure behavior.
- Test coverage.
- Operational safety.
- False-positive and false-negative behavior.

### 9.5 Formalization of PCAI

Further work should investigate whether the proposed authorization predicate and evidence lifecycle can be represented through formal methods, policy verification, and machine-checkable execution attestations.

---

## 10. Conclusion

This paper introduced Proof-Carrying Adversarial Intelligence as a proposed framework for authorization-bounded and evidence-driven cybersecurity testing.

Through SUNRISE, the research explores an architecture that combines adversarial hypothesis generation, adaptive planning, safe simulation, defense challenge mechanisms, and evidence-oriented learning.

Initial offline validation produced 69/69 successful regression tests and 26/26 successful focused adversarial and policy fixtures. These results provide preliminary evidence that selected prototype components function as expected under the tested conditions.

However, production identity integration, executor-level enforcement, and live-target validation remain incomplete.

The central proposition of PCAI is that an intelligent adversarial testing system should not be judged solely by its ability to identify or execute a test.

It should also demonstrate why an action was authorized, where its boundaries were established, how its execution was constrained, and what evidence supports its conclusions.

Security should not depend on blind trust. It should be strengthened through challenge, evidence, and verifiable authority.

SUNRISE is an initial implementation of that research direction.

---

## Data and Software Availability

Project repository: https://github.com/botnoir4-AGI/SUNRISE

Campaign 002 development record: https://github.com/botnoir4-AGI/SUNRISE/pull/3

The repository provides the project source and development history. The referenced offline test artifacts are identified by their SHA-256 hashes in this paper. They are included in this Zenodo record to support independent reproduction.

The Campaign 002 profile remains preparation-only. No live-target testing is claimed in this publication.

---

## Declaration of Ethics and Authorized Use

SUNRISE is intended to support authorized cybersecurity research, controlled adversarial testing, and defensive validation.

Any testing against external systems requires appropriate authorization, exact scope definition, and compliance with applicable program rules and law.

This paper reports offline prototype validation only. It does not report unauthorized access, exploitation of third-party systems, or live-target security findings.

---

## References

MITRE. (n.d.). *MITRE ATT&CK*. https://attack.mitre.org/

National Institute of Standards and Technology. (2008). *Technical guide to information security testing and assessment* (NIST Special Publication 800-115). U.S. Department of Commerce. https://doi.org/10.6028/NIST.SP.800-115

OWASP Foundation. (n.d.). *Web Security Testing Guide*. https://owasp.org/www-project-web-security-testing-guide/

Scarfone, K., Souppaya, M., Cody, A., & Orebaugh, A. (2008). *Technical guide to information security testing and assessment* (NIST Special Publication 800-115). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-115
