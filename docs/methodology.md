# Mathematical and statistical methodology

This project separates three questions that are often collapsed into one unsafe number:

1. **Attack importance:** how attractive or exposed is entity `e` to attack within a declared horizon `T`?
2. **Control belief:** given current evidence, how strongly should we believe an unknown actor controls `e` now?
3. **Business impact:** what loss or outage follows if `e` is controlled or intentionally isolated?

Only the second quantity is updated by incident evidence. A high-value or vulnerable node is not thereby compromised, and an employee whose account is abused is not thereby the attacker. This separation follows the likelihood/impact distinction in [NIST SP 800-30 Rev. 1](https://doi.org/10.6028/NIST.SP.800-30r1).

## 1. Attack importance

The current fallback is a transparent ranking score:

\[
S_e=0.35\frac{\mathrm{CVSS}_e}{10}
 +0.35\frac{\mathrm{Exposure}_e}{5}
 +0.20\frac{\mathrm{Attractiveness}_e}{5}
 +0.10\,\mathbf{1}(e\text{ is externally reachable}).
\]

The UI reports `100 S_e` as **attack importance score**, never as a probability. Business criticality and live compromise evidence are deliberately absent. An explicit dataset value can replace this heuristic, but it is still only `synthetic-calibrated` until it has been checked on incidents independent of model fitting.

For production, define an event and time horizon first—for example, “at least one attempted compromise of entity `e` in the next 30 days.” Then fit either:

- a discrete-time logistic hazard model; or
- a proportional-hazards model, `h_e(t)=h_0(t) exp(beta^T x_e)`, based on the [Cox survival framework](https://doi.org/10.1111/j.2517-6161.1972.tb00899.x).

The horizon probability is `1 - S_e(T)`, where `S_e(T)` is the fitted survival function. Time-varying exposure, patch age, internet reachability, identity privilege, exploit activity, and previous targeting can be covariates. If attack attempts cluster after a new exploit or campaign, a [self-exciting point-process model](https://doi.org/10.1111/j.2517-6161.1971.tb01530.x) is a defensible later extension. Until such labels exist, the system keeps the result as a score.

The legacy attacker-policy softmax answers a different question:

\[
\pi(a\mid h)=\frac{\exp(Q(a,h)/\tau)}{\sum_{a'}\exp(Q(a',h)/\tau)}.
\]

It is a conditional choice model across available actions, not the marginal chance that a node will be attacked.

## 2. Direct evidence and entity control

Let `C_e` denote current attacker control of a digital entity. For each independently validated sensor/event type, labelled counts provide Laplace-smoothed rates:

\[
\mathrm{TPR}=\frac{TP+1}{TP+FN+2},\qquad
\mathrm{FPR}=\frac{FP+1}{FP+TN+2}.
\]

Supporting and contradicting observations use:

\[
LR^+=\frac{TPR}{FPR},\qquad
LR^-=\frac{1-TPR}{1-FPR}.
\]

The implementation updates log odds:

\[
\operatorname{logit}P(C_e\mid E)
=\operatorname{logit}P(C_e)
+\sum_i w_i\log LR_i.
\]

Here `w_i = confidence_i quality_i 2^(-age_i/6h)` for behavioural evidence. Verified malware, canary access, credential use after revocation, cryptographic integrity failure, analyst confirmation, and explicit clearing do not decay merely with time.

This is a weight-of-evidence construction. Likelihood ratios are meaningful only with stated assumptions and uncertainty; the [NIST review of likelihood-ratio evidence](https://doi.org/10.6028/jres.122.027) is the reason profiles are versioned and probability is hidden when validation data is absent.

### Dependence safeguards

Adding log likelihood ratios assumes evidence is conditionally independent given `C_e`. Real alerts violate that assumption. The implementation therefore groups events by sensor, event type, correlation ID, entity, and five-minute window and retains only the strongest contribution. This is a conservative engineering safeguard, not proof of independence. A future model should estimate a joint likelihood, Bayesian network, or latent-state model when sufficient incident data exists.

The evidence weight `w_i` is a generalized/power-likelihood heuristic. The six-hour half-life and five-minute correlation window are policy parameters to validate, not universal constants.

### Uncertainty and qualitative state

For calibrated sensor profiles, the implementation samples TPR and FPR from their Beta posteriors and reports the 5th and 95th percentiles. Otherwise it returns only `raw_belief_score` and `unvalidated`.

State rules are:

- `confirmed_compromised`: deterministic evidence or analyst confirmation;
- `likely_compromised`: lower 90% bound at least 0.70;
- `suspicious`: mean at least 0.35 but lower bound below 0.70;
- `unlikely`: upper bound below 0.20;
- `cleared`: explicit verification only;
- otherwise `unknown`.

The provisional prior is 0.01. It must be replaced by an organization- and horizon-specific base rate before an output can be called empirical.

## 3. Graph propagation

The attack graph and operational dependency graph are distinct. Attack edges represent possible control propagation. Operational `depends_on` edges point from consumer to provider, so outage blast radius traverses reverse dependencies.

Control propagation uses 5,000 deterministic-seed live-edge Monte Carlo trials:

1. Sample each entity's direct control state.
2. Sample each attack edge exactly once for the trial.
3. Propagate across the resulting live graph for at most eight steps.
4. Report each entity's control frequency.

Sampling an edge once makes overlapping paths share the same edge outcome and prevents independent-path double counting. This is the live-edge view associated with the [independent-cascade framework](https://theoryofcomputing.org/articles/v011a004/). Bayesian attack graphs are also an established security-risk framework; see [Dynamic Security Risk Management Using Bayesian Attack Graphs](https://doi.org/10.1109/TDSC.2011.34).

The reported Wilson 90% interval quantifies finite Monte Carlo error. It does **not** by itself cover model misspecification, uncertain topology, or uncertain edge parameters. Production inference should add outer parameter draws or hierarchical posterior sampling.

If any required prior, sensor profile, or edge is unvalidated, propagation returns only a risk/belief score. The fixed seed (`7`), 5,000 trials, and eight-step cap make demos reproducible; they are tunable compute choices rather than security truths.

## 4. Loss and containment decisions

Expected asset loss is counted once per entity:

\[
\mathbb E[L_{asset}]=\sum_e P(C_e) I_e.
\]

This assumes entity impacts are additive. If multiple entities support the same business function, a trial should count the function loss once using an explicit service-loss model. Attacker knowledge and data exposure remain separate components to avoid double counting.

For an action bundle `A` of at most three actions:

\[
U(A)=\mathbb E[\Delta L(A)]
-\lambda C_{ops}(A)
+\mu\,IG(A),
\]

with defaults `lambda=1`, `mu=0.2`, and operational budget `1.5`. Because the bundle is tiny, the code enumerates every feasible combination instead of using an approximate greedy cut. Overlapping affected services receive a redundancy penalty.

Disruptive gates use the lower confidence bound, while intervals wider than 0.40 prefer information-gathering. Session/token revocation requires a lower bound of 0.50; host/workload isolation requires 0.75 or deterministic evidence. Shared identity, database, logging, DNS, and control-plane services are never automatically shut down. This is a simple robust-decision rule; [robust optimization](https://doi.org/10.1287/opre.1030.0065) supplies the broader mathematical framework for decisions whose parameters are uncertain.

A fully sequential version is naturally a partially observable Markov decision process: hidden control state, observations, containment/investigation actions, transition dynamics, and reward. See the foundational [POMDP planning treatment](https://doi.org/10.1016/S0004-3702(98)00023-X). The bounded bundle optimizer is intentionally smaller and more explainable for the competition.

## 5. Calibration protocol

Calibration data must be independent of fitting and grouped by incident so events from one incident cannot leak into both train and test sets. The project provides incident-group splitting and computes:

- Brier loss and binary log loss;
- reliability bins and expected calibration error;
- entity precision and recall;
- false-containment rate, availability retained, and time to safe containment at evaluation time.

A well-calibrated 0.80 prediction should be positive approximately 80% of the time. Reliability diagrams and proper scores are described in the [scikit-learn probability-calibration guide](https://scikit-learn.org/stable/modules/calibration.html); non-overlapping incident groups follow the same principle as [GroupKFold](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupKFold.html).

Required promotion path:

| Label | Meaning |
|---|---|
| `unvalidated` | Ranking score only; probability fields hidden; simulation only |
| `synthetic-calibrated` | Fitted/tested on independent synthetic incidents; demo probability range allowed |
| `empirical` | Independently validated on representative production incidents and monitored for drift |

The acceptance target is not merely a lower Brier score than the prior-only baseline. It also includes low false-containment rate, retained availability, no critical-service shutdown when a cheaper valid scope exists, deterministic replay, and clear evidence both for and against every recommendation.

## 6. What is principled and what is provisional

| Component | Foundation | Current status |
|---|---|---|
| Likelihood/impact separation | NIST risk model | Implemented |
| Direct evidence fusion | Bayesian odds and likelihood ratios | Implemented; dependence handled conservatively |
| Sensor-rate uncertainty | Beta-binomial posterior sampling | Implemented |
| Attack propagation | Live-edge independent cascade / Bayesian attack graph | Implemented with fixed-seed Monte Carlo |
| Small action bundle | Expected utility and constrained enumeration | Implemented |
| Wide-interval action gate | Robust decision rule | Implemented heuristic thresholds |
| Attack importance | Survival/hazard model | Transparent fallback score; production fitting pending |
| Evidence decay | Exponential decay / point-process intuition | Six-hour heuristic pending validation |
| Sequential response | POMDP | Future work |
| Human/threat-group attribution | Separate forensic attribution problem | Explicitly out of scope |

The response workflow aligns with the risk-management framing in [NIST SP 800-61 Rev. 3](https://doi.org/10.6028/NIST.SP.800-61r3): assessment, containment, evidence preservation, recovery, and learning are connected, but this tool remains analyst decision support rather than an autonomous response authority.
