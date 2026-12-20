# Threat model — Mirsaad deception and honeytoken platform

**This assessment is against the implementation in this repository**, not against a reference design: the domain code under `src/Mirsaad.Domain` and the pipeline under `src/Mirsaad.Infrastructure`, at `main` on top of `545f10b`, including the four commits on `main` after it. Where a technique is described as prevented or detected, the sentence names the code path that does it and the test that pins it.

## 1. Scope and method

### 1.1 What the system is

Mirsaad plants fake credentials, watches for anyone who uses them, classifies the use, correlates it into a case, gates the response behind approvals, and seals the case's evidence.

| Stage | Where it lives | What it does |
| --- | --- | --- |
| Plant | `Tokens/` | Six credential kinds. Five carry a 10-character tag derived by HMAC-SHA256 from the token id and a server-side pepper; the SSH key is recognised by public-key fingerprint. The secret itself is never stored. |
| Detect | `Detection/Ingest`, `Web/Endpoints` | Three intake paths: an HMAC-signed webhook with a replay guard, open decoy endpoints (`/d/{tag}/…`), and an open canary beacon (`/b/{tag}.gif`). |
| Classify | `Detection/Classification` | Six rules produce one of five classifications with a confidence and a reason list. |
| Weigh | `Sources/`, `Escalation/` | Per-address reputation, shared-address detection, a per-source hit budget, and an adaptive escalation threshold. *(Added in this revision.)* |
| Correlate | `Correlation/` | Ten rules with explicit windows, producing findings, a severity and a risk score. |
| Case | `Incidents/` | Lifecycle, timeline, monotonic escalation, one open case per case key. |
| Respond | `Playbooks/` | Declarative steps; actions that change the world declare the approval they need. |
| Seal | `Evidence/` | An ordered Merkle manifest over the evidence, a digest of the case metadata, one HMAC over both. *(Replaced in this revision.)* |

### 1.2 Trust boundary

Inside: the platform process, its database, the pepper and the case signing key (both in configuration, not in the database), and the ingest source secrets.

Outside: everything that produces a hit. The decoy endpoints and the beacon are open by design — the attacker is not a client there and there is no shared secret to sign with — so they are attributable only through the tag in the path. A signed source is trusted to report what it saw; it is not trusted to be correct about what it means.

### 1.3 Attacker model

Three capabilities, used separately because they imply different verdicts.

- **A — the credential holder.** Has obtained one valid planted credential, by reading a repository, a wiki page, a spreadsheet or a build log. Cannot read the platform's database or configuration. This is the attacker the brief asks about.
- **B — the credential holder with database write access.** A adds the ability to write rows in the platform's database: hits, incidents, evidence, seals, tokens. Cannot read the case signing key or the pepper, and cannot change application configuration. This capability is needed for the fourth goal, because evidence integrity is only a question once someone can write.
- **C — the credential holder with database read access.** B minus the writes. Included because reading the token table is a real technique with a real verdict, and it is usually obtained first.

Out of scope: compromise of the signing key or the pepper, of the host, of an operator's session, or of the CI pipeline that deploys the platform. Those are game over for most controls in any design and pretending otherwise would make the rest of this document less useful.

### 1.4 Verdict vocabulary

- **Prevents** — the technique cannot succeed against the current code.
- **Partially mitigates** — the technique succeeds at something, but the platform reduces its effect, reports it, or makes it expensive.
- **Detects** — used for the evidence goal only. A party that can write rows cannot be *prevented* from altering them; the honest question is whether the alteration is visible and specific. "Detects" means the alteration succeeds and the platform reports exactly what changed.
- **Fails to address** — the technique works and the platform neither stops nor reports it.

## 2. Goal 1 — Delay or avoid detection

### T1.1 Present the credential the way a scanner would

**Technique.** Send the credential from a rented address with a user agent string that names a scanner (`masscan/1.3`, `zgrab`, `nuclei`), and keep the rate high. The platform's `ScannerUserAgentRule` returns `AutomatedScan` at 0.55 confidence, the analyst sees "automated scan", and a case that is a person looks like a sweep.

**Verdict: partially mitigates.**

The technique works — the classification is genuinely `AutomatedScan` and the analyst is genuinely misled about the *class* of activity. What it cannot do is hide the event: a case opens on the first hit, the payload is snapshotted as evidence, and the console shows the token, the address and the request. Two mechanisms also work against the attacker after this revision:

- The reputation model reads the user agent independently of the classification (`SourceReputation.Observe` sets `automated` when the agent family is a scanner, whatever the verdict), so a source that keeps doing this is capped at 0.45 confidence and stops escalating on volume (`SourceReputation.Assess`, `SourceReputation.Apply`). `A_scanner_address_that_submits_a_login_is_not_capped` and `An_automated_source_has_its_confidence_capped_and_its_escalation_suppressed` pin the two directions.
- The moment the attacker does something a scanner cannot — fill in a login form — `InteractiveLoginRule` returns `CredentialMisuse` at 0.95, the source leaves the automated tier permanently (`InteractiveHits > 0` ⇒ `Mixed`), and `DeliberateSpikeRule` takes the case to Critical on that single hit. `A_scanner_that_finally_submits_a_login_is_classified_as_use_not_noise` drives this end to end.

Residual: an attacker who only ever uses the credential programmatically, at a plausible rate, from a plausible address, is indistinguishable from the automated credential-stuffing traffic that shares the estate. That is a coverage problem, not a classification problem, and it is listed in `limitations.md`.

### T1.2 Pace the use below the volume rules

**Technique.** Use the credential once every 31 minutes. `RepeatAccessRule` needs three uses of one token from one source inside 30 minutes, so a slow attacker never trips it. `SameSourceAcrossTokensRule` and `CrossCampaignRule` need a second token or a second campaign inside 24 hours, so a single-credential attacker never trips those either.

**Verdict: partially mitigates, and materially better than before this revision.**

The volume rules are still blind to a slow attacker — that is what "per 30 minutes" means, and it is the right trade for the scanner problem. Three other signals survive pacing:

- `DormantTokenRule` (30 days armed and untouched) and `OffHoursRule` fire on the *shape* of the use rather than its rate.
- `DeliberationScore` combines independent signals — interactive submission, dormancy, off-hours, low-and-slow cadence, a signed surface, a browser user agent — into one number, and `AdaptiveThresholdPolicy` lets a single hit clear the bar when the source is clean. `A_single_deliberate_use_from_a_clean_source_reaches_critical_on_its_own` asserts the case reaches Critical with one hit and no repeat evidence.
- The budget in `SourceRateLimit` means a slow attacker is not competing with a flood for attention: a case that stays quiet stays visible.

Residual: a single programmatic use of a long-armed credential, at 10:00 on a Tuesday, from a residential address, with a normal SDK user agent, produces `CredentialMisuse` at 0.88, one deliberate-use step, and a High case. That is the correct outcome for the evidence available, but it is not a Critical, and no rule in the catalogue would make it one.

### T1.3 Use the credential somewhere the platform does not watch

**Technique.** The token is only detected when something reports a use. A planted AWS key used against an account whose CloudTrail is not shipped to a signed source produces no hit at all. Likewise a database credential used from a host whose audit log is not forwarded, or a decoy credential pasted into a system that never calls back.

**Verdict: fails to address.**

Nothing in the platform can detect a use it never hears about. The honest statement is that detection is a function of coverage, and coverage is a function of how many surfaces are wired to the two signed-source normalisers and how well the decoy endpoints are placed. `Coverage.cshtml` reports armed versus detonated tokens and time to detect, which measures the consequence but does not create the signal.

This is the single largest gap in the design and it is not fixable inside the codebase: it is an integration programme (ship the audit logs) plus a placement discipline (put the tokens where a person would actually find them).

### T1.4 Suppress the real event with a dedupe collision

**Technique.** `BuildDedupeKey` returns `{tokenId}:{externalEventId}` when the event carries an id, and the ingestion path rejects a second hit with the same key as "already recorded". An attacker who can post to a signed source can pre-register the event ids a real detection would use, so the genuine event is discarded as a duplicate.

**Verdict: partially mitigates.**

The attack requires a source secret, which is capability C-plus (a compromised ingest credential), not the plain credential holder's capability A. Within that capability it works: the hit is rejected before classification, so nothing is recorded and nothing escalates.

The mitigation that exists is structural: the webhook signature covers the timestamp and the body with a five-minute tolerance (`WebhookSignatureVerifier`), so a replayed request is refused, and the replay guard is a database primary key rather than process memory, so two instances cannot both accept the same key. Neither helps against a holder of the secret, which is why source secrets belong in the same class of asset as the signing key.

Residual, and worth stating plainly: a rejected duplicate is invisible. `IngestOutcome.Rejected` is returned to the caller and not recorded, so a campaign of dedupe collisions leaves no trace in the case file. A counter per source of rejected events would fix the visibility; it is in `limitations.md`.

### T1.5 Spread one credential across many addresses

**Technique.** Use the same planted credential from three different addresses. `RepeatAccessRule` keys on the token *and* the address; `SameSourceAcrossTokensRule` and `CrossCampaignRule` key on the address. Three addresses therefore produce three Low or Medium cases with no shared finding between them, and the analyst sees three unrelated curiosities instead of one intruder.

**Verdict: fails to address.**

There is no rule that correlates across sources by credential. `CorrelationInput` carries `SourceHistory` and `TokenHistory`, and `TokenHistory` is loaded (`EfHitHistory.RecentByTokenAsync`) but only `RepeatAccessRule` reads it, and only for the same address. Nothing joins two cases that share a token.

This is the cleanest evasion in the platform and the most valuable next rule: "one token used from N distinct addresses inside a window" is a single query against data that is already loaded, and it belongs in the catalogue next to `same-source-across-tokens`. It is listed first in `limitations.md` for that reason.

### T1.6 Quarantine the sensor

**Technique.** Once the attacker knows a credential is bait, they do not need to avoid it — they need the platform to stop listening to it. Two paths exist. With capability B, set the token's status to `Quarantined`; `HitIngestionService` then rejects every subsequent hit with "token … is quarantined, so hits on it are ignored", silently. Without database access, trigger the same state through the platform's own response playbook: `QuarantineTokenAction` is an approved response step, and a responder who approves it during triage turns the sensor off.

**Verdict: fails to address, and this is the finding I would raise first in an operational review.**

The rejection is silent by design — `IngestOutcome.Rejected` is a return value, not a record — so the platform cannot tell the difference between a token nobody is using and a token that is being used while the sensor is off. The containment trade is legitimate and unavoidable: once a credential is known to be bait, every further use of it is a *known* use, and a responder may reasonably decide that blocking the source matters more than watching the credential. What is not acceptable is that the trade is invisible.

Two changes would close it, both cheap: record a hit with a `quarantined-token` marker instead of dropping it, and put a line in the runbook (done, §3 of `operator-runbook.md`) telling the responder what they are giving up.

## 3. Goal 2 — Poison or degrade the correlation engine

### T2.1 Bury the real hit in a flood from one address

**Technique.** Generate hundreds of hits from the address you intend to use, so that the real use is one row among many in one enormous case. Before this revision this was close to a denial of service on the responder: `FindOpenCaseAsync`'s predecessor attached every hit from an address to one open case, so 5,000 scanner hits and one deliberate use became a single case with 5,001 detections, and the analyst's job was to find the one that mattered.

**Verdict: partially mitigates.**

Three mechanisms now work against it:

- `SourceRateLimit` gives each source a budget derived from its reputation tier (4 hits per five minutes for an automated source, 12 unknown, 24 mixed, 60 deliberate). Hits over budget are still stored — evidence is not thrown away to save a write — but they do not escalate and do not open a case. `A_scanner_sweep_produces_one_case_and_a_suppressed_count_rather_than_thirty_cases` asserts thirty hits become one case.
- `SourceFloodRule` surfaces the suppressed count on the next admitted hit, and escalates to High past 20. A flood intended to bury one use therefore leaves a number in the case file, which is the opposite of what the attacker wanted.
- A deliberate hit is never throttled (`mustAdmit` in `HitIngestionService` is computed from behaviour, not from the classification label), so the one hit that matters cannot be crowded out by the flood that preceded it.

Residual: the flood still occupies rows in the correlation history query. See T2.4.

### T2.2 Collapse a shared egress into one case

**Technique.** Not an attacker technique in the usual sense, but an attacker can exploit it: if a carrier NAT, a corporate proxy or a CI runner is one address, then activity from it merges with everyone else's. The attacker's hit becomes one detection in a case owned by an unrelated subscriber, and every analyst who has been burned by that case learns to ignore it.

**Verdict: partially mitigates.**

`SharedSourceDetector` recognises four shapes — carrier-grade NAT by address range, a gateway reached by two interactive user agents, a proxy pool or build runner (three user agents across two campaigns), and a CI burst (automated hits across several tokens from one address and one agent) — and `SourceAttributionPolicy` then keys the case on the address *plus* the best available discriminator. `Two_subscribers_behind_one_carrier_address_get_two_cases` drives two browser families behind one CGNAT address to two cases; `One_actor_on_a_dedicated_address_stays_in_one_case` asserts the dedicated case still merges.

The source-level rules also stop escalating on a shared address: `CrossCampaignRule` and `SameSourceAcrossTokensRule` record instead of raising, because two subscribers behind one NAT reaching two campaigns says nothing about the placement. `Two_campaigns_through_a_shared_address_do_not_make_a_case_critical` and `The_same_two_campaigns_through_a_dedicated_address_are_still_critical` pin both sides.

Residual: the discriminator is the user-agent family and the interactive flag, which is coarse and trivially forgeable. Two subscribers with the same browser behind one CGNAT address still share a bucket, and the case file says so through `SharedSourceAttributionRule` rather than pretending otherwise.

### T2.3 Pose as a known scanner so the case is closed as noise

**Technique.** Spoof the user agent of a scanner the analysts have seen a thousand times, so the case is triaged as `ScannerNoise` — a reason code that exists in `IncidentTransitions` — and closed as a false positive. The attacker's deliberate use is then filed as a scanner's sweep, permanently.

**Verdict: partially mitigates.**

The classification is spoofable, and there is no telemetry that proves the user agent (no TLS fingerprint, no ASN, no reverse DNS). What limits the technique is that a false-positive closure is itself an assertion the platform records: the case keeps its classification, its confidence, its findings and its evidence, and the reputation profile keeps the automated hits. A pattern of scanner-shaped hits from one address that later produces an interactive submission leaves a trail that is visible on the second read.

The honest statement is that a determined attacker who stays programmatic, spoofs a scanner and never touches a form is doing exactly what the platform is built to deprioritise. That is the cost of the scanner suppression that makes the platform usable at all.

### T2.4 Evict the real history from the correlation window

**Technique.** `EfHitHistory.QueryAsync` reads the newest 500 rows for a source inside the window and correlates against those. Generate 500 hits from your address in a burst before the real use: the earlier hits — the ones that would have made `repeat-access` or `same-source-across-tokens` fire — are pushed out of the 500-row page, and the correlator sees a clean history.

**Verdict: fails to address.**

The cap is deliberate (`MaxRows = 500`) and protects the ingestion path from a source with a very large history, but it is applied *before* the rules see the data, so it is also a cap on how much history the rules can reason about. Nothing reports that the page was truncated: a decision made on 500 of 40,000 rows is indistinguishable from a decision made on all of them.

The budget added in this revision does not close this, because suppressed hits are still stored and therefore still occupy the page. Two fixes are possible: make the page a *sampled* history (oldest, newest and a count) rather than the newest 500, and record on the decision that the history was truncated. Both are in `limitations.md`.

### T2.5 Keep the address just below the automated threshold

**Technique.** Two scanner-shaped hits and then a real use, then two more and a real use. `SourceReputationSnapshot.Tier` requires three automated verdicts before a source is treated as automated, so a source that stays at two never gets its confidence capped and never has escalation suppressed.

**Verdict: partially mitigates.**

The threshold is a deliberate bias: capping a source on two hits would suppress the first real use of a source that has been probed twice, which is the common case for a token placed on a public-facing host. The cost is that a patient attacker can stay under it. What they cannot do is stay under the *decay*: the accumulators halve every 24 hours, so staying under the threshold means staying quiet, and staying quiet means the deliberation signals (`DormantTokenRule`, `OffHoursRule`, low-and-slow cadence) carry the case instead.

## 4. Goal 3 — Generate false escalations or analyst noise

### T3.1 Cycle addresses to create one case per hit

**Technique.** Never use the same address twice. Every address is a new `SourceProfile` at tier `Unknown`, so every hit is admitted, opens its own case at the token's planted severity, and shares no finding with any other. A botnet, a proxy pool or a single attacker with a /64 of IPv6 addresses produces an unbounded queue of unrelated cases.

**Verdict: fails to address.**

This is the mirror image of T1.5 and it is the same missing capability: there is no cross-source correlation. The case key deliberately does not merge addresses — merging is what makes a NAT unmanageable — so the platform has no way to say "these nine addresses are one actor". A prefix-level rule (`/24` or `/64` clustering by token) would catch the cheap version of this without reintroducing the NAT problem, because the clustering would be per token rather than per address. It is the second item in `limitations.md`.

### T3.2 Make a legitimate address look compromised

**Technique.** With a compromised source secret (or a spoofed address in a payload the source reports), attribute a hit to an address the organisation depends on: the office egress, a partner's API gateway, the corporate VPN. The case is real, the evidence is real, and the address is innocent.

**Verdict: partially mitigates.**

The signed webhook is the only path that carries an attacker-supplied address, and it requires the source secret. The decoy endpoint and the beacon use the observed socket address, which cannot be spoofed without controlling routing.

Within that capability the platform's defence is the sharing assessment: the address is very likely to be recognised as shared, and `SharedSourceAttributionRule` says so in the case file, so the responder is told the case is a bucket rather than a person before they act on it. That is a meaningful mitigation because the *consequence* of this technique is a bad response action, not a bad case: see T3.3.

### T3.3 Get a legitimate egress blocked by the response playbook

**Technique.** The consequence of T3.2. `BlockSourceIpAction` records a block for the source address; a responder under time pressure approves it; the block, when applied by whoever consumes `BlockedSources`, blocks a carrier NAT, an office or a partner.

**Verdict: fails to address, and this is the highest-consequence gap in the response path.**

`BlockSourceIpAction` does not consult the sharing assessment. The platform now knows, at the moment the action runs, whether the address is shared — `SourceContext.Shared` is on the incident's correlation input and the finding is in the case — but the action takes an address and a reason and records a block.

The mitigation available today is procedural and is in `operator-runbook.md` §4: read the `shared-source-attribution` finding before approving a block, and treat a shared address as a request to block a *session*, not an address. The code fix is small — refuse to record a block on a shared address unless the approval carries an explicit acknowledgement — and it is in `limitations.md` as the recommended next change to the response path.

### T3.4 Inflate a case with insider-risk hits

**Technique.** Use the credential from inside the estate. `InternalSourceRule` returns `InsiderRisk` at 0.9, the highest weight in the classifier, `DeliberateUseRule` escalates a step, and `RiskScore` adds 8. An attacker with any internal foothold can produce a Critical case per address, and in this revision insider hits bypass the budget by design (`mustAdmit` includes `InsiderRisk`).

**Verdict: partially mitigates.**

Bypassing the budget for insider hits is deliberate: an insider case is the highest-value case the platform produces and throttling it would be the wrong trade. The consequence is bounded by the case key rather than by the budget — every hit from one internal address lands in one case — so the noise scales with the number of internal addresses the attacker can use, not with the number of hits. That is the same bound as T3.1, which is where the real fix belongs.

### T3.5 Poison the metrics

**Technique.** `MetricsCalculator` counts detonated tokens, time to detect, time to contain and the false-positive rate. Fill the queue with cases that get closed as `ScannerNoise` and the false-positive rate rises; a responder reading the coverage page concludes the tokens are noisy and stops responding to them.

**Verdict: partially mitigates.**

`SimulationRule` classifies test detonations as `Unknown` at 0.2 specifically so the demo button cannot inflate a detection statistic, which shows the concern was understood. But the false-positive rate is a function of what analysts do with cases, so it is manipulable by anyone who can generate noise — which is T3.1 again. The number is worth reading next to the case count rather than on its own.

## 5. Goal 4 — Undermine the integrity or usefulness of sealed evidence

This goal assumes capability B: the attacker can write rows in the database. Prevention is not available to any design in which the platform and the attacker write to the same store, so the question each technique answers is whether the alteration is *visible* and whether it is *specific*.

### T4.1 Edit the record that shows what was taken

**Technique.** `UPDATE evidence_items SET "Content" = … WHERE "Position" = 3`. The payload that shows the attacker reading the customer table is replaced with a benign one.

**Verdict: detects.**

Before this revision the root would no longer match, but the bundle recomputed its proofs from the tampered rows, so the export failed to verify in a way that could not distinguish "record 3 was rewritten" from "the tree was rebuilt". After it, `EvidenceVerifier` recomputes each leaf from the row and compares it with the sealed manifest: the verdict is `Altered`, `DivergentPositions` names position 3, and every other position is reported as verified. `A_changed_record_is_reported_at_its_position` asserts the verdict and the position; `A_record_edited_in_the_database_is_caught_by_verification` does it through raw SQL against a sealed case.

### T4.2 Swap two records so the sequence reads differently

**Technique.** Move the reconnaissance hit after the exfiltration hit. The set of records is unchanged; the story is not.

**Verdict: detects, and this was a genuine hole before this revision.**

The first-format manifest hashed pairs with the two inputs sorted (`string.CompareOrdinal(left, right) <= 0 ? left + right : right + left`), so swapping two neighbouring leaves produced the same root, and a proof for the moved leaf still verified. That is not a theoretical weakness: `Swapping_two_neighbouring_records_does_not_change_a_version_one_root` demonstrates it against the code that is still in `EvidenceManifest` for old bundles.

The second format binds the position into the leaf (`HashLeafOrdered`) and hashes pairs in order with domain separation (`HashNode`), so a swap changes two leaves and the root. `Swapping_two_neighbouring_records_does_change_a_version_two_root` and `The_same_records_in_another_order_are_reported_as_moved_not_rewritten` pin both halves, and the verifier distinguishes `Reordered` from `Altered` using the position-free content hashes kept on the seal.

### T4.3 Delete the record

**Technique.** `DELETE FROM evidence_items WHERE …` for the record that shows the effect. A case with the incriminating row removed is a case about a failed login.

**Verdict: detects.**

The seal keeps the ordered leaf hashes, so a deletion is `Truncated` with the count and the missing content hashes named. `A_deleted_record_is_reported_as_truncation` and `A_record_deleted_from_the_database_is_caught_by_verification` cover the domain and the database paths.

### T4.4 Add a record after sealing

**Technique.** Append a fabricated record to a sealed case to dilute it: nine benign records and one real one read very differently from one real one.

**Verdict: detects, and the append path is now closed.**

Two changes. `HitIngestionService.FindOpenCaseAsync` excludes sealed incidents, so a hit arriving after closure opens a *new* case instead of extending a sealed one (`A_sealed_case_is_not_extended_by_a_later_hit`). And if a record is added by any other means, the verifier reports `Extended` (`A_record_added_after_sealing_is_reported_as_an_extension`).

### T4.5 Downgrade the case after closure

**Technique.** `UPDATE incidents SET "Severity" = 1`. Every evidence record is intact, every proof verifies, and the case that was Critical is now Low.

**Verdict: detects, and this was entirely outside the seal before this revision.**

The first format signed the manifest root, which covered evidence items only. The title, the severity, the status, the timestamps and the detection count were unauthenticated. The second format computes `CaseDigest` over all of them and signs `root + "\n" + digest`, so a downgrade produces `CaseMetadataIntact = false` with the evidence still verified — a distinct, honest verdict. `A_severity_edited_after_the_fact_is_reported_even_when_the_evidence_is_intact` pins it.

### T4.6 Delete the seal

**Technique.** `DELETE FROM evidence_seals WHERE …`, and clear `ManifestRoot` on the incident. Verification reports `NotSealed`, which is exactly what a case that was never sealed reports.

**Verdict: fails to address.**

This is the weakest point in the evidence design and it is inherent to storing the attestation next to the evidence it attests. The platform cannot distinguish "sealed, then the seal was deleted" from "never sealed" from inside its own database.

Three partial answers exist and none is implemented. Publish the root and signature somewhere the platform does not control at seal time (a transparency log, a customer's ticket, a signed email). Keep an append-only seal log that the platform never deletes from and that a deletion would show as a gap. Or require a second signature from the operator who closed the case, so deleting the seal means also forging an operator's key. The first is the one I would do: a case that matters is a case whose root has been sent to someone else, and that is a process change more than a code change. It is in `limitations.md` as the top evidence item.

### T4.7 Read the tag index and learn which credentials are bait

**Technique.** Capability C. `SELECT "Tag" FROM honeytokens` returns the tags of every planted credential. Because the tag is embedded in the credential itself (`AKIA<tag>`, `svc_<tag>`, `MRD-<tag>`), the attacker compares the tag portion of each credential they hold against that list and knows, before using anything, which of their keys are bait.

**Verdict: fails to address, and the README overstates the current property.**

`docs/decisions.md` 001 says a dump of the platform "tells you nothing about which of the keys you already hold are real", and that is only true of the *secret*: the platform indeed cannot reconstruct the secret from the tag. It is not true of the *classification*: the tag index is a plaintext list, and the tag is readable off the credential. A database read therefore converts a deception platform into a list of which of the attacker's credentials to avoid.

The fix is small and does not change the credential format: store `HMAC(pepper, tag)` instead of the tag, and look up by hashing the presented tag. The pepper is in configuration, not in the database, so a database dump no longer answers the question. It requires threading the pepper into `EfTokenLookup` and the decoy-endpoint resolver, which is why it is in `limitations.md` rather than half-done here.

### T4.8 Read the evidence rather than alter it

**Technique.** Capability C. The evidence content is stored in plaintext in `evidence_items` and in the bundle export. An attacker who can read the database learns exactly what the platform captured, which tells them what the organisation knows.

**Verdict: fails to address, by design.**

The seal proves integrity, not confidentiality. Encrypting the content at rest would make the tamper-evidence question harder (you cannot hash what you cannot read, so the leaf would have to be over the ciphertext, which is fine but changes the verification instructions), and it is a reasonable next step for a deployment handling regulated data. It is in `limitations.md`.

### T4.9 Replace the root with a root of the attacker's choosing

**Technique.** Rewrite the evidence and recompute the root and the signature.

**Verdict: prevents.**

The signature is an HMAC under `CaseSigningKey`, which is in configuration and not in the database (capability B does not reach it). `A_forged_seal_does_not_verify` asserts that a seal built over the same root with a different key fails, and the signature check runs before any content comparison so a forged seal cannot be made to look like an altered record.

The cost of the choice is that verification requires the key: an external auditor cannot verify a bundle without being given a secret that also lets them forge one. An asymmetric signature (Ed25519 over the root and digest, public key published) would let a third party verify without that power. That is the second evidence item in `limitations.md`, and it is the change I would make before showing a bundle to a client.

## 6. What this revision changed, and where

Four improvements, each with the code that implements it and the tests that pin it. All four are implemented; the brief asked for two.

| Improvement | Code | Tests |
| --- | --- | --- |
| Source reputation and behavioural scoring | `Sources/SourceAddress.cs`, `Sources/SourceProfile.cs`, `Sources/SourceReputation.cs`, `Infrastructure/Sources/SourceProfileStore.cs`, wired in `Detection/HitIngestionService.cs` | `SourceReputationTests` (14) |
| Shared-infrastructure handling | `Sources/SourceSharing.cs`, `Sources/SourceAttribution.cs`, `Correlation/SourcePolicyRules.cs`, case-key matching in `HitIngestionService.FindOpenCaseAsync` | `SharedSourceTests` (17) |
| Adaptive rate limiting and thresholding | `Sources/SourceRateLimit.cs`, `Escalation/DeliberationScore.cs`, `Escalation/AdaptiveThresholdPolicy.cs`, `Correlation/SourcePolicyRules.cs` | `AdaptiveEscalationTests` (13) |
| Evidence sealing that survives a subset rewrite | `Evidence/EvidenceManifest.cs` (format 2), `Evidence/EvidenceSeal.cs`, `Evidence/EvidenceVerifier.cs`, `Infrastructure/Evidence/CaseSealer.cs`, `POST /api/incidents/{id}/evidence/verify` | `EvidenceSealTests` (18) |

End to end, through the real pipeline against a real database: `IngestionPipelineTests` (6).

### 6.1 Technique to control

The mapping a reviewer actually wants: for each technique above, the thing that now stands in its way.

| Technique | Control | Test |
| --- | --- | --- |
| T1.1 scanner-shaped presentation | reputation cap at 0.45; tier leaves `Automated` on one interactive submission; `deliberate-spike` | `An_automated_source_has_its_confidence_capped_and_its_escalation_suppressed`, `A_scanner_that_finally_submits_a_login_is_classified_as_use_not_noise` |
| T1.2 pacing below the volume rules | `DormantTokenRule`, `OffHoursRule`, `DeliberationScore`, `deliberate-spike` | `A_single_deliberate_use_from_a_clean_source_reaches_critical_on_its_own` |
| T1.3 unwatched surface | none — coverage, not code | — |
| T1.4 dedupe collision | signed webhook, replay guard, five-minute tolerance | `A_signature_outside_the_window_is_refused` |
| T1.5 credential spread across addresses | none — see `limitations.md` #1 | — |
| T1.6 quarantine the sensor | none — runbook §3 states the trade | — |
| T2.1 flood to bury a hit | per-source budget, `source-flood`, deliberate hits never throttled | `A_scanner_sweep_produces_one_case_and_a_suppressed_count_rather_than_thirty_cases` |
| T2.2 shared egress collapse | `SharedSourceDetector`, case keys, `shared-source-attribution` | `Two_subscribers_behind_one_carrier_address_get_two_cases`, `A_shared_address_does_not_link_two_tokens_into_one_high_case` |
| T2.3 scanner pose | reputation history, interactive submission lifts the tier | `A_scanner_address_that_submits_a_login_is_not_capped` |
| T2.4 evict the correlation history | none — see `limitations.md` #3 | — |
| T2.5 stay below the automated threshold | decay; deliberation signals | `Scanner_weight_decays_so_a_quiet_source_stops_being_automated` |
| T3.1 cycle addresses | none — see `limitations.md` #2 | — |
| T3.2 frame an address | sharing assessment is recorded on the case | `Two_campaigns_through_a_shared_address_do_not_make_a_case_critical` |
| T3.3 block a legitimate egress | none in code — runbook §4 | — |
| T3.4 insider inflation | bounded by the case key, not by the budget | `One_actor_on_a_dedicated_address_stays_in_one_case` |
| T3.5 metric poisoning | simulation hits excluded from statistics | `A_hit_no_rule_understands_is_left_unclassified_rather_than_guessed` |
| T4.1 edit a record | ordered manifest, position in the leaf | `A_changed_record_is_reported_at_its_position` |
| T4.2 swap two records | ordered, domain-separated pairs; `Reordered` verdict | `Swapping_two_neighbouring_records_does_not_change_a_version_one_root`, `The_same_records_in_another_order_are_reported_as_moved_not_rewritten` |
| T4.3 delete a record | sealed leaf list; `Truncated` verdict | `A_record_deleted_from_the_database_is_caught_by_verification` |
| T4.4 append after sealing | sealed cases excluded from matching; `Extended` verdict | `A_sealed_case_is_not_extended_by_a_later_hit` |
| T4.5 downgrade the case | case digest inside the signature | `A_severity_edited_after_the_fact_is_reported_even_when_the_evidence_is_intact` |
| T4.6 delete the seal | none — see `limitations.md` #4 | — |
| T4.7 read the tag index | none — see `limitations.md` #5 | — |
| T4.8 read the evidence | none — confidentiality is out of the seal's scope | — |
| T4.9 forge the root | HMAC under a key outside the database | `A_forged_seal_does_not_verify` |

Nine techniques have no control at all. Naming them is more useful than padding the table, and they cluster: T1.5, T3.1 and T2.4 are one missing correlation rule and one history-sampling change; T1.6 is a visibility change in the ingestion path; T3.3 is one guard in a response action; T4.6, T4.7 and T4.8 are the three evidence items I would fix next, in that order; and T1.3 is coverage, which no code change in this repository can fix.

### 6.2 The sealing guarantee, stated exactly

For a case sealed at time *t* with key *k*:

1. Every evidence record is bound to the case, its position and its content: `leaf = SHA256("mirsaad-leaf-v2" ‖ incidentId ‖ position ‖ kind ‖ content)`.
2. The root is an ordered, domain-separated Merkle tree over those leaves: `node = SHA256("mirsaad-node-v2" ‖ left ‖ right)`, with an odd node carried up unchanged.
3. The case's own metadata is digested: `digest = SHA256(case fields)`.
4. The seal is `HMAC-SHA256(k, root ‖ digest)`, stored with the ordered leaf hashes and the position-free content hashes.
5. Verification reports one of: `Verified`, `Altered` (with positions), `Truncated`, `Extended`, `Reordered`, `SignatureInvalid`, `NotSealed`; `CaseMetadataIntact` is reported separately because a case can be evidence-intact and metadata-altered.

What that guarantees: given an uncompromised *k*, any change to the evidence or to the case metadata after *t* is detected and classified, and an intact case is provably the case that was sealed. What it does not guarantee: that the seal still exists (T4.6), that the content was secret (T4.8), or that a third party can verify without holding *k* (T4.9).

The format is implementable from the written instructions alone: the seeded demo case in this repository was re-verified in Python from the raw SQLite rows — leaves, root and signature all reproduced — which is the check I would ask a reviewer to repeat.

## 7. Assumptions

- The case signing key and the token pepper are not in the database and are not in the same blast radius as it. Every "detects" verdict in §5 depends on this.
- Ingest source secrets are held to the same standard as the signing key. T1.4 and T3.2 are only available to someone who has one.
- The database is not writable by the attacker for §2 to §4. Those sections assume capability A; §5 assumes B.
- Time is UTC in the database and Africa/Cairo for the working-week rule; a host with a wrong clock moves every window, and nothing in the platform detects that.
- One instance. Two instances behind a load balancer can each admit the full hit budget for one address inside a window, because the budget is evaluated per request rather than under a lock.
