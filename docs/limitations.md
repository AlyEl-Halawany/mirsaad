# Remaining limitations

What is still wrong, ordered by what I would fix first. Each entry says what the limitation is, what it costs, and what the fix would be. Everything here is a gap in the current code, not a "future work" list: the things that were fixed in this revision are in `threat-model.md` §6.

## 1. No rule correlates one credential across several addresses

`RepeatAccessRule` keys on the token *and* the source address. `SameSourceAcrossTokensRule` and `CrossCampaignRule` key on the address. Nothing reads `TokenHistory` across sources, even though the ingestion path already loads it (`EfHitHistory.RecentByTokenAsync`).

**Cost.** The cleanest evasion available to an attacker: use the same planted credential from three addresses and you get three unrelated cases with no finding between them. It is threat T1.5 and it is the reason T3.1 (address cycling) works.

**Fix.** One rule in the catalogue: "one token used from N distinct addresses inside a window", weighted like `same-source-across-tokens` and escalating to High at three. The data is already in `CorrelationInput.TokenHistory`; it needs a `SourceIp` group-by and a finding. The only design question is the window — 24 hours matches the other two, and a longer one (7 days) would catch a slower attacker at the cost of more false positives from a token that was pasted into a shared document.

## 2. Address cycling still produces one case per address

The case key deliberately does not merge addresses, because merging is what made carrier NAT unmanageable (threat T2.2). The consequence is that an attacker with a proxy pool or an IPv6 /64 gets one case per address, each at the token's planted severity, with no relationship between them.

**Cost.** Unbounded queue growth and a responder who learns that Critical cases are usually nothing.

**Fix.** Cluster at the prefix rather than the address, per token: `SourceAddress.Prefix` already exists (`/24` for IPv4, `/64` for IPv6) and is indexed on `source_profiles`. A rule that says "the same token was used from three addresses inside one /24" catches the cheap version without reintroducing the NAT problem, because it clusters per token rather than per source. The hard version — three addresses in three different /8s — needs the rule in #1.

## 3. The correlation history is capped at 500 rows per source, silently

`EfHitHistory.QueryAsync` reads the newest 500 rows for a source inside the window and the rules reason over that page. A source with 40,000 hits inside 24 hours gets a decision based on its last 500, and nothing reports that the page was truncated (threat T2.4).

**Cost.** An attacker can evict their own earlier hits from the history the rules see, by generating a burst before the use that matters. The budget added in this revision does not help, because suppressed hits are still stored and still occupy the page.

**Fix.** Two changes, both small: make the page a sample rather than a prefix (oldest, newest, and a count, or a per-token rollup), and put a `historyTruncated` flag on `CorrelationDecision` so the case file says the decision was made on partial data. The second is the more important of the two, because a wrong decision that knows it is uncertain is recoverable and a wrong decision that looks certain is not.

## 4. Deleting the seal is indistinguishable from never sealing

The seal lives in the same database as the evidence. `DELETE FROM evidence_seals` plus a cleared `ManifestRoot` produces a case that reports `NotSealed` — the same verdict as a case that was never sealed (threat T4.6).

**Cost.** The tamper-evidence guarantee has an exit: destroy the attestation rather than the evidence.

**Fix.** Publish the root and the signature somewhere the platform does not control at seal time — a ticket, the customer's portal, a transparency log, a signed email to the case owner. A case that matters is a case whose root has already left the building. The code change is one outbound call in `CaseSealer.SealAsync` and a `PublishedAt` column on the seal; the process change is deciding where.

## 5. The tag index tells a database reader which credentials are bait

`honeytokens."Tag"` stores the tag in plaintext, and the tag is embedded in the credential itself. An attacker with database read access compares the tag portion of the credentials they hold against that column and knows which are bait before using any of them (threat T4.7).

**Cost.** A database read converts the deception platform into a list of what to avoid. `docs/decisions.md` 001 claims a dump "tells you nothing about which of the keys you already hold are real", which is true of the secret and not true of the classification.

**Fix.** Store `HMAC(pepper, tag)` instead of the tag, and look up by hashing the presented tag. The pepper is in configuration, not the database, so a dump no longer answers the question. The credential format does not change. The work is threading the pepper into `EfTokenLookup` and the decoy-endpoint resolver, which is why it is here rather than half-done.

## 6. The signing key is symmetric, so only the platform can verify a bundle

`EvidenceVerifier.Sign` is an HMAC under `CaseSigningKey`. Verification requires the same key, which means an external auditor has to be given the power to forge a bundle in order to check one.

**Cost.** The bundle's evidentiary value stops at the platform's boundary. A client cannot verify a case file without being trusted with the ability to fake one.

**Fix.** Sign the root and the case digest with an asymmetric key (Ed25519 is the obvious choice in .NET 10) and publish the public half. Old bundles keep the HMAC path for verification, exactly as the format-1 path is kept today. The seal row already carries a `SignatureAlgorithm` string, so the format does not need to change.

## 7. A quarantined token is a silent sensor, and the playbook quarantines automatically

Only an `Armed` token can detonate, `Honeytoken.Arm` refuses anything that is not `Draft`, and the default `credential-touched` playbook runs `quarantine-token` as its second step. So a Critical case arrives with the sensor already off, with no re-arm path in the application, and with nothing in the case file saying so (threat T1.6).

**Cost.** Every subsequent use of that credential is invisible, and an analyst reading a quiet timeline cannot tell "nobody is using it" from "we stopped listening".

**Fix.** Three parts: record a hit with a `quarantined-token` marker instead of dropping it (`HitIngestionService` returns `IngestOutcome.Rejected` and writes nothing today); write a timeline entry from `QuarantineTokenAction`; and add a re-arm path guarded by an Admin role so that "keep watching" is a decision the platform can actually implement. The first two are an afternoon.

## 8. The response actions record intent, not effect

`BlockSourceIpAction` writes a row to `BlockedSources`; nothing applies it to a firewall and nothing reports back. `RotateAdjacentCredentialsAction` opens `RotationTasks`; nothing rotates anything. That is the honest design for a platform that does not own the estate, but the case file reads as though something happened.

**Cost.** A responder closes a case believing an address is blocked. It is not, unless a sync outside the repository consumed the row.

**Fix.** Give `BlockedSources` a `State` (`Pending`, `Applied`, `Failed`) and a consumer contract that writes it back, and show the state on the case. Until then, the runbook says plainly that the block is a decision, not an action.

## 9. The block action does not consult the sharing assessment

`BlockSourceIpAction` takes an address and a reason. The platform knows at that moment whether the address is shared — `SourceContext.Shared` is on the incident and `shared-source-attribution` is in the findings — and the action does not look at either (threat T3.3).

**Cost.** A responder under time pressure blocks a carrier NAT or an office egress. This is the highest-consequence gap in the response path.

**Fix.** Refuse to record a block on a shared address unless the approval carries an explicit acknowledgement of what is being blocked, and put the affected population in the step's output. Small change in `ResponseActions`, one test.

## 10. The hit budget is not safe across instances

`SourceRateLimit.Evaluate` reads and increments `AdmittedInWindow` on the tracked profile row, but nothing locks it. Two instances handling hits for the same address concurrently can each admit the full budget inside one window.

**Cost.** The budget is a noise control, so the failure mode is more cases than intended rather than a wrong decision. It matters at scale and not before.

**Fix.** A conditional update (`UPDATE … SET admitted = admitted + 1 WHERE admitted < @capacity`) rather than a read-modify-write, or a per-source lock as `docs/decisions.md` already notes for the replay guard.

## 11. PostgreSQL has no migration for the two new tables

`source_profiles` and `evidence_seals` are created by `EnsureCreated` on SQLite, which is the local and test path. The PostgreSQL path calls `MigrateAsync`, and there are no migrations in the repository — not before this change and not after it. A PostgreSQL deployment that already has a schema will start and then fail on the first hit.

**Cost.** The deployment path that the README calls "anything real" is the one that cannot apply this change.

**Fix.** Generate the initial migration set (`dotnet ef migrations add`), which is worth doing regardless of this revision, and add the two tables to it.

## 12. Evidence content is stored in plaintext

The seal proves integrity. It says nothing about confidentiality: an attacker with database read access reads exactly what the platform captured (threat T4.8).

**Cost.** For a deployment handling regulated data, the case file is a liability in the same database the attacker is already reading.

**Fix.** Encrypt the content at rest with a key outside the database, and hash the ciphertext. The verification instructions change from "hash the content" to "hash the stored ciphertext", which is a format-3 change and should be done together with #6.

## 13. There is no retention policy and no legal hold

Nothing prevents a cleanup job — or a person with database access — from deleting a closed case. The seal goes with it (#4).

**Fix.** A retention job that refuses to touch sealed cases, and a hold flag on the incident that the job also respects. Both are small; the reason they are not done is that retention is a policy question about the deployment, not a property of the code.

## 14. Two smaller things

- **The clock is trusted.** Every window, the five-minute webhook tolerance and the Cairo working-week rule assume the host clock is right. Nothing detects a host whose clock has drifted, and a drifted clock silently moves every boundary in the platform.
- **The demo seeder generates a credential for an id the token does not keep.** `DemoDataSeeder.PlantAsync` derives the credential from `Guid.NewGuid()` and then constructs `Honeytoken`, which assigns its own id. Recognition still works because the lookup is by the tag stored on the token, but the property that "the same token always derives the same tag" (`TokenTests`) does not hold for seeded data. It is a demo-data defect, not a detection defect, and it would confuse anyone who tried to regenerate a seeded credential from its token id.
