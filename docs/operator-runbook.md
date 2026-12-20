# Operator runbook — the first fifteen minutes of a Critical case

Written for the person who is on call, has just been paged, and has fifteen minutes before someone senior asks what is happening. The goal of the first quarter hour is not containment. It is to establish whether the case is real, what it touched, and what would make it worse if you did it in the wrong order.

Two things are true of every Critical case in this platform and are worth reading before the timer starts:

- **The playbook has already run its automatic steps.** On a `credential-touched` or `decoy-login-attempt` case, `snapshot-evidence`, `quarantine-token` and `notify-on-call` execute before a human sees the case. By the time you open it, the token is quarantined and the evidence is in the case file.
- **Quarantine is one-way in the application.** Only an `Armed` token can raise a hit (`TokenStatus.CanDetonate`), and `Honeytoken.Arm` refuses anything that is not `Draft`. There is no re-arm action. Quarantining a token does not just contain it — it permanently removes the sensor, and the case file does not record that this happened. If you want to keep watching that credential, you needed to decide that before the playbook ran, which is why §3 exists.

## 1. Minute 0–2 — Decide whether to believe the severity

Open the case (`/Incidents/Detail?id=…`) and read four things, in this order. Do not read the timeline first; it is long and it is not the decision.

| Read | Where | What you are deciding |
| --- | --- | --- |
| The classification and its confidence | case header, findings list | `CredentialMisuse` at 0.88+ with an interactive submission is a person. `AutomatedScan` at 0.55 is a sweep. |
| The source tier | `signals` row for the hit, and the case findings | `Automated` means the address has produced three or more automated verdicts and no interactive use. If it is `Automated`, the severity came from something other than this hit's confidence — find out what. |
| Whether the source is shared | the `shared-source-attribution` finding | If it is present, the case is a *bucket* of an address, not a person. Two subscribers behind a carrier NAT are two cases, and this one may be neither of them. |
| Why it is Critical | the findings list, top to bottom | Each finding names its rule and its weight. `deliberate-spike` means one hit cleared the bar on its own. `cross-campaign` means two campaigns were reached from one address. If you cannot name the finding that made it Critical, do not treat it as Critical yet. |

**The decision at minute 2:** is this a person using a planted credential, or is it a machine that found it? Write the answer down with the finding that supports it. Everything after this is either confirmation or a change of mind, and a change of mind needs a reason.

If the case is Critical because of `deliberate-spike` and the source tier is `Mixed` or `Unknown`, treat it as real. That rule only fires on a single hit at 0.9+ confidence with a deliberation score above the bar set for that source.

If it is Critical because of `cross-campaign` on a *dedicated* address, the placement is compromised — two campaigns reached from one address means the tokens were not found one at a time. That is a different incident from "one key leaked" and it needs a different response.

## 2. Minute 2–5 — Establish the blast radius

Three facts, all available without leaving the console.

1. **Which tokens.** The case lists the hits; each names a token. For every token, open it and read `PlacementHint` — that is where the credential was planted, in the operator's own words. A token placed in a repository and a token placed in a wiki page are different exposures.
2. **Which asset and whose.** The token's `AssetId` resolves to the asset, its owner team and its owner. That is the person to call, and they are the only person who can tell you what the credential would actually reach.
3. **Whether the credential is live.** A planted credential is by definition not live — the platform never plants a working secret — so the question is not "what did they reach with it" but "what did they *think* they reached, and what did they do next". The raw payload of each hit is in the case file; the path and the method tell you which surface they aimed at.

While you do this, note the suppressed-hit count if the `source-flood` finding is present. A large suppressed count on the same address means the attacker, or a scanner, has been generating volume. It does not change the response; it changes how much you trust a quiet-looking history.

## 3. Minute 5–8 — Decide the sensor question before anything else

This is the step the platform does not prompt you for and the one that is hardest to undo.

The token is already quarantined. If the attacker is still using that credential, every further use is now invisible: `HitIngestionService` rejects hits on a non-armed token with "token … is quarantined, so hits on it are ignored", and that rejection is a return value, not a record.

Ask: **do I want to keep watching this credential, or do I want it contained?**

- *Keep watching* — the attacker does not yet know the credential is bait, and their next use is worth more than this one. This requires a token that is still armed. If it is already quarantined there is no supported way back; the options are a new token on the same asset, or accepting that the sensor is off. Decide now, not at minute 40.
- *Contain* — the attacker knows, or the credential's placement is burned. Quarantine is correct and the loss of the sensor is acceptable. Say so in the case, because the next person will otherwise assume the silence means nothing is happening.

Either way, write one line in the case timeline naming the choice and the reason. The timeline is the only place a decision like this survives.

## 4. Minute 8–11 — Approve or refuse the response steps

The playbook is waiting at the first step that needs a responder: `block-source-ip`, then `rotate-adjacent-credentials`. Both are `Responder`-gated, both are recorded with your name, and both are one click in the console or one call to `/api/playbook-runs/{id}/approve`.

Before you approve the block, check the sharing finding one more time.

- **Dedicated address.** Blocking is cheap and reversible: the platform records a block decision in `BlockedSources`; it does not touch a firewall itself. Approve if the classification is deliberate, and note the address in the case.
- **Shared address** (carrier NAT, a corporate egress, a proxy pool, a CI runner). Blocking the address blocks every subscriber behind it, including the people who are not the attacker, and the platform will not stop you. Treat the block as a request to block a *session*, not an address, and escalate the decision to whoever owns that egress. If you cannot reach them inside the window, do not approve the block and say why in the case.

Before you approve the rotation, understand what it does: `rotate-adjacent-credentials` opens rotation tasks for every other armed credential on the same asset. It does not rotate anything itself. That is the right shape — a rotation is a change to a real system and the platform does not pretend to own one — but it means the approval creates work for someone else, and someone has to do it. If you approve it, name the person in the case.

## 5. Minute 11–15 — Preserve, seal, and hand over

Do not close the case to seal it. Closing is a decision about the incident; sealing is a decision about the record, and the two are separate calls in this platform (`POST /api/incidents/{id}/seal`).

1. **Seal only when the evidence is complete** — that is, when you are done adding to it. Sealing is once: `Incident.Seal` throws on a second attempt, and a case that could be re-sealed would prove nothing. A hit that arrives after sealing opens a new case rather than extending the sealed one, which is deliberate.
2. **Verify what you sealed.** `POST /api/incidents/{id}/evidence/verify` re-derives the manifest from the rows that exist now and answers with a verdict:

```bash
# MIRSAAD is the console's base URL, cookies.txt the operator session
curl -s -X POST "$MIRSAAD/api/incidents/$ID/evidence/verify" -b cookies.txt | jq
```

A healthy answer is `"verdict": "Verified"`, `"intact": true`, and a `verifiedPositions` list as long as the case. Anything else is a finding in its own right: `Altered` names the positions that changed, `Truncated` names how many records are missing, `Reordered` means the set is the sealed set in a different order, and `SignatureInvalid` means the seal itself was replaced. If you get anything but `Verified`, do not close the case — escalate it, because the evidence is now the incident.
3. **Take the bundle out of the platform.** `GET /api/incidents/{id}/bundle` returns the case file with a proof per record and the verdict. Store it wherever the incident record lives (ticket, case management, the client's portal). The seal protects the platform's copy from being rewritten; it cannot protect against the platform's copy being deleted, and a copy held somewhere else is the only answer to that.
4. **Hand over with the four facts**, in this order: what was used and where it was planted; who was reached (the case key, and whether it is shared); what you decided about the sensor; what is waiting for approval. Anything longer will not be read.

## 6. What the platform does not tell you

The honest list. Every item is a question you will ask in the first fifteen minutes and will not get an answer to from the console.

| Missing | Why it matters | Where it would come from |
| --- | --- | --- |
| **Who is behind the address** | The case key narrows a shared address to a user-agent family. It does not name a person, a subscriber or a session. | ASN and geolocation enrichment, and a session token that survives more than one request. |
| **Whether the address is a carrier NAT or a corporation** | The sharing assessment infers it from behaviour. A dedicated-looking address that is actually an office egress reads as one actor. | An address-intelligence feed, or a list of the organisation's own egress ranges in configuration. |
| **What the attacker did after the hit** | The platform records the use of the credential. It does not record the API calls that followed, because it is not in that path. | The signed source's own logs, correlated by the same session. |
| **Whether a block actually happened** | `BlockSourceIpAction` writes a block *decision* to `BlockedSources`. Nothing applies it to a firewall and nothing reports back. | A firewall sync that reads the table and writes an acknowledgement. |
| **Whether the token was still armed when the hit arrived** | The playbook quarantines the token automatically, and the case file does not say so. A silent token looks like a quiet attacker. | A timeline entry written by `QuarantineTokenAction`. |
| **How much history the correlation engine actually saw** | `EfHitHistory` reads the newest 500 rows per source. A decision made on 500 of 40,000 rows is presented as a decision made on all of them. | A truncation flag on the correlation decision. |
| **Whether this actor has hit other cases** | There is no cross-case view by credential or by prefix. Nine addresses and one credential are nine unrelated cases. | A cross-source rule and a case-search by token. |
| **What the evidence was before someone edited it** | Verification tells you *that* record 3 changed and that the seal is intact. It cannot show you the original bytes, because the platform only kept the hash. | A sealed copy of the content outside the platform (the bundle in step 5 is exactly this). |
| **Whether the case is inside a retention or legal-hold window** | There is no retention policy and no hold flag. Nothing prevents a later cleanup from deleting a sealed case, and deleting the seal makes the case look like it was never sealed. | A retention job that refuses to touch sealed cases, and a hold flag on the incident. |

## 7. Checklist

Copy this into the case as you go. Fifteen minutes is not enough to remember it.

- [ ] Classification and confidence read, and the finding that made it Critical named
- [ ] Source tier read: `Automated`, `Mixed`, `Deliberate` or `Unknown`
- [ ] Sharing finding checked: dedicated or shared, and the case key written down
- [ ] Tokens listed, placement hints read, asset owner identified
- [ ] Sensor decision made and written to the timeline: keep watching, or contain
- [ ] Block approved or refused, with the sharing decision stated
- [ ] Rotation approved or refused, with the person named
- [ ] Case sealed at the right moment, not at closure
- [ ] Verification run, verdict recorded
- [ ] Bundle exported and stored outside the platform
- [ ] Handover sent with the four facts

## 8. Two variants worth rehearsing

**A Critical case on a shared address.** The `shared-source-attribution` finding is present, the source tier is `Unknown`, and `deliberate-spike` is absent because a shared address needs corroboration at 0.85 deliberation. The case is Critical because of `deliberate-use` on a token planted at Critical, not because of the hit's own confidence. The right first move is not a block: it is to ask which subscriber, and the answer is "the browser family and nothing more". Record that the case is a bucket. Do not approve the block without the egress owner.

**A Critical case from an internal address.** `InternalSourceRule` returns `InsiderRisk` at 0.9, `deliberate-use` escalates a step, and `RiskScore` adds 8 for an internal source. This is the case the platform exists to produce and the one most likely to be a false positive, because an internal address is often a VPN concentrator or a jump host rather than the person. Check the interactive-agent count in the sharing assessment before you call it an insider: two different browsers behind one private address is a gateway, not a person. Insider hits bypass the rate budget by design, so volume from an internal address is not evidence of anything except volume.
