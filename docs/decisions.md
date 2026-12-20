# Decisions

Short records of the choices that shaped Mirsaad, with the alternative that was rejected and why. Written for whoever inherits this next.

## 001 — Tags instead of stored secrets

**Context.** The platform has to answer "which token is this?" for a secret found in a webhook payload, a login form, or a spreadsheet. The obvious implementation stores the generated secret and looks it up.

**Decision.** Store only `HMAC-SHA256(pepper, tokenId)` truncated to a 10-character Crockford-style tag, and embed that tag inside the credential itself. Recognition is a lookup on the tag.

**Why.** A deception platform that stores the plaintext of every fake credential becomes the most valuable database in the estate: one dump and the attacker knows exactly which keys are bait. With tags, a dump of Mirsaad tells you nothing about which of the keys you already hold are real. It also means the same credential can be regenerated for display without a secret store, and a tag read off a screenshot is unambiguous because the alphabet excludes `I`, `O`, `0` and `1`.

**Cost.** The credential must carry the tag in a place that survives, which is why SSH keys are the exception and are recognised by fingerprint instead.

## 002 — Classification before correlation

**Context.** Rules like "three uses in thirty minutes" are easy to write and easy to make useless. A vulnerability scanner walking a bucket listing trips every volume rule in the book.

**Decision.** Every hit is classified first (automated scan, credential misuse, document access, insider risk, unclassified), and the classifier's verdict is an input to the correlator rather than something the console shows afterwards.

**Why.** Severity is a function of intent and volume together. A `GetCallerIdentity` from a residential address and a `ListBuckets` from a scanner's address range are the same event type and completely different signals. Putting the verdict first means a case's severity already accounts for it, instead of an analyst having to mentally discount a Critical that a scanner produced.

## 003 — One open case per source

**Context.** A source that is working through planted credentials generates a hit every few seconds. Opening a case per hit produces an incident queue nobody can read.

**Decision.** The correlator asks whether an open case already exists for the source, and attaches to it if so. Findings accumulate on one case, and escalation is monotonic.

**Why.** The unit of work for a responder is a source, not a hit. Monotonic escalation matters for the same reason: a later weak finding arriving after a strong one must not quietly reduce the case to Medium, which is the failure mode of "recompute severity from the latest hit".

## 004 — Approval gates declared by the action, not the page

**Context.** Playbook steps that change the world need a human. The easy implementation puts a checkbox on the run form.

**Decision.** Each `IResponseAction` declares whether it needs approval and which role may give it; the executor stops at the first step that does and records who decided.

**Why.** The permission belongs to the action, so a playbook author cannot accidentally assemble a run that disables production credentials without a gate by forgetting a flag in the UI. It also means the rule is testable without a browser, which is how it is covered.

## 005 — Merkle root instead of a hash chain

**Context.** Evidence has to be tamper-evident after the case closes.

**Decision.** Build a Merkle tree over the evidence items, store the root on the incident, and keep a proof path per item.

**Why.** A hash chain proves the set is intact only by re-hashing all of it, and it cannot prove a single item without the whole bundle. With proofs, one item can be shown to a third party — a client, an auditor, a lawyer — and verified against a root that was recorded when the case closed. It also makes partial disclosure possible without weakening the guarantee.

## 006 — SQLite by default, PostgreSQL for anything real

**Context.** The project has to be runnable by one person in one command, and also be honest about what a production deployment looks like.

**Decision.** SQLite for local runs and tests, PostgreSQL 16 in compose and CI. Provider selected by `Database:Provider`.

**Why.** A reviewer should not need a database server to see the thing work, but a deception platform that only runs on SQLite is not a serious claim. The cost is real: `DateTimeOffset` comparisons and some `Join` projections do not translate on SQLite, so the model uses UTC `DateTime` and a couple of queries project to an anonymous type before mapping in memory.

## 007 — SignalR for the live console, and nothing else

**Context.** "Real-time" is usually the first thing added and the last thing that carries any weight.

**Decision.** The only live channel is the case and signal stream: a hit that lands anywhere in the estate appears on an open console without a refresh, and a case that changes state pushes the new state. No chat, no presence, no typing indicators.

**Why.** A responder watching a case during an active intrusion should not be polling. That is the one place where a push carries real work, so that is the one place it exists.

## 008 — Score the source before believing the hit

**Context.** Decision 002 puts the classification ahead of the correlation, which fixes the case where a scanner's verdict is read as intent. It does not fix the case where the scanner's *volume* is read as intent, and the classifier's own volume bonus made that worse: nine requests in fifteen minutes raised confidence whether they came from a person retrying a form or from `masscan` walking a bucket listing.

**Decision.** Every hit first updates a decaying profile of its source address, and the profile decides how much the classifier's confidence is worth. Three automated verdicts and no interactive use caps confidence at 0.45 and suppresses escalation from volume. One interactive submission lifts the cap, permanently, because the address that sweeps and then fills in a login form is the case the platform exists for.

**Why.** Reputation is the only signal that separates "this address does this all day" from "this address just did something once", and it is cheap: one row per address, two accumulators, a half-life. It also gives the case board a memory, so an analyst does not have to hold the source's history in their head to read the severity correctly.

**Cost.** A new table, a write on the ingestion path, and a tuning problem: the half-life and the 0.45 ceiling are judgement calls, not derived values. Both are constants in `SourceReputation` with a test on each boundary.

## 009 — A case key instead of an address

**Context.** Decision 003 makes the unit of work a source, which is right until the source is a carrier NAT with thousands of subscribers behind it. Then one address produces one unmanageable case, `cross-campaign` fires on every pair of unrelated subscribers, and the queue teaches responders to ignore Critical.

**Decision.** Keep the rule, change the key. The address is scored for whether it stands for one actor — carrier-grade NAT, a gateway reached by two interactive user agents, a proxy pool, a CI runner — and when it does not, the case key carries the best available discriminator. Source-level rules record instead of escalating on a shared address.

**Why.** A case that cannot be worked is worse than no case: it consumes the attention a real one needs. The discriminator is coarse and forgeable, which is why it only ever splits cases apart and never merges them or raises severity on its own.

**Cost.** Two subscribers with the same browser family behind one carrier address still land in one bucket, and the case file has to say so, which is what `shared-source-attribution` is for.

## 010 — An ordered manifest with the case inside the signature

**Context.** Decision 005 seals a case with a Merkle root over the evidence. The root alone answers "did anything change", which is not the question asked three months later. It also used sorted pair hashing, so two records swapping places produced the same root, and the signature covered the root only, so the case's severity, title and status sat outside it.

**Decision.** Leaves bind the case, the position and the content. Pairs are ordered and domain-separated, so a leaf hash can never be a node hash. The seal row keeps the ordered leaf hashes and a position-free content hash of each record, and the signature covers the root together with a digest of the case metadata. Verification reports a verdict with the positions that changed.

**Why.** "Something is wrong" cannot be taken to an incident review, a client or a regulator. "Record 3 was rewritten, records 0 and 1 were moved, the severity was lowered after closing" can. The content hashes are what make the diagnosis possible without weakening the guarantee: they are never used for integrity, only to say which of five failures occurred.

**Cost.** A second table, a larger signature input, and a format break: bundles exported under the first format need the old verification path, which stays in `EvidenceManifest` and is still tested.
