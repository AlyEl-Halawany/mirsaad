# Mirsaad

**مرصاد** — an ambush post. A deception and honeytoken platform: it plants credentials that should never be used, watches the estate for anyone who uses them, correlates the hit into a case, and keeps the evidence in a form that survives being questioned.

The interesting problem is not "detect that a fake key was used". It is everything after that: was this a scanner or a person, does this source hold one leaked secret or is it walking the estate, has this token sat untouched for six weeks, is the case severe enough to block a production egress rule without asking anyone, and can you prove in three months that the evidence you showed the incident review is the evidence you captured.

![Signals](docs/screenshots/01-signals.png)

## Design direction

Paper and ink, oxide red for anything that is a live threat: a case file on a desk rather than a dark command surface. A threat console is read in a hurry by someone deciding whether to wake a person up, so the interface is a document — dense in facts, calm in colour, and coloured only where a decision is being asked for.

## How it works

```
plant  ->  wait  ->  detect  ->  weigh  ->  correlate  ->  case  ->  respond  ->  seal
```

**Plant.** Six kinds of token. Five carry a 10-character tag derived by HMAC-SHA256 from the token id and a server-side pepper, in the place a human or a scanner would actually look: the AWS access key id (`AKIA<tag>`), the database user name (`svc_<tag>`), the bearer token prefix (`mrsd_<tag>_…`), the canary document id (`MRD-<tag>`), the decoy service user (`deploy_<tag>`). SSH keys are the exception: the key format is fixed and a key with a tag spliced into it would not load, so a key is recognised by the SHA-256 fingerprint of its public key instead. Recognition is a lookup on the tag or on the fingerprint, which means the platform can name the token behind a leaked secret without ever storing the secret itself.

**Detect.** Three ingestion paths, all idempotent on replay:

| Path | What arrives | Why it exists |
| --- | --- | --- |
| Signed webhook (`POST /api/ingest/{slug}`) | CloudTrail events, database audit rows, paste-site reports | The real deployment shape: something else already knows a credential was used |
| Decoy endpoint (`/d/{slug}/…`) | Any request to a fake service, with headers and body | Catches a person typing the credential into a login form |
| Beacon (`/b/{tag}.gif`) | A fetch of the image embedded in a canary document | Proves the document was opened, not just that it moved |

Only the webhook is signed: an HMAC-SHA256 over the timestamp and the body, compared in constant time and refused outside a short window, so a captured request cannot be replayed the next day. The decoy endpoints and the beacon are open by design, because the attacker is not a client there and there is no shared secret to sign with. They stay attributable without one: the tag in the path can only come from a deployment holding the pepper, and it names the token that was touched.

A hit is classified before it is correlated, into one of five values: `AutomatedScan`, `CredentialMisuse`, `DocumentAccess`, `InsiderRisk` or `Unknown`, which the console shows as automated scan, credential misuse, document access, insider risk and unclassified. Classification reads the shape of the request (the user agent, whether the source is inside the estate, which surface the credential was presented to, and whether a form was filled in), so a scanner's sweep, a submitted login and an authentication from a build agent do not end up with the same verdict.

**Weigh the source.** Before a hit is correlated, the source behind it is scored. Each address keeps a decaying profile: how many automated verdicts it has produced, how many interactive submissions, how many distinct user agents, tokens and campaigns it has reached, and two accumulators — one for scanner-shaped behaviour and one for deliberate behaviour — that halve every 24 hours. A source with three or more automated verdicts and no interactive use is *automated*: its confidence is capped at 0.45 and its volume cannot escalate a case, because volume is the scanner's signature rather than the intruder's. One interactive submission takes it out of that tier immediately, which is the case the model exists to keep visible.

The same profile answers whether the address stands for one actor. Carrier-grade NAT is shared by definition; a private address reached by two different interactive user agents is a gateway; three user agents across two campaigns is a proxy pool or a build runner; a burst of automated hits across several planted tokens from one address and one user agent is a CI runner. When the address is shared the case key carries a discriminator and the source-level rules record instead of escalating, because a carrier NAT touching two campaigns is not evidence that the placement is compromised.

The budget that follows from the tier is a per-source ceiling on how much an address can move the case board: 4 hits per five minutes for an automated source, 12 for an unknown one, 24 for a source with human history. Hits over the ceiling are still recorded — throwing evidence away to save a write is the wrong trade here — but they do not escalate and do not open a case, and the suppressed count surfaces as a finding on the next admitted hit. A deliberate hit is never throttled: what counts as deliberate is the behaviour, not the label, so a scanner presenting a real key is still throttled while a person filling in a form is not.

**Correlate.** Ten rules, each with an explicit window and an explicit effect on severity. They are declared once, in `CorrelationRuleCatalogue`, and that same list feeds the Rules page, so the console cannot describe a rule differently from how it behaves.

| Rule | Window | Effect |
| --- | --- | --- |
| `repeat-access` | 30 min | 3+ uses of one token from one source: raises to High |
| `same-source-across-tokens` | 24 h | One source, 2+ distinct tokens: raises to High, recorded only on a shared address |
| `cross-campaign` | 24 h | One source reaching two campaigns: raises to Critical, recorded only on a shared address |
| `deliberate-use` | per hit | Misuse or insider classification: raises one step |
| `deliberate-spike` | per hit | One deliberate hit that clears the bar set for its source: raises to Critical without waiting for a second event |
| `shared-source-attribution` | per hit | The case is one bucket of a shared address: recorded, no escalation |
| `source-flood` | per window | The source exceeded its hit budget: recorded, raises to High past 20 suppressed hits |
| `fast-follow` | 5 min | Used within 5 minutes of arming: recorded, no escalation |
| `dormant-token` | 30 days | A month untouched before use: recorded, no escalation |
| `off-hours` | per hit | Outside the Cairo working week: weak alone, useful next to another finding |

A new hit either opens a case or attaches to the open case for its **case key** — the address alone for a dedicated source, the address plus the best available discriminator for a shared one — so two subscribers behind one carrier NAT are two cases and one actor is never split across several. Risk is a weighted sum of the findings, clamped to 1–100, and escalation is monotonic: a later finding can raise a case's severity, never lower it.

**Respond.** Playbooks are declarative step lists. Each step names an action, and an action that changes the world (blocking an IP, disabling a key, rotating neighbours) declares the approval it needs and the role that may give it. The executor runs automatic steps until it reaches a step that needs a human, then stops and says so. A rejection aborts the run and marks the remaining steps skipped rather than pretending they ran; a failing action fails the run rather than continuing on a half-applied playbook.

**Seal.** Closing a case builds an ordered Merkle tree over every evidence item. Each leaf is `SHA256("mirsaad-leaf-v2" + incident id + position + kind + content)`, so a leaf belongs to one case and to one place in it; each pair is hashed as `SHA256("mirsaad-node-v2" + left + right)`, without the sorting that would let two records swap places unnoticed. The root, the ordered leaf hashes, the position-free content hashes and a digest of the case's own metadata — reference, title, severity, status, times, detection count, summary — are written to a seal row and signed with the case key in one HMAC.

That record is what makes a later question answerable. `POST /api/incidents/{id}/evidence/verify` re-derives the seal from the rows that exist now and reports a verdict — verified, altered, truncated, extended, reordered, or a signature that does not hold — with the positions that changed, rather than only that something did. A severity edited after closing is a failed verification even when every evidence record is intact. A case that was never sealed exports no signature at all, instead of a signature computed at export time over a root nobody ever attested. The bundle carries the root, the digest, a proof per record and the verdict, and the verification notes are enough to re-implement the check in another language: the seeded case in this repository was verified independently in Python from the raw rows.

## Architecture

```mermaid
flowchart LR
  subgraph sources[Outside the estate]
    ct[CloudTrail / DB audit]
    paste[Paste monitors]
    attacker[Whoever found the credential]
  end

  subgraph web[Mirsaad.Web · Razor Pages + SignalR]
    ingest[Ingestion endpoints<br/>HMAC + replay guard]
    decoy[Decoy endpoints<br/>/d /b]
    console[Console pages]
    hub[Live hub]
  end

  subgraph domain[Mirsaad.Domain]
    rec[Credential recognition]
    cls[Classification]
    cor[Correlation<br/>7 rules]
    inc[Incident lifecycle]
    pb[Playbook executor]
    ev[Evidence · Merkle]
    met[Coverage metrics]
  end

  infra[(PostgreSQL 16<br/>SQLite for local)]

  ct --> ingest
  paste --> ingest
  attacker --> decoy
  ingest --> rec --> cls --> cor --> inc
  decoy --> rec
  inc --> pb
  inc --> ev
  inc --> met
  cor --> hub --> console
  domain --> infra
```

`Mirsaad.Domain` holds no framework types: no EF, no ASP.NET, no clock. Time arrives as a `DateTime` and is normalised on the way in, which is what makes the tests able to replay a two-week story in milliseconds and assert on the resulting case, severity and timeline rather than on mocks.

## Running it

```bash
docker compose up --build
```

Then open <http://localhost:8080>. The console seeds two weeks of history on first boot — three campaigns, 38 tokens across the six kinds, three ingestion sources, six cases in different states — and signs you in with:

| Operator | Email | Role |
| --- | --- | --- |
| Admin | `aly@mirsaad.test` | Admin |
| Responder | `responder@mirsaad.test` | Responder |
| Analyst | `analyst@mirsaad.test` | Analyst |

Password for all three seeded operators: `mirsaad1234`. Those accounts exist only when the demo seed runs; a deployment with `Mirsaad__SeedDemoData=false` starts empty.

Without Docker:

```bash
dotnet run --project src/Mirsaad.Web
```

SQLite by default, at `mirsaad.db` in the working directory. PostgreSQL:

```bash
Database__Provider=postgres \
ConnectionStrings__Postgres="Host=localhost;Database=mirsaad;Username=mirsaad;Password=mirsaad" \
dotnet run --project src/Mirsaad.Web
```

Configuration that must match across instances: `Mirsaad__TokenPepper` (derives token tags), `Mirsaad__CaseSigningKey` (signs sealed bundles), `Mirsaad__InternalCidrs` (what counts as inside the estate). The defaults in `appsettings.json` are development values and are not secrets; override them in any real deployment.

### Test detonation

The demo is not a read-only tour. Open a token and use **Detonate** on the token page: the platform sends a synthetic hit through the real ingestion pipeline — recognition, classification, correlation, case creation, live push to the console — so a new case appears in front of you with the rules that fired and the risk score they produced. It is the same code path a real webhook takes, rate-limited per operator, with nothing special-cased for the demo.

![Token detail](docs/screenshots/03-token-detail.png)

## What it looks like

| Token inventory | Case detail |
| --- | --- |
| ![Tokens](docs/screenshots/02-tokens.png) | ![Incident](docs/screenshots/05-incident-detail.png) |

| Playbooks | Coverage |
| --- | --- |
| ![Playbooks](docs/screenshots/06-playbooks.png) | ![Coverage](docs/screenshots/07-coverage.png) |

| Rules | A decoy login |
| --- | --- |
| ![Rules](docs/screenshots/08-rules.png) | ![Decoy](docs/screenshots/10-decoy-login.png) |

## Tests

```bash
dotnet test
```

114 tests, no mocks of the logic under test. Six of them drive the real ingestion pipeline against a real SQLite database; the rest are pure domain tests. They cover the parts where being wrong is expensive:

- every generated credential is recognised back to its token, for all six kinds, including the SSH fingerprint path
- a credential that is not ours is not recognised, and a blob that claims to be a key but does not parse is not treated as one
- the repeat, cross-source, cross-campaign, dormant and fast-follow rules each fire on their boundary and stay quiet one hit below it
- the correlator keeps every finding, takes the worst escalation, and reuses an open case instead of opening a second
- an incident cannot jump from open to closed, a closure reason has to justify the state it moves to, and escalation never lowers severity or score
- a playbook stops at the first step that needs approval, an approval finishes the run, a rejection aborts and skips the rest, a failing action fails the run, a missing handler fails loudly
- a Merkle proof verifies for every leaf at every tree size, a leaf cannot be moved to another position or into another case, and two neighbouring records swapping places changes the root
- a sealed case verifies from the database; an edited record, a deleted record, a record added after sealing, a rearranged case, a downgraded severity and a forged seal are each reported as their own verdict
- a scanner address is capped at 0.45 confidence and cannot escalate on volume, while one interactive submission from that address is neither capped nor throttled
- carrier-grade NAT splits into one case per user agent, a dedicated address stays one case, and two campaigns through a shared address no longer make a case Critical
- a single deliberate hit from a clean source reaches Critical on its own; the same hit from a shared or automated source waits for corroboration
- thirty hits from one scanner produce one case and a suppressed count, not thirty cases
- coverage metrics count detonated tokens, cold tokens, mean time to detect, mean time to contain and the false-positive rate

## Design decisions

The decisions worth arguing about, and what the alternative was, are in [docs/decisions.md](docs/decisions.md). The short version: tags over stored secrets, classification before correlation, a source scored before its hit is believed, one open case per case key rather than per address, approval gates declared by the action rather than by the page, and an ordered Merkle manifest with the case metadata inside the signature rather than a root over whatever the rows say today.

## Threat model and incident response

The threat model, the first fifteen minutes of a Critical case, and the limitations I would fix next are in [docs/threat-model.md](docs/threat-model.md), [docs/operator-runbook.md](docs/operator-runbook.md) and [docs/limitations.md](docs/limitations.md).

## Limitations

Stated because they are real, not because they are hidden:

- Single-node. The replay guard and the correlation windows are database-backed, so horizontal scale would need a shared cache and a per-source lock before the counts stay correct.
- Alerting is in-console only. There is no email, pager or webhook fan-out; the live hub pushes to open browsers.
- Sessions are cookie-based with seeded local accounts. There is no OIDC/SAML integration, so an enterprise deployment would sit it behind its own proxy.
- The demo seed is deterministic in shape, not in content: token tags depend on the pepper, so they differ per deployment.
- The behaviour that matters is tested at the domain layer and through the pipeline; there are no browser tests, so a layout regression would only be caught by looking.
- Source reputation lives in the database but the hit budget is evaluated against the wall clock at ingestion, so two instances behind a load balancer can each admit the full budget for the same address inside one window.
- Attribution behind a shared address is a bucket, not a person: the case key narrows which hits belong together, it does not identify who sent them.
- Only PostgreSQL gets migrations, and no migration has been generated for the two new tables (`source_profiles`, `evidence_seals`). SQLite creates them on first boot; a PostgreSQL deployment that already has a schema needs a migration before it will start.

## License

MIT. See [LICENSE](LICENSE).
