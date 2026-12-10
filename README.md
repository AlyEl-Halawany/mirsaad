# Mirsaad

**مرصاد** — an ambush post. A deception and honeytoken platform: it plants credentials that should never be used, watches the estate for anyone who uses them, correlates the hit into a case, and keeps the evidence in a form that survives being questioned.

The interesting problem is not "detect that a fake key was used". It is everything after that: was this a scanner or a person, does this source hold one leaked secret or is it walking the estate, has this token sat untouched for six weeks, is the case severe enough to block a production egress rule without asking anyone, and can you prove in three months that the evidence you showed the incident review is the evidence you captured.

![Signals](docs/screenshots/01-signals.png)

## Design direction

Paper and ink, oxide red for anything that is a live threat: a case file on a desk rather than a dark command surface. A threat console is read in a hurry by someone deciding whether to wake a person up, so the interface is a document — dense in facts, calm in colour, and coloured only where a decision is being asked for.

## How it works

```
plant  ->  wait  ->  detect  ->  correlate  ->  case  ->  respond  ->  seal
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

**Correlate.** Seven rules, each with an explicit window and an explicit effect on severity. They are declared once, in `CorrelationRuleCatalogue`, and that same list feeds the Rules page, so the console cannot describe a rule differently from how it behaves.

| Rule | Window | Effect |
| --- | --- | --- |
| `repeat-access` | 30 min | 3+ uses of one token from one source: raises to High |
| `same-source-across-tokens` | 24 h | One source, 2+ distinct tokens: raises to High |
| `cross-campaign` | 24 h | One source reaching two campaigns: raises to Critical |
| `deliberate-use` | per hit | Misuse or insider classification: raises one step |
| `fast-follow` | 5 min | Used within 5 minutes of arming: recorded, no escalation |
| `dormant-token` | 30 days | A month untouched before use: recorded, no escalation |
| `off-hours` | per hit | Outside the Cairo working week: weak alone, useful next to another finding |

A new hit either opens a case or attaches to the open case for that source — the correlator never opens a second case for a source that is already being worked. Risk is a weighted sum of the findings, clamped to 1–100, and escalation is monotonic: a later finding can raise a case's severity, never lower it.

**Respond.** Playbooks are declarative step lists. Each step names an action, and an action that changes the world (blocking an IP, disabling a key, rotating neighbours) declares the approval it needs and the role that may give it. The executor runs automatic steps until it reaches a step that needs a human, then stops and says so. A rejection aborts the run and marks the remaining steps skipped rather than pretending they ran; a failing action fails the run rather than continuing on a half-applied playbook.

**Seal.** Closing a case builds a Merkle tree over every evidence item: each leaf is `SHA256(kind + "\n" + content)` over the item's kind and stored content, the root is stored on the incident and signed with the case key, and each item keeps its proof path. Anyone can later verify a single item against the root without re-reading the whole bundle. The bundle export carries the root and the proofs.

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

46 domain tests, no mocks of the logic under test. They cover the parts where being wrong is expensive:

- every generated credential is recognised back to its token, for all six kinds, including the SSH fingerprint path
- a credential that is not ours is not recognised, and a blob that claims to be a key but does not parse is not treated as one
- the repeat, cross-source, cross-campaign, dormant and fast-follow rules each fire on their boundary and stay quiet one hit below it
- the correlator keeps every finding, takes the worst escalation, and reuses an open case instead of opening a second
- an incident cannot jump from open to closed, a closure reason has to justify the state it moves to, and escalation never lowers severity or score
- a playbook stops at the first step that needs approval, an approval finishes the run, a rejection aborts and skips the rest, a failing action fails the run, a missing handler fails loudly
- a Merkle proof verifies for every leaf, and a single changed byte fails
- coverage metrics count detonated tokens, cold tokens, mean time to detect, mean time to contain and the false-positive rate

## Design decisions

The decisions worth arguing about, and what the alternative was, are in [docs/decisions.md](docs/decisions.md). The short version: tags over stored secrets, classification before correlation, one open case per source, approval gates declared by the action rather than by the page, and a Merkle root rather than a hash chain.

## Limitations

Stated because they are real, not because they are hidden:

- Single-node. The replay guard and the correlation windows are database-backed, so horizontal scale would need a shared cache and a per-source lock before the counts stay correct.
- Alerting is in-console only. There is no email, pager or webhook fan-out; the live hub pushes to open browsers.
- Sessions are cookie-based with seeded local accounts. There is no OIDC/SAML integration, so an enterprise deployment would sit it behind its own proxy.
- The demo seed is deterministic in shape, not in content: token tags depend on the pepper, so they differ per deployment.
- The behaviour that matters is tested at the domain layer; there are no browser tests, so a layout regression would only be caught by looking.

## License

MIT. See [LICENSE](LICENSE).
