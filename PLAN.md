# Spec — Log Secrets Hunter

**Status:** Specced Dec 23, 2026. Not started. Lower priority — post-leave project
(see `positioning-plan.md`). Build sessions are sized at 60–90 minutes each.
**Owner:** Dylan (designer / evaluator). Build help via his usual agent workflow
is fine; the corpus design, the layer-boundary decisions (what the LLM may and
may not judge), and the evaluation verdicts must be his judgment — the repo's
value is evidencing *his* production security engineering and his skepticism
about where LLMs belong in a pipeline.

Origin: Dylan's Dec 22, 2026 e-discovery design question — how to find secrets,
credentials, and PII across a large volume of application logs with an LLM in
the loop without creating a defensibility or leakage problem. This spec is that
design, productized as a portfolio artifact.

## 1. Purpose

Application logs leak secrets in *templates*, not lines: a million log lines
are a few hundred message templates, and the secrets live in the variable
slots. Log Secrets Hunter is a Python pipeline that exploits that structure —
(1) cluster log lines into templates, (2) run deterministic scanners
(regex, entropy, known-format detectors) over templates and their samples,
(3) send only the genuinely ambiguous remainder to an LLM judge that returns
structured verdicts, and (4) emit a defensible report in which **secret values
are never echoed — only redacted fingerprints** (type, location, length, and a
salted hash prefix sufficient to correlate duplicates without recovering the
value). The pipeline is evaluated on a seeded synthetic corpus with planted
secrets, reporting precision/recall per layer. It is the "production-grade
Python security automation" artifact the calibrated plan calls for: Python
12/30 postings, any-coding 16/30, AI-assisted security engineering in the
S&P Global / NowSecure pattern (build security tooling *with* agents, judge
the results like an engineer).

**Non-goals:** Not a replacement for gitleaks/truffleHog on source code (this
is logs, a different shape), not a SIEM, not a real-time/streaming system —
batch over files. Never run against employer logs: the corpus is synthetic,
and any real-world trial is Dylan's own homelab/service logs, by his explicit
choice, with output kept out of the repo. The LLM judge never sees raw
high-confidence secrets (the scanner layer redacts before anything ambiguous
is escalated — see §4), and the tool never attempts to validate whether a
found credential is live. No network calls except the optional LLM API call;
a fully offline deterministic mode is a first-class configuration, not a
degraded one.

## 2. Deliverables (definition of done)

1. A Python CLI (`loghunter`) that takes log files (plain text and JSON-lines)
   and produces: a findings report (JSON + human-readable Markdown) and a
   run manifest. Installable from the repo, pinned dependencies.
2. Template clustering stage: Drain-style fixed-depth template extraction
   (implemented or via a pinned library, decided in Phase 0 with the reason
   recorded), emitting per-template: template string, line count, sample
   lines (redacted), and variable-slot positions.
3. Scanner layer: detectors for AWS access key IDs / secret keys, generic
   bearer/JWT tokens, private-key headers, connection strings with embedded
   passwords, basic-auth URLs, high-entropy strings in suspicious slots,
   email addresses, US SSNs, and payment-card numbers (Luhn-checked). Each
   detector is a unit with its own tests and a documented false-positive
   profile.
4. LLM judge layer: structured verdicts (`secret | pii | benign |
   needs-human`) with a reason code, invoked **only** on scanner-ambiguous
   candidates, behind a config flag, with the exact model/prompt version
   recorded in the manifest. Candidates are redacted to the maximum extent
   compatible with judging (structure and context visible, candidate value
   masked beyond a short prefix) — and the judge's output is validated
   against a schema; malformed verdicts are treated as `needs-human`, never
   guessed.
5. A seeded synthetic corpus (`corpus/`): generated log files across at least
   4 application archetypes (web API, auth service, worker/queue, DEBUG-verbose
   framework app) with a ground-truth manifest of every planted secret/PII
   item (location, type, layer-expected), plus a larger set of benign
   lookalikes (session IDs, UUIDs, hashes, public keys, test fixtures,
   example.com credentials) designed to bait false positives.
6. An evaluation report (`docs/evaluation.md`): per-layer and end-to-end
   precision/recall on the corpus, the false-positive taxonomy with examples,
   cost/latency of the LLM layer (calls made, tokens, wall time), and an
   honest "where this breaks" section.
7. A hash-chained run manifest: input file hashes, config hash, detector
   versions, model/prompt version if the judge ran — so a run can be
   re-produced and a report can be tied to exactly what produced it (the
   e-discovery defensibility story, in miniature).
8. A README a hiring manager can understand in 3 minutes.

## 3. Repo layout

```
log-secrets-hunter/
├── README.md
├── PLAN.md                  # this spec
├── docs/
│   ├── design.md            # layer boundaries and why; what the LLM never sees
│   ├── evaluation.md        # precision/recall report (deliverable 6)
│   └── detector-notes.md    # per-detector FP profiles and tuning decisions
├── loghunter/
│   ├── cli.py               # entry point, config, exit codes
│   ├── ingest.py            # text + JSONL parsing, encoding edge cases
│   ├── templates.py         # Drain-style clustering, slot extraction
│   ├── detectors/           # one module per detector family
│   │   ├── aws.py  jwt.py  keys.py  connstr.py  entropy.py  pii.py
│   ├── judge.py             # LLM judge: redaction, schema, retry/validation
│   ├── report.py            # findings JSON + Markdown, fingerprinting
│   └── manifest.py          # hash-chained run manifest
├── corpus/
│   ├── generators/          # seeded generators per archetype (deterministic seeds)
│   ├── files/               # generated logs (committed, synthetic only)
│   └── ground-truth.json    # every planted item: file, line, type, expected layer
├── tests/
│   ├── test_detectors.py    # per-detector positives/negatives incl. lookalikes
│   ├── test_templates.py    # clustering stability, slot extraction
│   ├── test_judge.py        # schema validation, redaction, offline behavior (mocked API)
│   ├── test_report.py       # no-secret-in-output invariant tests
│   └── test_e2e.py          # full pipeline on a small corpus slice vs ground truth
├── config/
│   └── default.yml          # thresholds, enabled detectors, judge on/off + model
├── .gitlab-ci.yml           # pytest + lint; judge tests mocked — CI makes no LLM calls
└── requirements.txt         # pinned: pydantic, pyyaml, pytest (+ drain3 if chosen)
```

## 4. Key design decisions (made in the spec, not left to the build)

- **Redaction before escalation.** The scanner layer classifies candidates
  into high-confidence (reported directly, never sent anywhere), benign
  (dropped, counted), and ambiguous. Only ambiguous candidates reach the
  judge, and they reach it masked. A candidate the scanners are *sure* about
  is never exposed to a third-party API to be re-confirmed.
- **Fingerprints, not values.** Reports carry: detector, file/line, template
  id, value type, length, character-class summary, and `sha256(value + run
  salt)` truncated — enough to dedupe ("this same password appears in 40k
  lines across 3 services") without the report becoming a secrets file
  itself. The run salt lives outside the repo; reports generated without it
  are marked non-correlatable.
- **Deterministic first, LLM last, human final.** Every stage's output is
  reproducible except the judge's; the judge's verdicts are therefore
  advisory labels layered over deterministic facts, and `needs-human` is a
  success state, not an error.
- **Offline mode is real.** With the judge disabled, the pipeline still
  produces a complete report; ambiguous candidates are reported as
  `unjudged-ambiguous` with counts. The evaluation reports both modes.

## 5. Testing & CI

Per Dylan's coding rule: breakage modes are in the brief and the tests up
front; a green suite is not verification — detector behavior on the
lookalike corpus gets read by hand each phase.

- **Invariant tests (the ones that matter most):** no planted secret value,
  nor any substring of it longer than the allowed prefix, appears anywhere
  in any output artifact (report, manifest, logs of the tool itself) — an
  automated sweep over outputs using the ground-truth values; the judge
  module cannot be invoked with an unredacted high-confidence candidate
  (tested by construction: judge input type only accepts the masked
  candidate object); judge disabled → zero network calls (socket-blocked
  test).
- **Detector tests:** each detector gets true positives in multiple surface
  forms (quoted, URL-encoded, split across a template slot, inside JSON
  string values) and hard negatives: UUIDs, git SHAs, session IDs, CSRF
  tokens, public SSH keys, bcrypt hashes (not directly usable secrets —
  classified per a documented decision, not accidentally), example/fixture
  credentials from public docs, and Dylan's own homelab-style hostnames/IPs
  (PII boundary cases, decided explicitly).
- **Template tests:** clustering is stable across input line *ordering*
  (shuffled corpus → same template set); a template with a secret in a
  *fixed* position (not a slot — e.g., a hardcoded token in a startup banner
  line) is still caught, because the scanner runs over templates *and* a
  sample of raw lines, and a test proves the banner case.
- **Judge tests (mocked):** malformed JSON verdict → `needs-human`; verdict
  for an unknown candidate id → discarded and logged; model returns a
  confident verdict with an empty reason → `needs-human`; API timeout →
  candidate stays `unjudged`, run completes, manifest records the failure.
- **E2E evaluation test:** the pipeline over the full corpus reproduces the
  precision/recall figures in `docs/evaluation.md` within a tolerance band;
  if a detector change moves the numbers, the doc update is part of the
  change, enforced by the test failing until the doc's numbers are
  regenerated by the eval script (not hand-edited).

**Edge cases designed in up front:**
- Multi-GB input file: streaming ingest with bounded memory; a test with a
  generated large file proves the tool doesn't load it whole
- Mixed encodings, CRLF, truncated final lines, JSONL with non-JSON lines
  interleaved, log lines containing literal secret-shaped strings inside
  stack traces (Java exceptions with nested causes)
- The same secret appearing in two different templates and in both plain
  and URL-encoded form — fingerprint correlation must group them (encoded
  form is decoded for fingerprinting, and that decision is documented)
- Secrets split across two adjacent log lines (multi-line DEBUG dumps) —
  v1 limitation, stated in the design doc, with a test asserting the known
  miss is *recorded as a known miss* in the evaluation, not silently absent
- Clock/timestamp chaos: logs with no timestamps, mixed timezones, out-of-
  order lines — findings carry file+line, never a reconstructed timeline
- A corpus generator seed change silently changing ground truth — generator
  and ground-truth manifest are produced in one step and CI regenerates and
  diffs them (drift check, same lesson as the other labs)
- Empty file, file of only benign lines, file that is binary garbage with a
  .log extension — clean exits with honest counts, no tracebacks

## 6. Build phases (≈6 sessions)

- **Phase 0 — Corpus first (1 session):** generators + ground truth for 2
  archetypes; ingest + a trivial pass-through pipeline skeleton; invariant
  test (no-secret-in-output) running from day one. *Exit:* corpus
  regenerates deterministically and CI diffs it clean; the pipeline runs
  end-to-end finding nothing, correctly.
- **Phase 1 — Templates + core detectors (2 sessions):** clustering, slot
  extraction, AWS/JWT/key/connstr detectors; per-detector tests incl.
  lookalikes. *Exit:* scanner layer alone achieves the recall target Dylan
  sets in Phase 0 on planted high-confidence items, and every false positive
  on the lookalike set is either fixed or written into detector-notes with
  a reason.
- **Phase 2 — Entropy + PII + reporting (1 session):** entropy detector with
  slot-context rules, email/SSN/card (Luhn) detectors, fingerprinting,
  report + manifest with hash chain. *Exit:* full deterministic pipeline;
  evaluation run in offline mode documented; invariant sweep green.
- **Phase 3 — The judge (1 session):** judge layer with redaction,
  schema validation, mocked tests, then a real judged run over the corpus's
  ambiguous set. *Exit:* evaluation doc compares scanner-only vs.
  scanner+judge precision/recall and cost; every judge failure mode in §5
  has been exercised at least against the mock.
- **Phase 4 — Evaluation writeup + hardening (1 session):** failure
  taxonomy, "where this breaks," README polish; the multi-line-secret known
  miss and any other discovered limits documented. *Exit:* a reviewer can
  reproduce the headline numbers from the repo alone; Dylan has hand-read
  the false-positive examples and agrees with the classifications.

## 7. Risks & constraints

- **The tool is a secrets magnet by design.** Its outputs, caches, and test
  fixtures are exactly what an attacker would want. Synthetic-only corpus,
  fingerprints-only output, salt outside the repo, and the invariant test
  sweep are the mitigations — and the design doc says what residual risk
  remains (e.g., memory during a run is out of scope).
- **No real employer data, ever.** Not "sanitized" Rubrik logs, not old
  work logs — synthetic and (optionally, later, off-repo) his own homelab
  logs only. This is both an ethics line and what makes the repo showable.
- **LLM cost and leakage are design inputs, not afterthoughts:** the
  ambiguous-only, masked-always escalation rule (§4) is the project's main
  intellectual claim; weakening it for convenience invalidates the artifact.
- **Detector arms race:** real secret formats evolve; the repo pins a
  format list with sources and dates, and the evaluation is explicitly
  "against this corpus, on this date" — no universal detection claims.
- **Scope creep:** no GUI, no streaming, no SIEM integration, no live
  credential validation. The SMB/IT-agent packaging idea is a stretch note
  in the design doc, not a phase.

## 8. What this buys, mapped back to the research

- Python 12/30 and any-coding 16/30 — the most "production software" build
  in the portfolio set: CLI, streaming ingest, schema'd outputs, hash-chained
  manifests, a real evaluation.
- AI-assisted security engineering (the S&P Global / NowSecure pattern in
  the broad scan): a system that uses an LLM *judiciously* — bounded,
  redacted, schema-validated, evaluated — which is a stronger AI-era signal
  than using one everywhere.
- Evals 3/30: the per-layer precision/recall methodology transfers directly
  to the AI Triage Eval Bench, and the two projects share the evaluation
  vocabulary.
- A defensibility story (manifests, fingerprints, reproducibility) that
  speaks to architect/governance-flavored roles without doing a compliance
  project.
- Brag-doc line on completion: "Built a log secrets/PII discovery pipeline
  (template clustering → deterministic scanners → redaction-first LLM judge
  for ambiguous cases only) with fingerprints-only reporting and a
  hash-chained run manifest; evaluated per-layer precision/recall on a
  seeded synthetic corpus."
