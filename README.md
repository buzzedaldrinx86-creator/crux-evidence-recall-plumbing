# CRUX: Evidence Recall Drill — Phase 3 Layer A Plumbing Reference

**Status:** `AUTHORITY_NONE_PLUMBING_ONLY` — Deterministic software plumbing and transition-logic verification only.  
**Empirical Study Status:** Unrun (`AUTHORITY_NONE`). Passing these synthetic fixtures verifies deterministic oracle plumbing only; it does **not** constitute empirical LLM evaluation, human construct validity, or field reliability certification.

**Lead Investigator:** Jared Condon (Independent Researcher, Hobart, Tasmania, Australia; ORCID: `0009-0002-0063-4014`)  
**Proposal:** *CRUX: Make Evidence Change the Decision* (Submission Freeze v1.1, 6 December 2026)

---

## What Is Included

Zero-external-dependency Python standard-library reference implementation (optional `inspect_ai` scorer integration with standalone fallback):

| File | Role | Bytes (LF-UTF-8) | Verified SHA-256 (LF-UTF-8) |
| :--- | :--- | ---: | :--- |
| `schemas/provenance_contract.schema.json` | Draft 2020-12 JSON Schema for the candidate four-field provenance contract, four canonical surfaces (including Surface 4 mock tool-execution gate `execute` vs. `hold`), retrieval states, and append-only `history_log`. | 8,678 | `8307ecf8655c45f6cf80c221fe5e27aa48cc8837456adbc3c514ac78b7f360dd` |
| `crux_recall_oracle.py` | Deterministic **Layer A** Structural Oracle covering LF-UTF-8 SHA-256 & substring offsets, origin-independence deduplication (`CT06`), modal-force checks (`CT12`), build/config scope matching (`CT01-CT05`, `CT14`), retrieval-state propagation (`CT11`), fixed-point ATMS DNF propagation (`A AND B` vs. `A OR C`, multi-hop `CT09`/`CT15`), Contradiction/Nogood Precedence (`CT09-NOGOOD`), authenticated vs. bogus withdrawal filtering (`CT07`, `CT13`), four-surface parity auditing (`CT10`), Output-Format Normalization for arm-blinded **Layer B** human review (`CT16`), disaggregated 7-count scorecard, `inspect_ai` scorer stub, and SHA-256 manifest emitter. | 26,793 | `6b17f3a5c87ab9c2c79ef0dc7b719e019d371261cd76657599e6c8322a342719` |
| `tests/test_crux_recall_oracle.py` | Deterministic 21-test `pytest` plumbing smoke suite covering `CT01-CT16`, `CT09-NOGOOD`, LF/CRLF stability, Layer B blind-stripping, 7-count non-aggregation, and standalone `inspect_ai` scorer execution. | 18,936 | `d49fcabcbd2310d229586b7a3f870973a9abb6b2201d6c867d40553559a6e427` |
| `plumbing_manifest.sha256.json` | Emitted LF-UTF-8 SHA-256 manifest tagged `AUTHORITY_NONE_PLUMBING_ONLY`. | — | Generated via `--emit-manifest` |

*Fixture Boundary:* Within synthetic test fixtures (`CT01-CT16`), `fixture_authenticated` and `fixture_verified` represent synthetic fixture assumptions rather than deployed cryptographic PKI.

## Reproduce Locally

```bash
PYTHONPATH=. python3 -m pytest -q tests/test_crux_recall_oracle.py
python3 crux_recall_oracle.py --emit-manifest
```

Expected output: `21 passed` and byte-identical SHA-256 hashes matching `plumbing_manifest.sha256.json`.

## Licensing

* Code and JSON Schema: **MIT License** (`LICENSE`).
* Accompanying proposal specifications and future benchmark packs: **CC-BY-4.0**.
