# Project Status — Week 1

_Last updated: 2026-12-19 (ET). Codename: `cag-core` (brand naming on hold)._

| Area | Owner | State |
|---|---|---|
| `gateway/` | PSE | **Week 1 Go v0.1 complete and passing.** Built with `go1.27.5`, stdlib `net/http` (no third-party router), 2 direct dependencies (`golang.org/x/text`, `gopkg.in/yaml.v3`), 7.8 MB static binary, 0 listed NIST NVD CVEs, 21/21 race tests passing, 366,616 SSE fuzz runs with 0 crashes. |
| `compliance/` | CSA | **Week 1 Trust Pack and SDLC gates complete** (6 files). Independent re-verification of PSE's updated v0.1 build in progress. |
| `eval/` | MLC | **In progress:** Week 1 275-prompt HIPAA corpus, placeholder shootout, and CPU ONNX NER benchmark ($0 spend). |
| `gtm/` | GTM | **Week 1 Healthcare launch kit complete:** re-anchored pricing $2,000–$6,500+/mo, 6-objection battlecard, stealth brand shortlist. Brand naming on hold. |

## Open items

- CEO to create the empty private GitHub repository under the CEO's GitHub account and share its URL before any push.
- CSA independent re-verification sign-off on gateway v0.1.
- MLC benchmark results to replace `[BENCHMARK_TBD]` placeholders in GTM materials.
- Brand name selection (CEO), then USPTO screen.
