# Phase 1 summary

The project brief calls for a first working version, requirements and design, and a threat model with defenses for topics taught before the Phase 1 discussion. The supplied archive is the only historical implementation snapshot. The date of its original submission and any marks could not be verified.

| Phase 1 item | Evidence |
|---|---|
| Functional prototype and requirements | The original Python/SQLite site had customer browsing, checkout and Admin routes, with 48 original tests collected. The [baseline evidence](../evidence/baseline-unittest.txt) records the results. |
| Component design, database and trust boundaries | [Architecture](ARCHITECTURE.md) describes the request lifecycle and SQLite ownership. [Threat model](THREAT_MODEL.md) lists assets, actors, boundaries and threats. |
| Foundational security controls | Original application included Argon2id, confirmations, server sessions, per-session CSRF, output escaping, bound SQL, credit accounting, authorization and audit. The [matrix](SECURITY_COVERAGE.md) links current code and evidence. |
| Initial testing and security rationale | The archive contained tests, an independently labeled remediation note and comparison artifacts. The [defense evidence report](ATTACK_EVIDENCE.md) identifies their historical status. |
| Phase 1 instructor feedback | **NOT AVAILABLE.** Earlier course labs and the complete topic roster were also unavailable. |

Review the current demo and fixes in the [Phase 2 summary](PHASE_2_SUMMARY.md).

- [x] Current requirements, working Python/SQLite prototype and threat model verified against the provided files.
- [x] Foundational local identity, owner/Admin access and transactions rerun in the independent baseline.
- [ ] Historical Phase 1 discussion and instructor feedback **UNAVAILABLE**. Earlier-security-topic coverage is limited to records supplied by the user.

The completion audit independently verified the supplied Final 2 archive and refreshed the threat model and foundational source-to-test matrix. Keep the original Phase 1 instructor feedback and the unprovided earlier lab list marked **UNAVAILABLE**. [Requirements](FULL_PROJECT_GAP_ANALYSIS.md)

The latest fresh extraction reproduced the 89-case baseline and the official Phase 1 design and requirements audit remains traceable. Earlier course materials and actual instructor feedback were unavailable. See the [Blue Team-only gate](BLUE_TEAM_FINAL_QUALITY_GATE.md) for the current verification state.
