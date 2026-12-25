# DOOM documentation

*For: everyone who opens this folder. Read first: the [root README](../README.md). Covers: which document to read for what you are trying to do, and where each kind of information lives.*

The root README serves everyone at once. This page sorts the rest by reader.

## Reading paths

| Reader | Wants to | Read in this order |
|---|---|---|
| **Operator** | Install, upgrade, back up, restore | [README](../README.md) (quick start, Backups, Restoring), then [RESTORE](RESTORE.md), then [PRIVATE-ACCESS](PRIVATE-ACCESS.md) if you reach DOOM by a Tailscale or LAN name, then [security/HOSTED-READINESS](security/HOSTED-READINESS.md) before running it for anyone else |
| **Contributor** | Change code or CI | [README](../README.md), then [CONTRIBUTING](../CONTRIBUTING.md), then [PIPELINE-NOTES](PIPELINE-NOTES.md), then [DECISIONS](DECISIONS.md) |
| **Assessor** | Judge the security claims | [THREAT-MODEL](THREAT-MODEL.md), then [SECURITY](SECURITY.md), then [DECISIONS](DECISIONS.md), then the [security/](security/README.md) ledger and its [SUMMARY](security/SUMMARY.md), then [RELEASE-ASSESSMENT](security/RELEASE-ASSESSMENT.md) |
| **Customer** (later) | Know what is protected and what is not | A plain-language page. **To write**: no issue yet; tracked under [#55](https://github.com/crow50/DOOM/issues/55) |

## Where things go

So history stops piling up in the wrong place.

| Question | Lives in |
|---|---|
| What is defended, and against whom | [THREAT-MODEL](THREAT-MODEL.md) |
| Which control answers a threat | [SECURITY](SECURITY.md) |
| Why a limit or tradeoff is what it is | [DECISIONS](DECISIONS.md) |
| What runs in CI today and what does not | [PIPELINE-NOTES](PIPELINE-NOTES.md) |
| What happened and when (fixes, audits, false starts) | Commit messages and release notes |
| What a code constraint is for | A one-to-three-line comment linking a D-number |

## Every document

Each one opens with a line saying who it is for, what to read first and what it covers.

| Document | What it is |
|---|---|
| [THREAT-MODEL](THREAT-MODEL.md) | What is defended, from whom, and what is not |
| [SECURITY](SECURITY.md) | The control for each threat, where it lives, which test pins it |
| [DECISIONS](DECISIONS.md) | Why each limit, algorithm and tradeoff is what it is |
| [PIPELINE-NOTES](PIPELINE-NOTES.md) | What CI runs, and what it does not |
| [RESTORE](RESTORE.md) | Restoring from a backup, and what CI proves about it |
| [PRIVATE-ACCESS](PRIVATE-ACCESS.md) | Reaching DOOM by a private name with nothing made public |
| [TELEMETRY](TELEMETRY.md) | Opt-in error reports and feature counts, and the internal-only network that carries them |
| [DEMO](DEMO.md) | A twelve-minute run-of-show |
| [screenshots](screenshots.md) | Taking the same phone and desktop pictures every time, for a UI review |
| [INSPIRATION](INSPIRATION.md) | What other inventory tools do, and what DOOM takes |
| [security/README](security/README.md) | What each file in the ledger is and how to re-run it |
| [security/SUMMARY](security/SUMMARY.md) | The ASVS scoreboard (generated) |
| [security/RELEASE-ASSESSMENT](security/RELEASE-ASSESSMENT.md) | The release recommendation and what is open |
| [security/POLICIES](security/POLICIES.md) | The policies ASVS asks for by name |
| [security/KEYS](security/KEYS.md) | Every key and secret: what it protects, where it lives, rotation, and what losing it costs |
| [security/REMEDIATION](security/REMEDIATION.md) | The remediation queue and its acceptance criteria |
| [security/HOSTED-READINESS](security/HOSTED-READINESS.md) | What running for other people would have to prove |
| [agents/](agents/domain.md) | How coding agents are set up for this repo: [domain](agents/domain.md), [issue tracker](agents/issue-tracker.md), [triage labels](agents/triage-labels.md) |

## Elsewhere

[CONTRIBUTING](../CONTRIBUTING.md) and [AGENTS](../AGENTS.md) live at the repo root, as does [CONTEXT](../CONTEXT.md), the project's domain context.
