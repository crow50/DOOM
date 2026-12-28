## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues for `crow50/doom`, via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `CONTEXT.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Provenance

DOOM's provenance standard is **W3C PROV-DM**. Use its vocabulary (entity, activity, agent, `used`, `wasGeneratedBy`, `wasAssociatedWith`, `wasDerivedFrom`, `wasAttributedTo`) wherever you describe or record who did what to what, including internal tracking such as handoffs, PR descriptions and issue notes. For your own work: the session is an activity, commits and files are entities, you are a software agent acting on behalf of the human.

- **Use the `prov` library** ([trungdong/prov](https://github.com/trungdong/prov), MIT, no required dependencies; extras only for RDF/XML/dot). Never hand-write PROV-N, PROV-JSON or PROV-O serialisers or a graph model. It is deliberately not in `app/requirements.in` yet: add it in the first PR that actually builds PROV output, so CI checks it on the image's Python (3.15) there. Compile the lockfile from the repo root exactly as CI does.
- **The ledgers stay the source of truth.** PROV is a projection built from them (`prov.model.ProvDocument` from rows), not a new table or a second write path. Item place and count changes go through `app/doom/movements.py` only (D-45); `audit_log` is append-only and never `UPDATE`d or `DELETE`d (T-45).
- **Metrics come later, from the PROV document**, so keep identifiers stable: one `doom:` namespace, ids are the row UUIDs, the movement or audit kind goes in `prov:type`. No IPs, share tokens or PINs in attributes.
- **A new audit action needs two things:** one member of `AuditAction` in `app/doom/audit_labels.py` (its stored value and its label; `record_audit` refuses anything else, and a test fails on a bare string) and a line here if it changes the mapping. Never rename a stored value.

### Where DOOM already tracks history, and the PROV mapping

| DOOM record | PROV | Notes |
|---|---|---|
| `Item`, `Location`, `Attachment` | **Entity** | A move or count change is a new state of the Item, linked `wasDerivedFrom` the old one. |
| `movements` row (`kind`: captured, created, filed, moved, unfiled, returned, adjusted, corrected) | **Activity** (instant: start = end = `created_at`) | `used` the Item and `from_location`; generated the new state at `to_location`; `delta_qty` and `reason` are attributes. |
| `checkouts` row | **Activity** (interval: `checked_out_at` to `returned_at`) | Open row means the activity has not ended. `holder_name` is a free-text agent, usually not a DOOM user. |
| `audit_log` row (`item_updated`, `upload_stored`, `share_updated`, `link_added`, ...) | **Activity** | The edits trail. Rows already covered by a movement or checkout (`item_moved`, `item_created`, ...) are skipped, as `timeline.py` does. |
| Scans: `share_viewed` (label scan), `barcode_lookup`, `nfc_tag_registered` / `nfc_tag_reassigned` | **Activity** | A label scan has no actor: record no agent rather than inventing one. `barcode_lookup` also involves the lookup provider as a software agent. A bare NFC read is not recorded. |
| `User` via `movements.actor_id`, `checkouts.actor_id`, `audit_log.actor_user_id` + `actor_username` | **Agent** (person) | `wasAssociatedWith` the activity. Audit rows keep the username with no foreign key, so the agent survives account deletion. |
| `app/doom/timeline.py` | n/a | Already merges the three ledgers into one per-object history; build PROV there rather than beside it. |

Known gaps: an edit (`item_updated`) records that it happened but not the before and after values, so edits give no revision chain yet. `audit_log.object_id` is a string, not a foreign key. Raise either as an issue before building on it.

## Truth discovery

DOOM's second data standard is **truth discovery**, TruthFinder-style (Yin, Han and Yu, KDD 2007). When sources disagree about one fact, it learns how reliable each source is and weighs their claims by that: source trust and value confidence are worked out together, in rounds, from **agreement between sources**, and similar values support each other. The paper scores a source as a whole; keeping trust per source **and per field** (a provider can be better at brand than at name) is our extension of it. Rules that hold whenever it applies:

- **A person's own entry is never a vote.** A typed name, an edit, and the name on one of the person's own Items are decisions, not claims. They always win, a lookup never overwrites them, and they are never counted when learning trust. Trust comes from the sources agreeing with each other, not from how often a person accepted, edited or rejected a source.
- **It needs at least two sources claiming the same field.** With one source there is nothing to agree with and nothing to learn.
- **Keep every claim with its source**, so "where did this come from" can say why a value won (see the PROV records above).
- **A close contest is disputed, not decided.** Show the alternatives with their sources. Picking one is a person's edit.
- **Seed trust from a stated order of providers**, so behaviour does not change until there is evidence.

It applies wherever the same fact arrives from more than one source. In DOOM that is **almost nowhere, and that is deliberate**, so do not add machinery for it.

- **Why it mostly doesn't apply.** There is one write path per fact, and a human is the authority. Place and count changes go through `app/doom/movements.py` (D-45) and carry their actor. There is no bulk import: data enters by Capture, forms, or `make seed` (demo data). A restore replaces the database rather than merging into it. A label scan reads a fact, it does not claim one.
- **The one real case: an Item's name from a barcode.** Up to three things can answer "what is this?": a name the user typed, another Item of theirs with the same `barcode`, and the configured lookup provider (`BARCODE_LOOKUP_PROVIDER`, off by default). The first two are the person's own entries, so neither is a vote. Only the provider is a machine claim, and `v.BARCODE_PROVIDERS` lists two providers but only one is active at a time, so a lone claim has nothing to agree with. `barcode_lookup` in `app/doom/blueprints/items.py` therefore correctly uses fixed precedence: local first (no outbound request), then the provider, and the answer is a *suggestion* the user confirms.
- **When it would start to apply.** When DOOM queries several providers for one barcode, their name and brand claims can agree or disagree, and that is the first PR where truth discovery belongs. The providers' claims are weighed against each other and shown as a suggestion with the alternatives. A bulk import or sync that could overwrite a field a person already set is not a truth discovery question: the person's value wins.
- **Gap.** Claims are not stored. `barcode_lookup` is audited with the provider and the barcode only, and the suggested name and brand are returned to the page and dropped, so there is no claim to compare. A claim store has to exist before trust can be learned. Whether a suggestion was accepted is not needed, because acceptance is not a trust signal. Separately, `item_updated` carries no before and after values (see the known gaps above), which matters for the PROV revision chain, not for trust.
- **Libraries.** None installed, and none chosen. The `truthdiscovery` package on PyPI is ruled out: its last release (1.0.4) is from March 2023, and it pins exact old versions of its dependencies (for example Flask 2.2.3, Werkzeug 2.2.3, numpy 1.24.2, scipy 1.10.1, matplotlib 3.7.1), which cannot sit beside DOOM's own pins (Flask 3.1, Werkzeug 3.1). Write a small module of our own, tested against the TruthFinder paper's worked example, in the first PR that actually computes a trust score, not before.

## Running version

Every DOOM deployment shows which build it is running, so "what is deployed?" is answered from the app and not from memory. The same standard applies to the other projects: Plant Dashboard's Settings > App is the model.

- **Where:** the Account page, under *About this build*: version, build date and short commit. Signed-in users only.
- **Source:** set at image build time, never typed. The Dockerfile takes `BUILD_COMMIT` and `BUILD_DATE` build arguments and bakes them into `DOOM_BUILD_COMMIT` and `DOOM_BUILD_DATE`. CI passes `github.sha` and the UTC build date in `ci.yml` and in `build-and-push-container.yml`; `make build` and `make up` take the commit and its date from git.
- **Never:** a version, commit or date typed into a template, a settings file or `.env`. `app/doom/build_info.py` validates both values and shows "unknown" for anything else, so a hand-built image says so rather than guessing.
- **A new image or workflow that builds the app** must pass both arguments. `tools/tests/test_build_version_wiring.py` fails if one stops.
