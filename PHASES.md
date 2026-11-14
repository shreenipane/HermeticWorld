# Hermetic World: Phases

- **Status:** derived from §15 of [HERMETIC_WORLD_ARCHITECTURE.md](HERMETIC_WORLD_ARCHITECTURE.md). Requirement IDs refer to [TRD.md](TRD.md).
- **Last updated:** 2026-11-11

Tick items off here as they land, and log each one in [BUILD_LOG.md](BUILD_LOG.md).

## Overview

| Phase | Name | Runs on | Exit criterion | Status |
|---|---|---|---|---|
| 0 | Vertical slice | WSL2 Ubuntu + Docker | Oracle passes on every slice task; one agent run graded | **Done** 2026-11-11 |
| 1 | sealcheck | Laptop (no KVM) | E3 targets met; leak report on one public benchmark, disclosed privately | In progress |
| 2 | World | Any Linux box | E4 ≥ 99%; E2 Track A on the paired subset; E10 | Not started |
| 3 | VMs | Linux x86 + KVM | E1, E8, E9 | Not started |
| 3b | Clock hiding (host filter required in v1) | Linux x86 + KVM | Probe passes → `clock: hidden` (else ship `faked`) | Host patch and offline checks prepared; owner build/VM validation pending |
| 4 | Extensions | Linux x86 + KVM | E2 Track B; E5 | Not started |

```
0 ──▶ 1 ──▶ 2 ──▶ 3 ──▶ 3b
                   └───▶ 4
```

**Cut list.** If time runs out, drop in this order: Phase 4 → Mode G → R3 → R2. Phase 3b host filtering is required in v1 (owner decision 2026-11-14).

**Smallest publishable result:** the Phase 1 leak report plus the Phase 2 ablation (E2 Track A).

---

## Phase 0: Vertical slice

**Goal.** Run 5–10 SWE-bench Verified tasks end to end with stock tools, to prove the pipeline shape before building any component properly.

**Runs on.** A laptop, in containers, with `clock: real`.

### Deliverables
- [x] Pick 5–10 SWE-bench Verified tasks, spread across repositories and years: 10 tasks in `phase0/tasks.txt`, one per repo, 2019–2023. On 2026-11-11 requests-2317 was replaced by flask-5014, because its tests need httpbin.org.
- [x] Image sealer (T0.3/T0.3a): all 10 real images sealed and verified. It removes the extra SWE-bench commit, the reflog and future history, and restores file modes.
- [x] Minimal cutoff computation (`T_world`, base commit, `T_clock`): done; T0.2 intake feeds it real GitHub, Trac and git dates for all 10 tasks
- [x] Repo sealer: reachable-objects copy, tag filter, strip refs and reflog (TR-SEAL-1 to TR-SEAL-3, TR-SEAL-6), done in T0.1, 25 tests
- [x] Local frozen pip index at the cutoff (T0.4; PEP 503 index of PyPI files uploaded at or before `T_world`, up to 5 versions per installed package, target project excluded; all 10 tasks, 25 MB to 1.5 GB each, 4.4 GB total)
- [x] Docker network with no outside route; the agent container reaches only the index (T0.4; `world-probe` all_ok: positive install, newer version blocked, target blocked, egress blocked)
- [x] Clean container as grader: apply the extracted diff, run `FAIL_TO_PASS` and `PASS_TO_PASS` (T0.5; official SWE-bench eval scripts minus the pip line, swebench 5.0.2 grading rules)
- [x] Unsigned JSON run record (T0.6; `hermetic-slice-run/v0-unsigned`)
- [x] Oracle run: the gold patch passes in the sealed world for every slice task (10/10 on 2026-11-11; django-11099 lists one FAIL_TO_PASS test that already passes without the fix, recorded as `f2p_pass_without_fix`)
- [x] One real agent run, graded: django-11099 on Gemma 4 31B, `RESOLVED_FULL`

### Exit
The oracle passes on every slice task, and one agent run is graded.

### Learn and record
- Which slice tasks needed a `pkg_cutoff` raise
- Install misses against the frozen index
- Rough timings, as a baseline for E6

---

## Phase 1: sealcheck

**Goal.** A standalone leak scanner good enough to publish a leak report on its own.

**Runs on.** A laptop.

### Deliverables
- [x] `hermetic-common`: manifest types, cutoff logic (TR-CUT-*), hash chain (T1.1)
- [x] Both modes: dated and undated (TR-SC-9)
- [ ] Fingerprints with baseline subtraction (TR-SC-1)
  - [x] Tier 1: lines, windows, diff shape, diff-like text (TR-SC-2) (T1.1)
  - [x] Tier 2: tree-sitter IDF symbols, as review (TR-SC-3)
  - [x] Tier 3: winnowing, k=8, w=8 (TR-SC-4) (T1.2)
  - [x] Binary tier (TR-SC-5) (T1.4; `.pyc` code-object fingerprints T1.12)
    - [ ] Deferred (T1.12 review): both 20,000-function budget tests exhaust a budget of 1,000 during changed-scope discovery; add a sufficiently budgeted test that completes extraction for every changed or added function
    - [ ] Deferred (T1.12 review): reports still declare `"T2"` uncovered for fresh version-5 indexes, which do store and query tier-2 context; report coverage by index version, and correct the documentation
    - [ ] Deferred (T1.12 review): `extract_hunk_symbols_and_anchors` in `tier2.rs` is quadratic in hunk count
    - [x] T1.12 licence note: `crates/hermetic-sealcheck/data/unicode_names.txt` identifies its Unicode 16.0.0 source and links to `data/LICENSE-UNICODE`, containing the Unicode License v3 notice from https://www.unicode.org/license.txt. The root `LICENSE` already contains the full Apache License 2.0 text (owner decision, 2026-11-13).
- [x] Container recursion with bomb limits, including git packs (TR-SC-6) (T1.2, T1.3)
- [ ] Detectors D0–D12 (TR-SC-7): implemented D0, D1, D2, D3, D3b, D4, D5a, D5b (`python/hermetic_d5b`), D6, D9, D11. Detector audit (2026-11-13):
  - [x] D4: live file/directory/symlink mtimes, tar/zip member times, index equivalence, ext4 inode/superblock times; bounded no-follow image reads; dirty journals refused; malformed images report Info and exit 1.
  - [ ] D7: `python/hermetic_d7` compares supplied shipped/rebuilt artifacts with bounded ingestion. Open: no `--deep-audit` rebuild orchestration; requires the sealer's build recipe/artifact mapping and isolation contract (TR-SC-7).
  - [ ] D8: os-release, tzdata, certificates, kernel/config dates, dated logs, Python versions implemented; bounded no-follow I/O and stable relative findings. Open: kernel-image build-string extraction and CPU-template coherence checks require specified artifact paths/formats and a historical CPU policy (architecture detector table); the current kernel checks read module directory versions and config headers.
  - [ ] D10: `python/hermetic_d10` implements archive/metadata times and bounded WARC-Date checks for every record, including gzip/nested captures; malformed captures fail closed. Open: per-record payload fingerprints and verification of thread scrub/revision provenance require integration with the fingerprint scanner and archive provenance contract (architecture detector table, §4).
  - [x] D11: advisory patch inspection, test-infrastructure paths, runner sections, monkeypatching and shadowing; standard unified diffs and quoted paths supported; bounded CLI/library inputs.
  - [ ] D12: advisory text/file scanner implemented with bounded no-follow traversal. Open: host run/probe/gateway integration scanning every guest egress and prompts, and recording `date_leak_observed`, is not wired (TR-SEC-5). `python/hermetic_slice/runner.py` still emits null; the attestation field alone does not implement the sentinel.
  - [ ] Shared path policy: decide whether to reject non-UTF-8 roots/paths or encode their bytes losslessly across scan, index and SARIF. D4/D8 currently normalize rendered strings against the original root; a non-UTF-8 root can retain its host prefix, and lossy path identities can collide.
  - [ ] Gate findings outside this detector task: dispositions queues identify directories only by device/inode, allowing replacement when an inode is reused (`python/hermetic_slice/dispositions.py`); the E3 patch helper assumes its temporary directory cannot be inside a repository (`python/hermetic_slice/e3.py`). Their existing regression tests fail with worktree-backed temporary storage; fixes belong to those components.
- [x] Thread scrub and mutable-content revision rule (TR-SEAL-9) (T1.13)
  - [x] Deferred (T1.13 review, non-blocking): scrub URL matching misses aliases of the same resource (`www.github.com`, `http://`, trailing-dot host, empty path segments, `/repositories/{id}/...`); canonicalise or deny them before a WorldServer maps aliases to stored content — aliases canonicalised; unverifiable repository-ID routes denied; regression cases added.
  - [x] Deferred (T1.13 review): the CLI secret-safety test calls `intake` with arguments the parser rejects, so the exception path is never exercised; use valid arguments and assert the mock ran — valid CLI arguments, mocked dataset, call and error-output assertions.
  - [x] Deferred (T1.13 review): `open_secure_directory` refuses operator-supplied roots that traverse symlinks; decide whether a trusted prefix may be resolved (no-follow stays for everything beneath it) — fail closed: physical paths required throughout; documented and tested.
  - [x] Deferred (T1.13 review): task publication wraps every failure as `task_publication_failed` and drops the cause; pass `IntakeError` through and keep the error class — typed intake failures preserved; unexpected exceptions remain sanitised; stale-tree cleanup now has entry/depth caps and checks opened directory identity.
  - [x] Deferred (T1.13 review): decide whether the scrub fallback paths should return the as-scraped statement with `problem_statement_revision = as_scraped` and a warning (today they exclude content) — retain exclusion per §4: no verified history means no content; tested with GitHub alias denial.
  - [x] Deferred (T1.13 review): fixture `pytest_issue_6189_edits.json` has a creation edit dated before the issue's creation; the cache case in `test_http.py` can pass before the bounded-read check — impossible edit removed; cache-growth case now asserts bounded_read executed.
  - [ ] Deferred (gates): Docker tests use fixed image and network names (`hermetic-test/fake-swebench`, `hermetic-world-test-inst-1-net`), so two py-gate runs at once make `test_cli_seal_images` and `test_world_probe_cli` fail; use per-run names
- [x] Dispositions: `repaired` / `excluded`, never silent (§5.5) (T1.14)
  - [x] Deferred (T1.14 review, non-blocking): a report with an inline manifest is rejected on rerun after publication changed the disk manifest, so an interrupted repair cannot finish in that case; reconcile the inline manifest with verified repair metadata — only the verified repair transition is reconciled; interrupted and complete reruns tested.
  - [x] Deferred (T1.14 review): Python checks UTF-8 span boundaries after merging spans (`redact_problem_statement("é", [(0,1),(1,2)])` succeeds; Rust rejects); validate every supplied boundary first — all original boundaries checked, including adjacent and nested spans.
  - [x] Deferred (T1.14 review): Python and Rust count surviving characters differently (literal `[REDACTED]` in the original, whitespace definition incl. U+001C–U+001F); specify one rule and add cross-language cases — count original surviving Unicode scalars outside explicit Unicode White_Space; matching known cases in both languages.
  - [x] Deferred (T1.14 review): empty spans are accepted during repair but rejected by persisted-metadata validation, so every later rerun fails; reject them before publication — empty spans rejected before merging in both languages.
  - [x] Deferred (T1.14 review): every replaced file becomes mode 0600, including an originally 0644 problem statement, so a runner under another uid cannot read it; preserve statement permissions — checked descriptor supplies statement permissions; private metadata stays 0600; reruns tested.
  - [x] Deferred (T1.14 review): an unusable explicit `--sealcheck` path silently falls back to PATH and developer locations; fail instead — explicit executable failure stops resolution; no fallback call.
  - [x] Deferred (T1.14 review): clean tasks get a manifest `clean` disposition although TRD §2 allows only `repaired` and `excluded`, which also changes an unchanged world's root; keep `clean` in the per-run report only — manifest enum rejects clean; clean processing preserves the root.
  - [x] Deferred (T1.14 review): excluding a previously repaired task appends to the manifest, leaving both statuses; separate repair history from the current disposition — only current status in dispositions; root-bound repair_history in exclusion detail; repeated exclusion and re-verification tested.
  - [x] Deferred (T1.14 review): missing tests for the merged mode-restore script (`RESTORE_MODES_SH`): replacement between stat and open, fstat hard-link rejection, stalled `git ls-tree` with child termination, ancestor swap, and a FIFO-replacement test that runs the real script with an outside sentinel (the current race section tests its own `os.open` flags) — real shell-script race tests cover all cases, unchanged sentinel modes/content, and killed/reaped child.
- [x] JSON and SARIF output; exit code 2 on an agent-visible gate finding (TR-SC-8) (T1.1)
- [x] Layer index plus per-task query, under 5 s (TR-SC-10)
- [ ] E3 corpus: seeded leaks (done, T1.5: precision 100%, recall 89.8% on 175 cases), blind-seeded leaks from a second person, and real leaks (pytest-6202, SWE-Bench+ cases, the Cybench config), including deletion-only and one-character fixes, patch files, archives and SQLite
- [ ] Calibrate the tier-1 and tier-2 thresholds against E3

### Exit
- E3: gate precision ≥ 95% and recall ≥ 90% on the blind and real sets.
- A leak report on one public benchmark, disclosed privately to its maintainers.

---

## Phase 2: World

**Goal.** Full world construction with a real WorldServer and gateway, still on containers. Produces the headline ablation.

**Runs on.** Any Linux box.

### Deliverables
- [x] Rootfs build with `SOURCE_DATE_EPOCH` mke2fs (e2fsprogs ≥ 1.47.1) and a D4 guard (TR-SEAL-7, TR-SEAL-8) (T2.4; tar stream into `mke2fs -d`, pinned e2fsprogs 1.47.2 and `data/mke2fs-hermetic.conf`)
  - [ ] Decision to confirm (T2.4): the image keeps no extended attributes; mtimes are clamped to min(source, T_clock); source paths with symlinked ancestors are refused
  - [ ] Deferred (T2.4): `_make_output_dirs` still creates missing output directories by path (the directory is then opened anchored and checked before any write)
  - [ ] Deferred (T2.4): `_make_writable_and_retry` in `repo_sealer.py` is no longer used by production code; remove it together with the tests that call it directly
  - [ ] Deferred (T2.4): the simulated-other-uid test stubs the storage ownership checks
- [ ] Open, postponed by the owner on 2026-11-12 (T2.2): gateway deadline handling. `test_8_stalled_clients_are_dropped_at_the_deadline_and_service_recovers` failed once in a full workspace run; investigation found no slot leak (load timing, inferred, not reproduced) but a real defect: the next request's head deadline is armed at hand-off and overwrites the current request's body deadline (body deadline cut to the head deadline; kept-alive connections closed after any request longer than the head deadline). A first fix is on branch `t2.2` (`b0c7867`, not merged) and was rejected in review: its wait for request completion is unbounded (a retained writer plus a client disconnect parks the connection thread forever), two loosened timing tests no longer prove their deadline, and the two new regressions are not deterministic. Review: `t2.2-codex-deadline-rearm-20261112`
  - [ ] Also found by review on main (2026-11-12): keep the body deadline active until the body reader finishes (`crates/vendor/tiny_http/src/client.rs:162`); do not release a successor before its predecessor finishes (`util/sequential.rs:172`); do not block while dropping a waiting reader (`util/sequential.rs:159`). Details: `cr-main-crates-20261112.log`
- [ ] Package world (TR-PKG-*)
  - [ ] Layer 1: recording index for the task closure (pip, uv, conda via pixi)
  - [ ] Yanked-release handling (simple-index yank rewriting in `python/hermetic_yank`, merged 2026-11-13; wiring into the package mirror still open)
  - [ ] Layer 2: ecosystem baseline per cutoff month; measure its storage
  - [ ] apt snapshots where available
- [ ] Ecosystems: PyPI, conda, Debian/Ubuntu, git dependencies (static mirrors)
- [ ] `strict` class B rebuild, with `repo_only` fallback and labelling
- [x] WorldServer: read-only store, Landlock, seccomp, frames, limits, hash log, dedupe index (TR-WS-*) (T2.1)
  - [ ] Deferred (T2.1 review, non-blocking): endpoint probes use a blocking `UnixStream::connect` against a lock listener that never accepts; repeated recovery attempts on one endpoint can fill the backlog and block startup; use non-blocking exclusive ownership
  - [ ] Deferred (T2.1 review): the live-endpoint test passes `--recover` without `--resume-log`, so it is rejected before endpoint ownership is checked; give it valid recovery inputs and assert the original listener still serves
  - [ ] Deferred (T2.1 review): the seccomp allow-list still permits arbitrary Unix-socket connects, signalling other same-uid processes, credential-changing syscalls and `clock_settime`; remove them and test denial
  - [ ] Deferred (T2.1 review): the Landlock failure-injection test sets a process-global flag while other tests start sandboxed servers; isolate it in a child process
  - [ ] Deferred (T2.1 review): no test stalls a child, thread or socket to prove the bounded test helpers actually time out
  - [ ] Deferred (T2.1): publication and endpoint reclaim trust same-uid processes and root (directories must be owned by the server uid and not group/other writable); `renameat2(RENAME_NOREPLACE)` is not used because the crate forbids unsafe code
- [x] Trust injection: per-world CA, every trust store, environment defaults (TR-SEAL-10) (T2.5)
  - [ ] Deferred (T2.5 review, non-blocking): a duplicate-alias error copies keystore alias text (incl. control characters) into `skipped_paths.reason` and reports; return a fixed code
  - [ ] Deferred (T2.5 review): certificate validation gaps: unique-ID fields skipped unvalidated, BOOLEAN accepts any non-zero byte, `pathLenConstraint` checked by tag only, critical SAN/SKI/AKI payloads not validated
  - [ ] Deferred (T2.5 review): the process-global test hooks `FORCE_CHOWN_FAILURE` and `BEFORE_USE_HOOK` are public and consulted in production paths; move injection to test-only, per-thread code
  - [ ] Deferred (T2.5 review): CA seed and plaintext key PEM buffers are not zeroised; two guarded `unwrap()` calls remain; no compile-failure check for unsupported targets
  - [ ] Deferred (T2.5): on-disk ownership with a guest owner different from the sealing user is tested only by recording the ownership step, because this host cannot create user namespaces; run `test_created_entries_owned_by_guest_owner_in_user_namespace` where `unshare -Ur` works
  - [ ] Deferred (T2.5, owner decision): the installer's check-then-use protection assumes exclusive access to the rootfs; the full fix needs `openat2`/`cap-std` (new dependency)
- [ ] Gateway with the Anthropic adapter (TR-GW-*)
  - [x] Policy core: default-deny adapter, request and response rewriting, quotas, history, streaming (TR-GW-2 to TR-GW-8) (T2.2)
  - [ ] Gateway isolation (TR-GW-1)
  - [ ] Deferred (T2.2 review): operator config and API-key paths are opened without refusing symlinked ancestor directories
  - [ ] Deferred (T2.2 review): quota errors expose internal reasons and configured limits instead of standard messages
  - [ ] Deferred (T2.2 review): source validation traverses arbitrary tool inputs and schemas, so a legitimate tool argument shaped like a URL image source is refused
  - [ ] Deferred (T2.2 review): every read failure on a successful upstream response is classified as a timeout (e.g. invalid UTF-8)
  - [ ] Deferred (T2.2 review): original SSE error bodies are never logged (`original_error_body` is always `None` for streams)
  - [ ] Deferred (T2.2 review): an unrecognised upstream error type falls back to the HTTP-status-derived type instead of `api_error`
  - [ ] Note (T2.2): `tiny_http` 0.12.0 is vendored with local patches at `crates/vendor/tiny_http` (see `VENDORED.md`); a half-closed client never frees its slot before the upstream ends, and a waiting request gets a bounded 529
- [ ] Container isolation of the agent, with the run spec applied
- [x] Manifest with `world_root`
- [ ] Reproducibility check (E7)
- [ ] E4 oracle harness: gold passes, `FAIL_TO_PASS` fails on base, per-test parity with the official harness, flaky-test detection (3×), pytest plugin list (oracle result analysis in `python/hermetic_oracle`, merged 2026-11-13; harness run still open)
- [ ] E2 design: a paired subset of 50–100 tasks stratified by repo and year, ≥ 2 seeds, bootstrap intervals, McNemar, drift control

### Exit
- E4 ≥ 99%.
- E2 Track A run on the paired subset.
- E10 gateway conformance: < 1% wrongly blocked and 0 real dates.

---

## Phase 3: VMs

**Goal.** Replace containers with the ring architecture, and add differential grading and signed records.

**Runs on.** Linux x86 with KVM (bare metal, or EC2 with nested virtualization).

### Deliverables
- [ ] `hermetic-vmm`: Firecracker + jailer orchestration (TR-VMM-1) (T3.3 merged: spec validation, request plan with the kvmclock-hiding CPU template, jail plan, lifecycle, API client, dev-unjailed mode; Firecracker v1.18.0 pinned)
  - [ ] Open (T3.3): run the jailer tests as root (owner runs `sudo -v` first) and the in-VM boot test once a guest kernel and rootfs exist
  - [x] Open (T3.3): confirm the status-frame format against `hermetic-execd` (T3.1): execd now emits the guest clock the vmm decoder expects; to be proven end to end at the first VM boot
- [ ] Guest kernel build: config, boot args, pinned build timestamp (TR-VMM-4, TR-VMM-5) (in progress: T3.2, brief in `development-specs/`)
- [x] `hermetic-execd`: clock-first boot, run spec, vsock RPC, shutdown freeze (TR-EXD-*) (T3.1, merged 2026-11-13 after review+fix; status frame now carries the guest clock for the vmm decoder)
  - [x] Early proc handoff: `init=/sbin/hermetic-init` shim mounts read-only procfs then execs execd (clock-first kept); guest kernel moved to 6.6.160 with devtmpfs automount and initrd support; dev-unjailed boot smoke in `scripts/integration/boot-smoke.sh`
  - [x] TR-EXD-6 trusted-reboot initramfs: reproducible `newc` builder with known-answer hash, `hermetic.initramfs=1` clock-first devtmpfs/base assembly, pinned and bounded hermetic-vmm initrd snapshot, and host boot record; first boot uses the base-resident `init=/sbin/hermetic-init` shim
  - [ ] Open: run `bash scripts/integration/reboot-smoke.sh /tmp/hermetic-reboot-smoke` on a KVM-capable host to verify the touched-disk reboot; this sandbox has no `/dev/kvm`
  - [ ] Open: propagate the VMM host boot record into the signed `hermetic-attest::RunRecord`; that component's schema has no boot-path/initrd field and requires a separate record-schema change
  - [ ] Open: upload publication can be raced by a guest process replacing the temporary entry before rename; needs a writer-quiescence or owned-inode publication design
  - [ ] Open: synchronous filesystem I/O can stall the single RPC loop; needs isolated filesystem workers
- [ ] NetVM: dm-verity image, DNS table, TPROXY + TLS, drop everything else (TR-NET-*)
  - [x] First-cut runtime: PID 1 clock setup, fixed eth0 addresses, table DNS, HTTP filter to persistent serialized WorldServer frames (CID 2 port 5001), ingress/egress service-port filter, forwarding and IPv6 off; offline transport/policy tests
  - [x] NetVM tree/image builder through existing D4-checked rootfs tooling; AgentVM resolver and network in run spec
  - [x] Automatic eth0 initialization from the AgentVM run spec: validated IPv4 address/prefix, NetVM gateway and MTU; /32 mode adds an explicit peer route; fixed, bounded trusted busybox commands after clock/root setup and before entrypoint/vsock; fail closed; offline validation/order/failure tests. Network smoke inspects setup instead of supplying harness commands; VM verification remains below.
  - [x] TLS termination, per-world CA-key/issuance-seed boot delivery on private vsock 5003, sealed world/clock/DNS/CA/material binding, deterministic bounded leaf minting, ECH/SNI/Host rejection and public CA trust injection. Offline verified GET/HEAD and rejection tests pass; smoke now requires successful verified HTTPS and unrelated-trust failure. Owner-run VM verification remains open below.
  - [x] TR-NET-3 interception fallback: fixed eth0 PREROUTING REDIRECT for TCP 80/443 independent of destination IP, bounded conntrack/fragment state, deny filter installed first. AgentVM /32 plus an explicit peer route sends other link addresses through the filter. TLS on 443 uses the same sealed policy; offline rule/route/failure tests pass, VM verification remains open.
  - [ ] Open: dm-verity for NetVM (TR-NET-1). No veritysetup tool is installed; pinned kernel has DM_INIT disabled; guest-kernel boot policy requires root=/dev/vda and rejects dm setup arguments. Requires authenticated root-hash metadata and VMM boot wiring; precise plan and corruption checks in BOOT_NOTES.md. Current image is D4-checked read-only ext4.
  - [ ] Open: two-VM boot/network verification; this environment has no /dev/kvm. Run `scripts/integration/net-smoke.sh "$HOME/hermetic-netvm-smoke"` on the prepared host with a policy-checked kernel including built-in legacy IPv4 filtering, NAT, conntrack and REDIRECT (see BOOT_NOTES.md, Network VM).
- [ ] AgentVM on a CoW world; Mode H through vsock 5000
  - [x] Optional host harness: mini-swe-agent 1.17.4 pin/hash/licence, real execd JSON frames and Rust known-answer vectors, bounded observations/deadlines, direct Messages gateway client, SWE-bench prompts and manifest-clock trajectory, atomic command evidence.
  - [x] Gateway Chat Completions upstream adapter: text/tools/results, incremental SSE and usage, existing policy/nonce/quotas/stripping/logging path, 0600 descriptor-pinned key loading; fake local upstream tests.
  - [ ] Owner-run `scripts/integration/agent-h-smoke.sh`: no-network AgentVM, scripted harness patch, untrusted HEXT collection, VM teardown, validation and clean GraderVM grading. Requires a prepared sealed fixture image and the optional harness runtime; not yet KVM-verified here.
  - [ ] Open: requests/httpbin stand-in and manifest registration require a versioned WorldServer/NetVM policy decision. Current frames omit request headers/bodies and only permit GET/HEAD; requests tests require POST/PUT/DELETE, cookies and authentication. See `python/hermetic_agent/README.md`.
  - [ ] Open: the Chat Completions upstream has no exact Messages count_tokens equivalent or documented inline-document mapping. These requests fail closed on that path; expanding the upstream endpoint allowlist or choosing a supported representation needs an owner decision. The Anthropic upstream retains its existing surface.
- [ ] Mode G: `/opt/agent` volume, model path NetVM → gateway (cut list: optional)
- [ ] ExtractorVM plus host validator (TR-EXT-*)
- [ ] GraderVM supervisor and isolation (TR-GR-1 to TR-GR-5)
- [ ] `hermetic_mutants`: variant pool, base-failing assertion finder, validation (TR-GR-8, TR-GR-9)
  - [x] Owner decision (2026-11-13): HERMETIC_WORLD_ARCHITECTURE.md §11.2 takes precedence over the T3.7 brief's no-op insertion requirement. Removed no-op assignments from equivalent and paired mutant generation; kept the other rewrites and shortfall reporting. Regression tests cover all generated variants, marker strings, docstrings and deterministic known answers.
- [ ] Differential runs R0, R1 and R2 in parallel; R3 advisory (cut list: R3, then R2)
- [ ] Escape probe (TR-SEC-6)
- [ ] Real-date sentinel D12 (TR-SEC-5): scanner exists; runtime/probe/gateway wiring and `date_leak_observed` aggregation remain open (see detector audit above).
- [ ] Classifier (TR-CLS-*)
- [ ] Attestations: `hermetic-run/v1`, `hermetic-transcript-audit/v1`, score card (TR-ATT-*)
- [ ] Harbor backend (TR-HB-1); prototype registration early, since it's a known risk
- [ ] `hermetic-cli`: `seal`, `verify-bundle`, `probe`, `run`, `verify`
- [ ] `clock: faked`

### Exit
- E1: zero canary recovery per channel.
- E8: every forger caught or blocked, with < 1% false alarms.
- E9: Docker vs microVM compatibility reported, with causes.

---

## Phase 3b: Clock hiding

**Goal.** Reach `clock: hidden` with guest lockdown, host clock filtering, fixed
CPU identity and a fixed guest TSC rate. All are v1 requirements; retain `faked`
until deployment validation passes.

### Deliverables
- [x] Guest root lockdown: modules, kernel memory/MSR devices, kexec, raw I/O and tracing disabled; forced early confidentiality lockdown; cgroup-device BPF retained. Owner reported nested-VM boot with module_load/ring0_paths blocked on 2026-11-14.
- [x] Owner-approved kernel builder digest pinned and required by validation; Docker uses the approved local image ID.
- [x] Fixed 2 GHz guest TSC on lifecycle, CLI and direct Python paths; no host-rate calibration enters guest arguments. The patched VMM requires TSC-control capability, sets and verifies each vCPU rate on cold boot/restore, and rejects incompatible snapshots/hosts.
- [x] Fixed 2009 Nehalem CPU identity with x86-64-v2 feature ceiling, complete cache/topology/extended-leaf policy and zero PV/PMU/XSAVE state. The pinned patch replaces host normalization output; clockprobe checks every profile register. AMD and unsupported nested hosts fail closed.
- [x] Document PERF_EVENTS forced by x86, inert no-kvmclock with PARAVIRT disabled, and substrate timing limits in docs/clock-3b-analysis.md and docs/guest-lockdown.md.
- [x] Host filtering is v1: pinned Firecracker 1.18 patch denies both directions of all clock MSRs, enables PV CPUID enforcement on boot/restore and intercepts pairing through Xen; unsupported hosts fail closed. Source research: docs/clock-3b-host-filter.md.
- [x] Offline double-build wrapper, measured build-lock and real-runner executable verification; source/patch pins and failure regressions.
- [x] Opt-in built-in ring-0 canary patch/config and bounded serial validator; no VM run during review.
- [ ] Owner: prepare the immutable Rust 1.97.0/vendor builder, compile full Firecracker and canary, measure patched hashes, verify CONFIG_KVM_XEN and interception capability on host 7.0.
- [ ] Owner: nested-VM negative controls and ring-0 canary on cold boot, multiple vCPUs and snapshot restore; stock smokes cannot certify v1.
- [ ] Check TSC stability without kvmclock
- [ ] Add the eighth check to `clock-leak-probe.md`: the hypercall from a guest kernel module
- [ ] Run the probe, plus a control run on unpatched Firecracker

**Exit.** Retain `clock: faked` until the missing denial tests and complete
channel coverage pass. This source audit and diagnostic do not attest `hidden`.

---

## Phase 4: Extensions

**Goal.** Broaden coverage. Every item is independent and can be cut.

### Deliverables
- [ ] Web archive and search: a tantivy BM25 index per month, exact-capture replay, Common Crawl, Wayback, Software Heritage, and Stack Exchange rebuilt from post history
- [ ] Other ecosystems: npm, crates.io, Go modules; research Maven
- [ ] Other provider adapters for the gateway
- [ ] Smart git protocol terminated in NetVM (for shallow clones)
- [ ] State-task live grading from a snapshot (TR-VMM-6, §11.4)
- [ ] Split mode for Mode G (agent in a second VM)
- [ ] TEE quotes (SEV-SNP, TDX, Nitro)
- [ ] aarch64 (pl031 RTC offset patch)
- [ ] Resolve whether archived pages can be redistributed

### Exit
- E2 Track B: start fully sealed and open one channel at a time.
- E5: date evidence at each clock level; 0 outside the substrate at `hidden`.

### Integration findings, 2026-11-13 (grader path)
- [x] Grader PID 1: static unsafe-free binary; read-only proc, /tmp, devpts; clock from `hermetic.t` first (reuse execd clock code); run the supervisor with fixed config and result drive; sync and power off; no vsock or network. Plus the vmm grader drive layout (1 MiB result drive) and VM-exit detection. Unblocks the grader VM boot and its clock check (TR-GR-1/2).
- [ ] Supervisor isolation: apply the `hermetic-grader-sandbox` plan (pid/mount/ipc/uts/net namespaces, capability drop, no_new_privs, device list, cgroup v2 block-device deny); record pipe on fd 3 or higher; process-group kill.
- [x] Extraction format: the validator's HEXT v1 format is canonical; `hermetic-extract-agent` emits it byte for byte. Tree root is `patch:` / `repo_dir: ""` on both sides; `.` is refused. Cross-crate test `crates/hermetic-extract-agent/tests/validator_compat.rs`; grader smoke now runs agent then validator (done 2026-11-13).
