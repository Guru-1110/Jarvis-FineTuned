# Resume Bullets & Interview Guide — `Jarvis-FineTuned`

> Strictly verified at tag `jarvis-v1.0.0` (`5a9b5268..fe093931`: `59` commits, `230` modified files, `+41,460/-1,440` LOC over upstream `open-jarvis/OpenJarvis`).

---

## 1. Four Resume Bullets

- **Architected a fail-closed security core across an AI agent runtime (Python, FastAPI, SQLite),** replacing permissive defaults with SHA-256 parameter-bound single-use approvals (900s TTL), an AST-validated subprocess REPL sandbox, sticky untrusted-run taint stripping, a tamper-evident SHA-256 Merkle audit log, and a global kill switch halting tools, schedulers, and `/v1/*` routes (`HTTP 423`) in `<= 2.0s` — verified across `479` collected test cases (`291` test functions) with `9/9` adversarial PRD Never-list invariants (`N1`–`N8`) passing (`0 xfailed`).
- **Engineered a 9-module Career & Placement package (`src/openjarvis/career/`, `F19`–`F24`) with FastAPI endpoints, Rich/Click CLIs, and React views,** featuring a SQLite+FTS5 13-stage opportunity tracker (manual-only `Applied` gate), 3-variant master resume store, injection-sanitizing JD gap analyzer with reversible cloud PII redaction (`strip_pii_for_cloud`), one-page company prep kits, and grounded weekly reviews.
- **Built an independent anti-hallucination verifier (`verify_faithfulness`) and explain-it defense gate (`DefenseStore`) paired with zero-dependency ATS `.docx`/`.pdf` export,** enforcing fail-closed validation of claims, metrics, employers, and user-graded Socratic checks before writing SHA-256 tracked resume artifacts, while cutting external native dependency failures via pure-Python WAL SQLite stores for memory provenance (`F15`), quiet-hours reminders (`F16`), free-slot daily planning (`F17`), and `1/3/7/21`-day spaced DSA repetition (`F18`).
- **Hardened multi-stage CI/CD and dependency security across Python, Node, and GitHub Actions,** fixing `30` PyPI advisories (`filelock` `4.2.1 -> 4.3.3`) and `4` npm advisories (`0` remaining across `574` packages; `25` Vitest suites/`126` tests & `tsc` passing), guarding upstream-only release pipelines against accidental fork triggers, and implementing a JUnit baseline-diff gate verifying `10,060` passing tests (`69.20%` line coverage) with `0` regressions.

---

## 2. Interview Explanations

### 30-Second Explanation

> I forked OpenJarvis—an open-source local-first AI agent framework—and spent four structured phases hardening its security boundaries and turning it into an offline-capable placement and career assistant. Upstream agents auto-approved sensitive tool calls, ran an in-process REPL, and had no resume truth checks. I implemented eight enforceable runtime security invariants (`N1`–`N8`) backed by parameter-hashed single-use approvals, run taint tracking, a Merkle audit log, and a sub-2-second kill switch, plus a 9-module career engine with faithful ATS `.docx`/`.pdf` export, spaced DSA revision scheduling, and `479` new test cases (`291` test functions) keeping zero regressions across a 10,506-test suite.

### 2-Minute Explanation (with Technical Challenge & Trade-Off)

> **Context & Problem:** Open-source agent frameworks typically trust model outputs too early: upstream OpenJarvis defaulted tool confirmations to `lambda: True`, left capabilities open, ran Python code in-process, and had no isolation against prompt injections embedded in web pages or job descriptions. My goal was to make it safe for real placement workflows—tracking applications, tailoring resumes, planning study slots, and drilling DSA problems—with security enforced in code rather than prompts.
>
> **Architecture:** Across four phases (`F1`–`F24`), I layered three defenses around tool execution, storage, and cloud boundaries. First, `ApprovalStore` hashes `(tool_name, params)` with SHA-256 for single-use 900-second confirmations (`N1`), `RunTaintState` taints any run that reads external JDs or web content and strips send/write/shell tools (`N2`), and `KillSwitch` halts execution across tools, schedulers, and FastAPI routes (`HTTP 423`) while logging to a fail-closed Merkle audit chain (`N7`). Second, on top of pure-Python SQLite stores (`pending_memories.db`, `scheduler.db`, `planner.db`, `dsa.db`), I built the Career Core (`career/`): `MasterResumeStore` holds user-verified items, `TailoringEngine` generates diff proposals, `verify_faithfulness()` blocks any unverified skill, employer, date, or metric (`N3`), and `DefenseStore` blocks marking items "interview-ready" until the user passes an explain-it defense check (`N8`).
>
> **Hard Technical Problem & Trade-Off:** A tough challenge was enforcing deterministic ATS `.docx`/`.pdf` resume generation, memory provenance, and `N3`/`N8` verification on Windows without heavy C/Rust native wheels (`openjarvis_rust` didn't compile on Windows CI-less environments, and `python-docx`/`reportlab`/`pdfplumber` weren't in the base lockfile). The trade-off I chose was implementing pure-Python WAL SQLite stores and stdlib OpenXML ZIP + PDF 1.4 Helvetica writers paired with rule/token faithfulness verification instead of adding native C/Rust dependencies or letting an LLM freely rewrite resumes. That keeps resumes 100% single-column, offline-testable, and zero-hallucination (`9/9` Never-list checks passing, `10,060` passing tests with `0` regressions and `69.20%` measured line coverage), while deferring optional LLM stylistic rephrasing behind explicit `N3`/`N6` guard toggles.

---

## 3. Five Likely Interview Questions & Answers

**Q1: Why hash both the tool name and parameters inside `ApprovalStore`, instead of asking the user a simple yes/no confirmation?**  
A bare yes/no allows a tainted agent or prompt-injected tool chain to ask permission for a benign action (`send_email` to yourself) and reuse that approval token—or escalate parameters—for a different recipient/payload. Binding each approval token to `SHA-256(tool_name, canonical_params)` with a 900s TTL and single-use consumption enforces `N1`: changing a single character in target recipient, path, or command invalidates the token and logs a denied Merkle event.

**Q2: How do you prevent prompt injections inside job descriptions or web pages from exfiltrating local files or mutating memory?**  
Any external fetch or JD ingestion (`JDAnalyzer.ingest_jd`, untrusted web/channel tools) marks the active `RunTaintState` as tainted (`N2`) and runs `_strip_injection_lines`. Once tainted, `ToolExecutor` and model schema builders strip write, send, shell, and code-execution capabilities for the rest of the run, and external memory suggestions cannot write directly to `TRUST_TRUSTED` memory—they are quarantined in `LocalFactStore`/`PendingMemoryStore` (`N4`) until explicit human accept/edit review.

**Q3: How does `verify_faithfulness` guarantee an LLM/tailoring step never hallucinates skills or inflated metrics on an exported resume?**  
Instead of checking the prompt, `ATSExporter.export_resume()` calls `verify_faithfulness()` unconditionally right before serializing bytes (`N3`). It cross-checks every bullet's `source_item_id`, declared skills, organization names, dates/years, numeric metrics (percentages, req/min, counts), and secret patterns against `verified=True` rows in `MasterResumeStore`. Any mismatch raises `FaithfulnessViolationError`, writes an F11 Merkle audit entry, and emits a `SECURITY_ALERT` event before any `.docx`/`.pdf` file is created.

**Q4: How did you handle pre-existing upstream CI failures on your fork without hiding real regressions?**  
Upstream had `168` recorded baseline failures on Windows/offline runners (`openjarvis_rust` absent on Windows, POSIX `os.setsid`/`chmod` assumptions, offline HF dataset clones, and vendor-name boundary tests; `3` of those now pass cleanly, leaving `165` failing on Windows). Deleting or skipping those tests would conceal upstream debt. Instead, I froze the `168` baseline IDs in `tests/baseline_failures.txt` and added `scripts/ci/check_junit_baseline.py` in CI: `test_never_list.py` runs as a strict `9 passed, 0 xfailed` hard gate, upstream `ci.yml` keeps `--cov-fail-under=60` (`69.20%` measured locally), and the full run passes **only** if `new_failures == 0`—so any regression in fork or upstream tests immediately fails the build.

**Q5: How do `N6` and `N7` protect PII and API keys when calling cloud models?**  
Before any request reaches a cloud engine or route, `BoundaryGuard.enforce_cloud_egress()` rejects messages tagged `data_class="local_only"` (`N6`), while career cloud helpers run `strip_pii_for_cloud()` to replace phone numbers, street addresses, and secret tokens with reversible local placeholders. For streaming responses and audit/alert logs (`N7`), `CredentialStripper` performs pre-yield redaction so secret-shaped tokens never appear in streamed chunks, `EventBus` alerts, or raw SQLite `audit.db` bytes.
