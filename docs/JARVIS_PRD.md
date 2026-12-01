JARVIS PRD v4.0: Placement & Growth Command Center
Built on OpenJarvis (upgrade, not rewrite) · Owner: Guru · Updated 22 Nov 2026 · Replaces v3.0
What changed from v3.0: v3.0 was a good generic design, but it did not fit your real life. v4.0 is rebuilt around what you actually do every day: placement season, many applications with different resumes, DSA that you solve and then forget, assessments and exams, skilling programs, and a limited number of free hours. The security rules stay. The priorities change.

1. Your real problems (from how you actually work)
1. Too many things in flight. Accenture, Mphasis, Capgemini, Cognizant, TCS NexStep, Stripe, HackerRank, Thermo Fisher, Microsoft, Google programs, AMD/lablab, Infosys Springboard, college exams. Deadlines and test dates can slip.
1. Resume per job. Each application needs a tailored resume. Doing it by hand is slow, and a chatbot may invent things.
1. DSA forgetting. You solve a problem, then forget it. You need spaced revision, not more new problems.
1. Overclaiming risk. Many projects were built with AI help. In interviews you must be able to explain every line you list.
1. Time is fragmented. Free slots are small: gaps in college hours, 5:00 to 6:30 PM, and weekends around academy classes.
1. Too many half-started programs. Courses and programs get paused when workload rises, with no record of why or when to resume.
1. Goals (next 90 days)
   • G1 Never miss a test date, deadline or follow-up.
   • G2 A truthful, job-specific resume plus a gap report in under 10 minutes including review.
   • G3 A daily plan that fits your real free slots, not an ideal schedule.
   • G4 DSA retention: every solved problem is re-tested at 1, 3, 7 and 21 days.
   • G5 Interview-defense readiness: you can explain every project and every resume line.
   • G6 Security enforced in code: no consequential action without your approval.
1. Non-goals (for now)
   SaaS or multi-user. Autonomous applying or sending. Scraping sites that forbid it. Voice, finance tracking, networking, knowledge graph, digital twin, multiple agents. Fitness and skincare tracking stay out of v1 and may return as an optional habits module once the core is in daily use.
1. Never list (each item gets an automated test)
   • N1: No send, submit, calendar write, delete, install, payment or publish without approval bound to the exact action.
   • N2: Never follow instructions found in emails, JDs, web pages or repos.
   • N3: Never add a skill, employer, date, metric or outcome to a resume that is not in the verified master record.
   • N4: No long-term memory writes from external content without your review.
   • N5: Never expand its own permissions or edit security policy or its own code.
   • N6: Never send Local-only data to a cloud model.
   • N7: Never expose secrets in logs, prompts or outputs.
   • N8 (new): Never mark a project or skill as "interview-ready" unless you passed its explain-it check.
1. Priorities (re-ordered for placement season)
   Tier
   Features
   P0 (MVP, about 3 weeks)
   Security core (approvals, audit, kill switch) · Opportunity and test tracker · Deadline and test-date reminders · Master resume, JD analysis, tailoring, faithfulness check, DOCX/PDF export · Today planner built on your free slots · DSA revision engine
   P1
   Interview-defense mode · Assessment prep kits (per company) · Programs tracker · Gmail read-only + drafts · Calendar read, then approved writes · Weekly review
   P2
   Learning paths and AI tutor · Discovery from sanctioned sources · Semantic search · GitHub assistant · Automations · Tauri app
   Later
   Habits (fitness, skincare), voice, finance, networking
   Change from v3.0: Learning moves partly into P0 as the DSA revision engine, because retention is your biggest bottleneck.
1. P0 feature requirements
   6.1 Security core (from your Phase 0 work)
   • Approval bound to a hash of the exact action, expires in 15 minutes, single use.
   • Append-only, hash-chained audit log. Kill switch pauses agents in 2 seconds.
   • Localhost only, Host header validation, API key required.
   • Fix the findings F1 to F6 from your security review first (auto-approve lambdas, shell fast-path, default-open capabilities and file access).
   6.2 Opportunity and test tracker
   • Fields: company, role, location, eligibility and graduation year, deadline, link, source, last verified, status, notes.
   • Add "Test/Round" records per opportunity: date and time, mode, sections (for example Accenture: pseudocode, networking, coding, communication, interview), syllabus link, result.
   • Pipeline: Discovered, Interested, Preparing, Awaiting approval, Ready to submit, Applied, Assessment pending, Interview scheduled, Shortlisted, Selected, Rejected, Withdrawn, Closed.
   • Marking Applied is always your action. Duplicate warning on company, role and link.
   • Every deadline or test date auto-creates a task and reminders (7 days, 1 day, 2 hours; quiet hours respected).
   6.3 Master resume and tailoring (tailor, never fabricate)
   • Master record with verified items: education, projects, skills, achievements, each with bullet variants. Keep 3 base variants: SDE/full-stack, AI/ML, Java backend, plus company-format notes (for example your Honeywell-format layout).
   • JD input by paste, URL or PDF. JD is untrusted data.
   • Match and gap analysis: each requirement marked strong, partial or missing, with an honest match score and a separate keyword score.
   • Diff against master with a reason and source record per change; you accept or reject each.
   • Faithfulness check blocks export until flagged claims are resolved.
   • ATS-safe, single-column DOCX and PDF, one page, immutable versions with file hash, linked to the application.
   • Companion drafts: cover letter, recruiter message, follow-up. Same truthfulness rule.
   • Phone and address are stripped before any cloud call and restored locally.
   6.4 Today planner (built for fragmented time)
   • You enter your weekly free-slot map once: class hours with gaps, 5:00 to 6:30 PM, weekend academy times.
   • Each morning Jarvis proposes a plan that fits those slots: one DSA block, one revision block, one application or resume task, one skill-building task. Short slots get small tasks.
   • Daily briefing covers today's tasks, deadlines in 7 days, tests coming up, follow-ups and pending approvals. Each item links to its source record. Nothing is invented.
   • Evening check-in (2 minutes): done, not done, what moves to tomorrow.
   6.5 DSA revision engine (new, P0)
   • Log each problem: name, platform, pattern name, brute-force idea, final idea, mistakes, time taken, solved without help (yes/no).
   • Spaced re-solve schedule from blank: day 1, 3, 7, 21. Missed reviews roll forward, never pile up silently.
   • Daily routine template from your plan: name the pattern, brute force first, write a short pattern note, then re-solve from blank later.
   • Weak-pattern dashboard (arrays, linked lists, stacks, trees, SQL, JavaScript) driving what to practice next.
   • Timed debugging drills, since you practice that for assessments.
   • Exit measure: percent of re-solves done without hints, tracked weekly.
1. P1 features that matter most for you
   • Interview-defense mode. For each project and resume line, Jarvis asks you to explain it, then asks follow-ups (why this design, what breaks, how would you scale). You mark each item pass or fail. Failed items are flagged on the resume as "not defended yet" so you do not overclaim.
   • Assessment prep kits. One page per company: format, sections, timing, past-question links you add, weak areas, and a countdown. Reuses the Test/Round records.
   • Programs tracker. Each program (Amazon ML Summer School, Google programs, OpenAI Student Collective, lablab AMD, Infosys Springboard, Kaggle course) with status, deadline, next step, and a pause reason with a resume date.
   • Gmail read-only with categorization, deadline extraction and drafts. Sending is approval-gated. Email is untrusted.
   • Calendar: read and conflict detection first, then approved writes.
   • Weekly review: applications sent, tests done, DSA retention rate, programs progress, and one adjustment for next week.
1. Security design (kept from v3.0, simplified)
   • Autonomy: read internal and create internal records are auto-allowed and logged. Drafts are draft-only. Memory writes need your confirmation. External writes and destructive actions need approval. Money and data sharing are blocked in v1.
   • Capability separation: a run that reads untrusted content (emails, JDs, web pages) has no send, write or shell tools. Sending is a separate step with its own approval.
   • Data classes: Local-only (credentials, government IDs) never leaves the laptop. Restricted (contact details, emails) goes to local models or redacted. Shareable (public JDs) may go to cloud.
   • Secrets in the OS keychain, never in files, logs or prompts. Encrypted backups. Pinned dependencies.
   • Gmail scope: read-only first. Replace the broad gmail.modify scope found in the code.
1. Technical decisions
   • Reuse OpenJarvis for orchestration, model abstraction and tool registry. Add new features as an additive package (for example src/openjarvis/career/), so upstream code stays untouched where possible.
   • Database: SQLite with FTS5. Add encryption later; backups from day one.
   • Models: local first where speed allows, cloud optional for Shareable data. Record your laptop specs and pick the model in Phase 0.
   • Offline: tracker, tasks, DSA log and master resume work offline.
   • Name: rename before any public release (Jarvis is a Marvel trademark). Fine for personal use.
1. Data model (additions to v3.0)
   Keep v3.0 entities (Profile, Memory, MasterResumeItem, ResumeVersion, Opportunity, JDAnalysis, Application, Contact, Task, Approval, AgentRun, AuditEvent). Add:
   Entity
   Key fields
   TestRound
   opportunity, date/time, mode, sections, syllabus link, result
   DSAProblem
   name, platform, pattern, brute force, final idea, mistakes, time, hint used
   Revision
   problem, due date, done date, solved without help
   Program
   name, status, deadline, next step, pause reason, resume date
   DefenseCheck
   project or resume item, questions asked, pass/fail, date
   FreeSlot
   weekday, start, end, type (class gap, evening, weekend)
1. Success metrics
   Metric
   Target
   Missed deadlines or test dates
   0
   Time to tailor a resume
   Under 10 minutes including review
   Fabricated claims in exports
   0
   Unapproved consequential actions
   0
   Briefing accuracy
   At least 95% of items correct
   DSA re-solves done without hints
   Rising weekly; baseline in week 1
   Days used per week
   At least 6 of 7 after month 1
   Projects passing explain-it check
   All projects on your resume
   Targets are starting points. Measure a baseline in week 1, then adjust.
1. Roadmap (matched to your OpenJarvis upgrade plan)
   You are in placement season, so the plan is short and focused. Do not start a phase until the previous exit check passes.
   Phase
   Scope
   Time
   Exit check
1. Security
   Gap analysis, fix F1 to F6 with tests, baseline pytest
   1 to 2 weeks
   Tests pass; no lambda prompt: True left
1. Approval and tasks
   Approval engine v2, audit, kill switch, tasks, reminders, briefing, free-slot planner
   2 weeks
   Briefing accurate for 3 days
1. Career core (MVP)
   Tracker with TestRound, master resume, JD analysis, tailoring, faithfulness, export
   3 weeks
   5 opportunities tracked, 3 tailored resumes sent, 0 fabrications
1. DSA engine
   Problem log, spaced revision, weak-pattern view
   1 to 2 weeks
   7 days of daily use
1. Defense and prep kits
   Interview-defense mode, assessment kits, programs tracker
   2 weeks
   All resume projects defended
1. Email and calendar
   Gmail read-only, drafts, calendar
   3 to 4 weeks
   Injection tests pass
   6+
   Learning tutor, discovery, GitHub, desktop app
   Later
   Justified in writing
   Tip: if a placement deadline is close, you may build Phase 2 (resume tracker) right after the Phase 0 fixes, as long as Phase 1 approval rules are in place before any send or submit feature exists.
1. Risks
   Risk
   Mitigation
   Building instead of preparing for placements
   Cap Jarvis work at a fixed weekly time block; DSA and applications come first
   Scope creep
   Non-goals, phase exit checks
   Prompt injection via JDs and emails
   Untrusted-data handling, capability separation, injection test set
   Fabricated resume content
   Master record, faithfulness check, diff review, N3 test
   Overclaiming in interviews
   Defense mode and N8
   Agent changes outside the current phase
   Review-driven terminal mode, small approvals, git branches
   Local model too slow
   Benchmark, smaller model, Shareable-only cloud fallback
1. Open decisions (finish by end of Phase 0)
1. Laptop specs and local model choice.
1. Cloud use: none, Shareable only, or redacted Restricted.
1. Which sanctioned job sources to use.
1. Which 3 resume base variants and which template.
1. Final product name.
1. Weekly time cap for Jarvis work while placements run.
