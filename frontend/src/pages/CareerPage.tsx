import { useCallback, useEffect, useState } from 'react';
import { Briefcase, FileCheck, ShieldAlert } from 'lucide-react';
import { apiFetch } from '../lib/api';

interface OpportunityItem {
  id: string;
  company: string;
  role: string;
  location: string;
  deadline_at: string | null;
  link: string;
  status: string;
  duplicate_warnings?: Array<{ reason: string; existing_id: string }>;
}

interface MatchGapReport {
  id: string;
  jd_id: string;
  honest_match_score: number;
  keyword_score: number;
  strong_count: number;
  partial_count: number;
  missing_count: number;
  missing_requirements: string[];
}

interface ResumeVersionItem {
  version_id: string;
  format: string;
  file_path: string;
  sha256_hash: string;
  page_count: number;
}

export function CareerPage() {
  const [opportunities, setOpportunities] = useState<OpportunityItem[]>([]);
  const [stages, setStages] = useState<string[]>([]);
  const [company, setCompany] = useState('');
  const [role, setRole] = useState('');
  const [link, setLink] = useState('');
  const [jdText, setJdText] = useState('');
  const [variant, setVariant] = useState('sde_fullstack');
  const [report, setReport] = useState<MatchGapReport | null>(null);
  const [versions, setVersions] = useState<ResumeVersionItem[]>([]);
  const [statusMsg, setStatusMsg] = useState('');
  const [confirmApplied, setConfirmApplied] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [oppRes, stageRes, verRes] = await Promise.all([
        apiFetch('/v1/career/opportunities'),
        apiFetch('/v1/career/stages'),
        apiFetch('/v1/career/versions'),
      ]);
      if (oppRes.ok) {
        const d = (await oppRes.json()) as { opportunities?: OpportunityItem[] };
        setOpportunities(d.opportunities ?? []);
      }
      if (stageRes.ok) {
        const d = (await stageRes.json()) as { stages?: string[] };
        setStages(d.stages ?? []);
      }
      if (verRes.ok) {
        const d = (await verRes.json()) as { versions?: ResumeVersionItem[] };
        setVersions(d.versions ?? []);
      }
    } catch {
      setStatusMsg('Career backend offline or unreachable.');
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleAddOpportunity = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!company.trim() || !role.trim()) return;
    const res = await apiFetch('/v1/career/opportunities', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ company: company.trim(), role: role.trim(), link: link.trim() }),
    });
    if (!res.ok) {
      setStatusMsg(`Failed to add opportunity (${res.status}).`);
      return;
    }
    const payload = (await res.json()) as { opportunity: OpportunityItem };
    const dups = payload.opportunity.duplicate_warnings ?? [];
    setStatusMsg(
      dups.length > 0
        ? `Added with duplicate warning (${dups[0].reason}: ${dups[0].existing_id}).`
        : `Tracked ${payload.opportunity.company} — ${payload.opportunity.role}.`,
    );
    setCompany('');
    setRole('');
    setLink('');
    await loadData();
  };

  const handleStageChange = async (oppId: string, nextStatus: string) => {
    const res = await apiFetch(`/v1/career/opportunities/${oppId}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: nextStatus,
        actor: 'user',
        user_confirmed: nextStatus === 'Applied' ? confirmApplied : false,
      }),
    });
    if (!res.ok) {
      const errText = await res.text();
      setStatusMsg(`Transition blocked (${res.status}): ${errText}`);
      return;
    }
    setStatusMsg(`Updated ${oppId} -> ${nextStatus}.`);
    await loadData();
  };

  const handleAnalyzeAndExport = async () => {
    if (!jdText.trim()) return;
    const jdRes = await apiFetch('/v1/career/jd/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_kind: 'paste', raw_text: jdText, base_variant: variant }),
    });
    if (!jdRes.ok) {
      setStatusMsg(`JD analysis failed (${jdRes.status}).`);
      return;
    }
    const jdPayload = (await jdRes.json()) as {
      jd: { id: string };
      report: MatchGapReport;
    };
    setReport(jdPayload.report);

    const tailorRes = await apiFetch('/v1/career/tailor', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jd_id: jdPayload.jd.id, base_variant: variant }),
    });
    if (!tailorRes.ok) {
      setStatusMsg(`Tailoring failed (${tailorRes.status}).`);
      return;
    }
    const tPayload = (await tailorRes.json()) as { draft: { id: string } };
    const expRes = await apiFetch(`/v1/career/drafts/${tPayload.draft.id}/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ formats: ['docx', 'pdf'] }),
    });
    if (!expRes.ok) {
      setStatusMsg(`Export blocked by N3 faithfulness gate (${expRes.status}).`);
      return;
    }
    setStatusMsg('Faithfulness check passed; immutable ATS DOCX & PDF exported.');
    await loadData();
  };

  return (
    <div className="flex-1 overflow-y-auto px-6 py-10">
      <div className="max-w-5xl mx-auto space-y-6">
        <header>
          <div className="flex items-center gap-2">
            <Briefcase size={20} style={{ color: 'var(--color-accent)' }} />
            <h1 className="text-lg font-semibold" style={{ color: 'var(--color-text)' }}>
              Career Tracker & Truthful Resume Tailoring
            </h1>
          </div>
          <p className="text-sm mt-1" style={{ color: 'var(--color-text-secondary)' }}>
            Track opportunities across 13 stages, run untrusted JD gap checks (N2), and export N3-verified single-column ATS resumes.
          </p>
        </header>

        {statusMsg && (
          <div
            className="rounded-lg px-4 py-2.5 text-xs flex items-center gap-2"
            style={{ background: 'var(--color-bg-secondary)', border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
          >
            <ShieldAlert size={14} style={{ color: 'var(--color-accent)' }} />
            <span>{statusMsg}</span>
          </div>
        )}

        <section
          className="rounded-xl p-4 space-y-3"
          style={{ background: 'var(--color-bg-secondary)', border: '1px solid var(--color-border)' }}
        >
          <h2 className="text-sm font-medium" style={{ color: 'var(--color-text)' }}>
            Add Opportunity
          </h2>
          <form onSubmit={handleAddOpportunity} className="grid grid-cols-1 md:grid-cols-4 gap-2">
            <input
              type="text"
              placeholder="Company"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
              className="px-3 py-1.5 rounded-lg text-sm bg-transparent"
              style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
            />
            <input
              type="text"
              placeholder="Role"
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="px-3 py-1.5 rounded-lg text-sm bg-transparent"
              style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
            />
            <input
              type="text"
              placeholder="Application URL"
              value={link}
              onChange={(e) => setLink(e.target.value)}
              className="px-3 py-1.5 rounded-lg text-sm bg-transparent"
              style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
            />
            <button
              type="submit"
              className="px-3 py-1.5 rounded-lg text-sm font-medium cursor-pointer"
              style={{ background: 'var(--color-accent)', color: '#fff' }}
            >
              Track Opportunity
            </button>
          </form>

          <label className="flex items-center gap-2 text-xs" style={{ color: 'var(--color-text-secondary)' }}>
            <input
              type="checkbox"
              checked={confirmApplied}
              onChange={(e) => setConfirmApplied(e.target.checked)}
            />
            Confirm manual user submission (required before selecting &ldquo;Applied&rdquo;)
          </label>

          <div className="space-y-2">
            {opportunities.map((opp) => (
              <div
                key={opp.id}
                className="flex items-center justify-between px-3 py-2 rounded-lg text-xs"
                style={{ border: '1px solid var(--color-border)' }}
              >
                <div>
                  <span className="font-medium" style={{ color: 'var(--color-text)' }}>
                    {opp.company} — {opp.role}
                  </span>
                  {opp.deadline_at && (
                    <span className="ml-2" style={{ color: 'var(--color-text-tertiary)' }}>
                      Due {opp.deadline_at}
                    </span>
                  )}
                </div>
                <select
                  value={opp.status}
                  onChange={(e) => void handleStageChange(opp.id, e.target.value)}
                  className="px-2 py-1 rounded text-xs bg-transparent"
                  style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
                >
                  {(stages.length ? stages : [opp.status]).map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>
        </section>

        <section
          className="rounded-xl p-4 space-y-3"
          style={{ background: 'var(--color-bg-secondary)', border: '1px solid var(--color-border)' }}
        >
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-medium flex items-center gap-2" style={{ color: 'var(--color-text)' }}>
              <FileCheck size={16} /> Untrusted JD Match &amp; Truthful Export
            </h2>
            <select
              value={variant}
              onChange={(e) => setVariant(e.target.value)}
              className="px-2 py-1 rounded text-xs bg-transparent"
              style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
            >
              <option value="sde_fullstack">SDE / Full-Stack</option>
              <option value="ai_ml">AI / ML</option>
              <option value="java_backend">Java Backend</option>
            </select>
          </div>
          <textarea
            rows={4}
            placeholder="Paste untrusted JD text..."
            value={jdText}
            onChange={(e) => setJdText(e.target.value)}
            className="w-full p-2.5 rounded-lg text-xs bg-transparent"
            style={{ border: '1px solid var(--color-border)', color: 'var(--color-text)' }}
          />
          <button
            type="button"
            onClick={() => void handleAnalyzeAndExport()}
            className="px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer"
            style={{ background: 'var(--color-accent)', color: '#fff' }}
          >
            Analyze JD, Verify N3 &amp; Export 1-Page ATS DOCX/PDF
          </button>

          {report && (
            <div className="text-xs space-y-1" style={{ color: 'var(--color-text-secondary)' }}>
              <div>
                Honest Match: <strong>{report.honest_match_score}%</strong> | Keyword Coverage:{' '}
                <strong>{report.keyword_score}%</strong> (Strong {report.strong_count}, Partial{' '}
                {report.partial_count}, Missing {report.missing_count})
              </div>
              {report.missing_requirements.length > 0 && (
                <div>Missing verified skills: {report.missing_requirements.join(', ')}</div>
              )}
            </div>
          )}

          {versions.length > 0 && (
            <div className="text-xs space-y-1 pt-2" style={{ borderTop: '1px solid var(--color-border)' }}>
              <div className="font-medium" style={{ color: 'var(--color-text)' }}>
                Immutable Resume Versions
              </div>
              {versions.map((v) => (
                <div key={v.version_id} style={{ color: 'var(--color-text-tertiary)' }}>
                  {v.version_id} ({v.format}, {v.page_count}p) — sha256:{v.sha256_hash.slice(0, 16)}...
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
