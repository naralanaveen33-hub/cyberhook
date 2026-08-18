import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api } from "@/api/client";
import { Card, Empty, Loading, TimeAgo } from "@/components/ui";
import { useAuth } from "@/store/auth";
import { AnalysisView } from "./ScanResult";
import type { Analysis } from "@/types";

export default function Investigation() {
  const { atLeast } = useAuth();
  const [subjectType, setSubjectType] = useState("incident");
  const [subjectId, setSubjectId] = useState("");
  const [question, setQuestion] = useState("");
  const [hours, setHours] = useState(24);
  const [current, setCurrent] = useState<Analysis | null>(null);

  const tools = useQuery({ queryKey: ["ai", "tools"], queryFn: () => api.get<any>("/ai/tools") });
  const history = useQuery({
    queryKey: ["ai", "analysis"],
    queryFn: () => api.get<Analysis[]>("/ai/analysis?limit=15"),
  });

  const investigate = useMutation({
    mutationFn: () =>
      api.post<Analysis>("/ai/investigate", {
        subject_type: subjectType,
        subject_id: subjectId.trim(),
        question: question.trim() || undefined,
      }),
    onSuccess: (a) => { setCurrent(a); history.refetch(); },
  });

  const story = useMutation({
    mutationFn: () => api.post<Analysis>("/ai/story", { hours }),
    onSuccess: (a) => { setCurrent(a); history.refetch(); },
  });

  return (
    <>
      <h2>AI Investigation</h2>
      <p className="subtitle">
        The agent interprets stored evidence. It never measures, scores or discovers anything, and
        every claim it makes cites a record that exists in the database.
      </p>

      {tools.data && !tools.data.llm_enabled && (
        <div className="warn-box" style={{ marginBottom: 16 }}>
          No LLM is configured on this deployment. Requests below return a deterministic summary
          rendered from the same evidence, clearly labelled as such.
        </div>
      )}

      <div className="grid cols-2">
        <Card title="Investigate a subject">
          <div className="field">
            <label>Subject type</label>
            <select value={subjectType} onChange={(e) => setSubjectType(e.target.value)}>
              <option value="incident">incident</option>
              <option value="url_scan">url_scan</option>
              <option value="device">device</option>
            </select>
          </div>
          <div className="field">
            <label>Subject id</label>
            <input value={subjectId} onChange={(e) => setSubjectId(e.target.value)}
                   placeholder="UUID" className="mono" />
          </div>
          <div className="field">
            <label>Question (optional)</label>
            <input value={question} onChange={(e) => setQuestion(e.target.value)}
                   placeholder="What should I check first?" />
          </div>
          <button className="primary" disabled={!atLeast("analyst") || !subjectId.trim() || investigate.isPending}
                  onClick={() => investigate.mutate()}>
            {investigate.isPending ? "Working…" : "Investigate"}
          </button>
          {investigate.error && (
            <div className="warn-box err" style={{ marginTop: 10 }}>
              {(investigate.error as Error).message}
            </div>
          )}
        </Card>

        <Card title="Security story">
          <p className="faint" style={{ marginTop: 0 }}>
            A plain-language narrative of recent activity, built only from stored records.
          </p>
          <div className="field">
            <label>Window</label>
            <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              {[6, 24, 72, 168].map((h) => (
                <option key={h} value={h}>{h < 24 ? `${h} hours` : `${h / 24} days`}</option>
              ))}
            </select>
          </div>
          <button disabled={!atLeast("analyst") || story.isPending} onClick={() => story.mutate()}>
            {story.isPending ? "Writing…" : "Generate story"}
          </button>
        </Card>
      </div>

      {current && (
        <div style={{ marginTop: 16 }}>
          <Card title="Result">
            <AnalysisView analysis={current} />
          </Card>
        </div>
      )}

      <div className="grid cols-2" style={{ marginTop: 16 }}>
        <Card title="Available tools">
          {tools.isLoading ? <Loading /> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Tool</th><th>Purpose</th><th>State</th></tr></thead>
                <tbody>
                  {tools.data?.tools?.map((t: any) => (
                    <tr key={t.name}>
                      <td className="mono">{t.name}{t.writes && <span className="tag" style={{ marginLeft: 6 }}>writes</span>}</td>
                      <td className="faint">{t.description}</td>
                      <td>{t.enabled ? "enabled" : <span className="err">disabled</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Recent analyses">
          {!history.data?.length ? <Empty /> : (
            <table>
              <thead><tr><th>When</th><th>Kind</th><th>Grounding</th></tr></thead>
              <tbody>
                {history.data.map((a) => (
                  <tr key={a.id} style={{ cursor: "pointer" }} onClick={() => setCurrent(a)}>
                    <td className="faint"><TimeAgo at={a.created_at} /></td>
                    <td className="mono faint">{a.kind}</td>
                    <td>
                      {a.grounding_passed ? "passed"
                        : <span className="err">{a.is_fallback ? "fallback" : "failed"}</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </>
  );
}
