// TypeScript · PBL6 Workbench · React 18 · Vite 5
import { API_BASE_URL } from './client';

export interface Reply { answer: string; citations: string[] }
export interface Turn extends Reply { question: string }
export interface ExploitReply { answer: string; elapsed_ms: number }
export interface ExploitTurn extends ExploitReply { question: string }
export interface ExploitResult extends ExploitReply { session_id: string }
export interface ExploitFinding {
  family: string; resource_ref: string; input_ref: string; classification: string;
  finding_ids: string[]; evidence_ids?: string[]; reason?: string; limitations?: string[];
}
export interface ExploitContext {
  run_id: string; target?: string; findings: ExploitFinding[];
}

export class AssistantError extends Error {
  constructor(readonly status: number) { super(String(status)); }
}

async function request(path: string, signal: AbortSignal, body?: object) {
  const response = await fetch(`${API_BASE_URL}/api/assistant/${path}`, {
    signal, ...(body && { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new AssistantError(response.status);
  const data = await response.json();
  signal.throwIfAborted();
  return data;
}

function reply(data: Reply): Reply {
  const citations = data?.citations ?? [];
  if (typeof data?.answer !== 'string' || !Array.isArray(citations)
    || citations.some(id => typeof id !== 'string')) throw new AssistantError(502);
  return { answer: data.answer, citations };
}

export async function startSession(signal: AbortSignal): Promise<string> {
  const data = await request('sessions', signal, { mode: 'ANALYST' });
  if (typeof data?.session_id !== 'string' || !/^[\w-]{1,128}$/.test(data.session_id)) throw new AssistantError(502);
  return data.session_id;
}

export async function ask(session_id: string, question: string, signal: AbortSignal): Promise<Reply> {
  return reply(await request('chat', signal, { session_id, question }));
}

export async function transcript(id: string, signal: AbortSignal): Promise<Turn[]> {
  const data = await request(`sessions/${encodeURIComponent(id)}`, signal);
  if (!Array.isArray(data?.turns) || data.session_id !== id) throw new AssistantError(502);
  return data.turns.map((turn: Turn) => {
    if (typeof turn?.question !== 'string') throw new AssistantError(502);
    return { question: turn.question, ...reply(turn) };
  });
}

export async function askExploit(session_id: string | null, question: string,
  signal: AbortSignal, runId: string | null = null): Promise<ExploitResult> {
  const body: Record<string, string> = { question };
  if (session_id) body.session_id = session_id;
  if (runId) body.run_id = runId;
  const data = await request('exploit', signal, body);
  if (typeof data?.session_id !== 'string' || !/^OC-[\w-]{1,128}$/.test(data.session_id)
    || typeof data?.answer !== 'string' || typeof data?.elapsed_ms !== 'number'
    || data.elapsed_ms < 0) throw new AssistantError(502);
  return { session_id: data.session_id, answer: data.answer, elapsed_ms: data.elapsed_ms };
}

export async function getExploitContext(runId: string | null,
  signal: AbortSignal): Promise<ExploitContext | null> {
  const path = runId ? `exploit/context?run_id=${encodeURIComponent(runId)}` : 'exploit/context';
  const data = await request(path, signal);
  if (data?.context === null || data?.context === undefined) return null;
  const context = data.context;
  if (typeof context?.run_id !== 'string' || !Array.isArray(context?.findings))
    throw new AssistantError(502);
  return {
    run_id: context.run_id,
    target: typeof context.target === 'string' ? context.target : undefined,
    findings: context.findings.map((finding: ExploitFinding) => {
      if (typeof finding?.family !== 'string' || typeof finding?.resource_ref !== 'string'
        || !Array.isArray(finding?.finding_ids)) throw new AssistantError(502);
      return {
        family: finding.family,
        resource_ref: finding.resource_ref,
        input_ref: typeof finding.input_ref === 'string' ? finding.input_ref : '',
        classification: typeof finding.classification === 'string' ? finding.classification : '',
        finding_ids: finding.finding_ids.filter((id: unknown): id is string => typeof id === 'string'),
      };
    }),
  };
}

export async function exploitTranscript(id: string, signal: AbortSignal): Promise<ExploitTurn[]> {
  const data = await request(`exploit/sessions/${encodeURIComponent(id)}`, signal);
  if (!Array.isArray(data?.turns) || data.session_id !== id) throw new AssistantError(502);
  return data.turns.map((turn: ExploitTurn) => {
    if (typeof turn?.question !== 'string' || typeof turn?.answer !== 'string'
      || typeof turn?.elapsed_ms !== 'number') throw new AssistantError(502);
    return { question: turn.question, answer: turn.answer, elapsed_ms: turn.elapsed_ms };
  });
}
