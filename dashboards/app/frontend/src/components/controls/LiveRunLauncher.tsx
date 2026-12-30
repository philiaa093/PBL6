import React, { useEffect, useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, Play, Radio, ShieldCheck, X } from 'lucide-react';
import { apiClient } from '../../api/client';
import type { ControlResponse } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { useModalDialog } from '../../hooks/useModalDialog';

interface LiveRunLauncherProps {
  variant?: 'workbench' | 'dashboard';
}

const DEFAULT_TARGET = '';
const TARGET_STORAGE_KEY = 'pbl6.liveTarget';

function normalizeLiveOrigin(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('EMPTY_TARGET');
  const withScheme = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  const url = new URL(withScheme);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('BAD_SCHEME');
  if (url.username || url.password) throw new Error('BAD_USERINFO');
  if (!url.hostname) throw new Error('BAD_HOST');
  if ((url.pathname && url.pathname !== '/') || url.search || url.hash) throw new Error('BAD_PATH');
  return url.origin;
}

export const LiveRunLauncher: React.FC<LiveRunLauncherProps> = ({ variant = 'dashboard' }) => {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [isOpen, setIsOpen] = useState(false);
  const [targetInput, setTargetInput] = useState<string>(() => {
    try {
      return window.localStorage.getItem(TARGET_STORAGE_KEY) || DEFAULT_TARGET;
    } catch {
      return DEFAULT_TARGET;
    }
  });
  const [planner, setPlanner] = useState<'rule' | 'llm' | 'hybrid'>('rule');
  const [activeChecks, setActiveChecks] = useState(true);
  const [juiceSeed, setJuiceSeed] = useState(true);
  const [secondaryIdentity, setSecondaryIdentity] = useState(false);
  const [impactProbe, setImpactProbe] = useState(false);
  const [authorized, setAuthorized] = useState(true);
  const [maxDecisions, setMaxDecisions] = useState(40);
  const [maxRequests, setMaxRequests] = useState(300);
  const [maxPages, setMaxPages] = useState(40);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [started, setStarted] = useState<ControlResponse | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setStarted(null);
      setError(null);
    }
  }, [isOpen]);

  useModalDialog(isOpen, () => { if (!submitting) setIsOpen(false); }, !submitting);

  const normalizedPreview = useMemo(() => {
    try {
      return normalizeLiveOrigin(targetInput);
    } catch {
      return '';
    }
  }, [targetInput]);

  const handleStart = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setStarted(null);
    let origin: string;
    try {
      origin = normalizeLiveOrigin(targetInput);
    } catch {
      setError(vi ? 'Địa chỉ không hợp lệ. Nhập IP:PORT, ví dụ 26.96.48.95:18189.' : 'Invalid address. Enter IP:PORT, e.g. 26.96.48.95:18189.');
      return;
    }
    if (!authorized) {
      setError(vi ? 'Cần xác nhận bạn có quyền kiểm thử target này.' : 'Confirm that you are authorized to test this target.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await apiClient.startRun({
        mode: 'autonomous',
        planner,
        control_mode: 'AUTONOMOUS',
        allow_fallback: true,
        target: 'lab-ecommerce',
        target_origin: origin,
        max_decisions: maxDecisions,
        max_requests: maxRequests,
        max_pages: maxPages,
        scenario: 'SCN-LIVE',
        seed_path: '/',
        approve_read_only: true,
        approve_active_verification: activeChecks,
        approve_live_target: true,
        approve_secondary_identity: secondaryIdentity && activeChecks && juiceSeed,
        approve_impact_probe: impactProbe && activeChecks,
        live_seed: juiceSeed ? 'juice' : 'generic',
        execution_scope: 'live',
      });
      if (!res.success) {
        setError(res.message || (vi ? 'Không khởi chạy được phiên live.' : 'Could not start the live run.'));
        return;
      }
      try {
        window.localStorage.setItem(TARGET_STORAGE_KEY, origin);
      } catch {
        // localStorage may be unavailable; the run is already accepted.
      }
      setStarted(res);
      window.setTimeout(() => {
        setIsOpen(false);
        const onTrace = window.location.hash.startsWith('#workbench/trace');
        if (onTrace || variant === 'workbench') {
          window.location.hash = res.run_id
            ? `#workbench/trace?id=${encodeURIComponent(res.run_id)}`
            : '#workbench/trace';
        } else {
          window.location.hash = '#overview';
        }
      }, 900);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const buttonClass = variant === 'workbench'
    ? 'wb-live-btn'
    : 'px-4 py-2 rounded text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white border border-emerald-400/60 shadow-sm flex items-center gap-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300 cursor-pointer';

  return (
    <>
      <button
        type="button"
        className={buttonClass}
        onClick={() => setIsOpen(true)}
        aria-label={vi ? 'Chạy live trên IP và cổng' : 'Run live against IP and port'}
        title={vi ? 'Chạy live trên IP:PORT' : 'Run live against IP:PORT'}
      >
        <Radio className="w-4 h-4" aria-hidden="true" />
        <span>{vi ? 'Chạy Live (IP:PORT)' : 'Run Live (IP:PORT)'}</span>
      </button>

      {isOpen && (
        <div
          className="fixed inset-0 z-[60] flex items-center justify-center bg-black/70 backdrop-blur-xs p-4 overscroll-contain"
          role="dialog"
          aria-modal="true"
          aria-labelledby="live-run-title"
        >
          <div className="bg-[#111724] border border-emerald-700/70 rounded-xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3.5 border-b border-slate-800 bg-slate-900/70">
              <div className="flex items-center gap-2">
                <Radio className="w-5 h-5 text-emerald-400" aria-hidden="true" />
                <h2 id="live-run-title" className="text-sm font-semibold tracking-wide text-slate-200">
                  {vi ? 'Chạy Live trên target thật' : 'Run live against a real target'}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setIsOpen(false)}
                disabled={submitting}
                aria-label={vi ? 'Đóng hộp thoại' : 'Close dialog'}
                className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleStart} className="p-5 space-y-4 text-xs">
              <div className="space-y-1.5">
                <label htmlFor="live-target-origin" className="block text-[11px] font-medium text-slate-300">
                  {vi ? 'Địa chỉ target (IP:PORT)' : 'Target address (IP:PORT)'}
                </label>
                <input
                  id="live-target-origin"
                  type="text"
                  value={targetInput}
                  onChange={event => setTargetInput(event.target.value)}
                  placeholder="26.96.48.95:18189"
                  autoFocus
                  spellCheck={false}
                  className="w-full bg-slate-950 border border-slate-700 rounded px-3 py-2 text-sm text-slate-100 font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 focus:border-emerald-500"
                />
                <p className="text-[10px] text-slate-400">
                  {vi ? 'Chỉ cần điền IP và cổng, ví dụ ' : 'Just enter IP and port, e.g. '}
                  <code className="text-slate-300">26.96.48.95:18189</code>
                  {normalizedPreview && <> → <code className="text-emerald-300">{normalizedPreview}</code></>}
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="text-[11px] font-medium text-slate-300 block">
                  <span className="block mb-1">{vi ? 'Bộ lập kế hoạch' : 'Planner'}</span>
                  <select
                    value={planner}
                    onChange={event => setPlanner(event.target.value as 'rule' | 'llm' | 'hybrid')}
                    className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-200 text-xs"
                  >
                    <option value="rule">{vi ? 'RULE (tất định)' : 'RULE (deterministic)'}</option>
                    <option value="llm">{vi ? 'LLM (nếu đã cấu hình)' : 'LLM (if configured)'}</option>
                    <option value="hybrid">{vi ? 'HYBRID (xếp hạng tất định + LLM)' : 'HYBRID (ranked shortlist + LLM)'}</option>
                  </select>
                </label>
                <div className="grid grid-cols-3 gap-2">
                  <label className="text-[11px] font-medium text-slate-300 block">
                    <span className="block mb-1">{vi ? 'Quyết định' : 'Decisions'}</span>
                    <input type="number" min={1} max={100} value={maxDecisions} onChange={e => setMaxDecisions(Number(e.target.value))}
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-200 text-xs" />
                  </label>
                  <label className="text-[11px] font-medium text-slate-300 block">
                    <span className="block mb-1">{vi ? 'Request' : 'Requests'}</span>
                    <input type="number" min={1} max={500} value={maxRequests} onChange={e => setMaxRequests(Number(e.target.value))}
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-200 text-xs" />
                  </label>
                  <label className="text-[11px] font-medium text-slate-300 block">
                    <span className="block mb-1">{vi ? 'Trang' : 'Pages'}</span>
                    <input type="number" min={1} max={100} value={maxPages} onChange={e => setMaxPages(Number(e.target.value))}
                      className="w-full rounded border border-slate-700 bg-slate-900 px-2 py-1.5 text-slate-200 text-xs" />
                  </label>
                </div>
              </div>

              <label className="flex items-start gap-2 rounded border border-slate-700 bg-slate-900/60 p-2.5 text-slate-200 cursor-pointer">
                <input type="checkbox" className="mt-0.5" checked={activeChecks} onChange={e => setActiveChecks(e.target.checked)} />
                <span>{vi
                  ? 'Kiểm tra chủ động có giới hạn (SQLi / XSS / path traversal) bằng GET/HEAD. Mọi request vẫn đi qua Safety Gate.'
                  : 'Bounded active checks (SQLi / XSS / path traversal) using GET/HEAD. Every request still passes the Safety Gate.'}</span>
              </label>

              <label className="flex items-start gap-2 rounded border border-slate-700 bg-slate-900/60 p-2.5 text-slate-200 cursor-pointer">
                <input type="checkbox" className="mt-0.5" checked={juiceSeed} onChange={e => setJuiceSeed(e.target.checked)} />
                <span>{vi
                  ? 'OWASP Juice Shop: nạp sẵn bề mặt API công khai (/rest, /api) để agent có ngữ cảnh kiểm tra.'
                  : 'OWASP Juice Shop: preload the documented public API surface (/rest, /api) so the agent has test context.'}</span>
              </label>

              <label className={`flex items-start gap-2 rounded border border-slate-700 bg-slate-900/60 p-2.5 text-slate-200 ${activeChecks && juiceSeed ? 'cursor-pointer' : 'opacity-60 cursor-not-allowed'}`}>
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={secondaryIdentity && activeChecks && juiceSeed}
                  disabled={!activeChecks || !juiceSeed}
                  onChange={e => setSecondaryIdentity(e.target.checked)}
                />
                <span>{vi
                  ? 'Kiểm tra IDOR: đăng ký + đăng nhập 1 tài khoản phụ dùng một lần trên Juice Shop để thử đọc basket của người khác. Cần bật kiểm tra chủ động và seed Juice.'
                  : 'IDOR check: register + sign in one disposable secondary Juice Shop account to try reading another user\'s basket. Requires active checks and Juice seed.'}</span>
              </label>

              <label className={`flex items-start gap-2 rounded border border-amber-800/70 bg-amber-950/20 p-2.5 text-amber-100 ${activeChecks ? 'cursor-pointer' : 'opacity-60 cursor-not-allowed'}`}>
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={impactProbe && activeChecks}
                  disabled={!activeChecks}
                  onChange={e => setImpactProbe(e.target.checked)}
                />
                <span>{vi
                  ? 'Bật Probe payload tự do (ACTION-PROBE-001): cho phép payload ≤512 byte trong envelope (kèm control đối chứng qua Safety Gate). Mặc định tắt.'
                  : 'Enable bounded free-form Probe (ACTION-PROBE-001): allows ≤512-byte enveloped payloads with benign controls via the Safety Gate. Off by default.'}</span>
              </label>

              <label className="flex items-start gap-2 rounded border border-emerald-800 bg-emerald-950/30 p-2.5 text-emerald-200 cursor-pointer">
                <input type="checkbox" className="mt-0.5" checked={authorized} onChange={e => setAuthorized(e.target.checked)} />
                <span>{vi
                  ? 'Tôi có quyền kiểm thử target này (lab của tôi hoặc được cấp phép).'
                  : 'I am authorized to test this target (my own lab or explicitly permitted).'}</span>
              </label>

              {error && (
                <div role="alert" className="flex items-start gap-2 rounded border border-rose-900/70 bg-rose-950/40 p-2.5 text-rose-300">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span className="break-words">{error}</span>
                </div>
              )}

              {started?.run_id && (
                <div role="status" className="flex items-start gap-2 rounded border border-emerald-800/70 bg-emerald-950/40 p-2.5 text-emerald-200">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{vi ? 'Đã bắt đầu phiên ' : 'Run started: '}<code className="font-mono">{started.run_id}</code>{vi ? '. Đang mở bảng điều khiển…' : '. Opening the control center…'}</span>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-1">
                <span className="flex items-center gap-1.5 text-[10px] text-slate-400">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                  {vi ? 'Gate, ngân sách, audit và kill switch vẫn bật.' : 'Gate, budget, audit and kill switch stay on.'}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setIsOpen(false)}
                    disabled={submitting}
                    className="px-3 py-1.5 rounded text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 disabled:opacity-50"
                  >
                    {vi ? 'Hủy' : 'Cancel'}
                  </button>
                  <button
                    type="submit"
                    disabled={submitting || Boolean(started?.run_id)}
                    className="px-4 py-1.5 rounded text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white disabled:opacity-50 flex items-center gap-1.5"
                  >
                    <Play className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{submitting ? (vi ? 'Đang khởi chạy…' : 'Starting…') : (vi ? 'Chạy Live' : 'Run Live')}</span>
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
};
