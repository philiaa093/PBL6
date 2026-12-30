import { useEffect, useState } from 'react';
import type { ReplayFrame } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';

export function ReplayScrubberBar({ frames, iteration, onChange }: { frames: ReplayFrame[]; iteration: number | null; onChange: (iteration: number | null) => void }) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [playing, setPlaying] = useState(false);
  const frame = frames.find(frame => frame.iteration === iteration);
  const index = frame ? frames.indexOf(frame) : frames.length - 1;
  useEffect(() => {
    if (!playing) return;
    const timer = setTimeout(() => {
      if (index >= frames.length - 1) setPlaying(false);
      else onChange(frames[index + 1].iteration);
    }, 1000);
    return () => clearTimeout(timer);
  }, [playing, index, frames, onChange]);
  if (frames.length < 2 && !frames.some(frame => frame.state_fingerprint)) return null;
  return <section data-testid="replay-scrubber" aria-label={vi ? 'Phát lại bản ghi theo vòng' : 'Recorded iteration replay'} className="rounded-lg border border-slate-700 bg-slate-900/50 p-3.5 space-y-2.5 text-xs">
    <div className="flex flex-wrap gap-2.5 items-center">
      <strong className="text-slate-100 mr-1">{vi ? 'Phát lại bản ghi' : 'Recorded replay'}</strong>
      <button
        type="button"
        onClick={() => { if (!playing && index === frames.length - 1) onChange(frames[0].iteration); setPlaying(!playing); }}
        className="px-2.5 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium transition-colors"
      >
        {playing ? (vi ? 'Tạm dừng' : 'Pause') : (vi ? 'Phát' : 'Play')}
      </button>
      {iteration !== null && (
        <button
          type="button"
          onClick={() => { setPlaying(false); onChange(null); }}
          className="px-2.5 py-1 rounded border border-slate-700 bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium transition-colors"
        >
          {vi ? 'Thoát phát lại' : 'Exit replay'}
        </button>
      )}
      <span className="tabular-nums text-slate-400 ml-auto">{vi ? 'Vòng' : 'Iteration'} {frames[index]?.iteration} · {frame ? frame.visible_finding_ids.length : frames[index]?.visible_finding_ids.length} {vi ? 'phát hiện' : 'findings'}</span>
    </div>
    <input type="range" className="w-full cursor-pointer" aria-label={vi ? 'Vòng phát lại' : 'Replay iteration'} min={0} max={Math.max(0, frames.length - 1)} step={1} value={index} onChange={event => onChange(frames[Number(event.target.value)].iteration)} />
    {frames[index]?.state_fingerprint && <div className="font-mono break-all text-slate-400 bg-slate-900/60 px-2.5 py-1.5 rounded border border-slate-800">{frames[index].state_fingerprint}</div>}
  </section>;
}
