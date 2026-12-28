import React, { useState } from 'react';
import { Bookmark, Globe, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import { vfsWriteFile } from '../os/engine';
import { OsSystemState } from '../os/types';

interface BrowserAppProps {
  variant: 'chrome' | 'firefox';
  osState: OsSystemState;
  setOsState: React.Dispatch<React.SetStateAction<OsSystemState>>;
}

const PAGES = [
  'abanto://mesh.local/v8',
  'abanto://system/drivers',
  'abanto://users/appdata/chrome/',
  'abanto://docs/architecture',
];

export const BrowserApp: React.FC<BrowserAppProps> = ({ variant, osState, setOsState }) => {
  const [url, setUrl] = useState('abanto://mesh.local/v8');
  const [inputUrl, setInputUrl] = useState(variant === 'firefox' ? '' : 'abanto://mesh.local/v8');
  const [status, setStatus] = useState(
    variant === 'firefox'
      ? 'firefox.aep [Madify/Ember Zero-Heap] · 4 MB RAM · DoT Ready'
      : `Zero-HW Sandbox (${variant}.aep) · TLS 1.3 ChaCha20`,
  );
  const [ffHome, setFfHome] = useState(variant === 'firefox');
  const [emberMode, setEmberMode] = useState(false);
  const [wallpaperIdx, setWallpaperIdx] = useState(0);

  const appName = variant;
  const bookmarkUri = `abanto://users/appdata/${appName}/bookmarks.dat`;
  const bookmarkNode = osState.vfs[bookmarkUri];

  const navigate = (target: string) => {
    const clean = target.trim() || 'abanto://mesh.local/v8';
    setUrl(clean);
    setInputUrl(clean);
    setFfHome(false);
    setStatus(`Loaded ${clean} (200 OK via netstack.adm)`);
  };

  const saveBookmark = () => {
    const existing = bookmarkNode?.content ?? '';
    const updated = existing.includes(url) ? existing : `${existing}${url} | Saved Page\n`;
    const res = vfsWriteFile(osState, bookmarkUri, updated);
    if (res.ok) {
      setOsState(res.state);
      setStatus(`Bookmark saved to ${bookmarkUri}`);
    }
  };

  if (variant === 'firefox') {
    const wallpapers = [
      'from-[#120b18] via-[#2b131e] to-[#5c1d18]',
      'from-[#071529] via-[#0c2748] to-[#083344]',
      'from-[#141020] via-[#2e1065] to-[#0f172a]',
    ];
    const wpClass = wallpapers[wallpaperIdx % wallpapers.length];
    return (
      <div className="flex h-full flex-col text-xs text-slate-100 select-none">
        {/* Top Flame Tab Bar */}
        <div className="flex items-center gap-1.5 border-b border-orange-400/20 bg-[#0b0f19] px-2 py-1.5">
          <button
            type="button"
            onClick={() => setFfHome(true)}
            className={`flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors ${
              emberMode
                ? 'border-orange-400/70 bg-orange-500/25 text-orange-200'
                : 'border-orange-400/40 bg-[#162033] text-orange-300'
            }`}
          >
            <span>🔥</span>
            <span>{emberMode ? 'Ember tab' : 'New tab'}</span>
            <span className="text-slate-400">×</span>
          </button>
          <button
            type="button"
            onClick={() => setFfHome(true)}
            className="rounded border border-white/10 bg-white/5 px-2 py-0.5 text-slate-300 hover:bg-white/15"
          >
            +
          </button>
          <div className="ml-auto flex items-center gap-1.5">
            <span className="rounded-full border border-sky-400/40 bg-sky-500/15 px-2 py-0.5 font-mono text-[10px] text-sky-300">
              💧 4 MB
            </span>
          </div>
        </div>

        {/* Omnibox + Bookmark Bar */}
        <div className="flex items-center gap-2 border-b border-white/10 bg-[#111827] px-3 py-1.5">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              navigate(inputUrl);
            }}
            className="flex flex-1 items-center gap-2 rounded-full border border-orange-400/35 bg-[#0b0f19] px-3 py-1"
          >
            <Lock className="h-3 w-3 text-emerald-400 shrink-0" />
            <input
              type="text"
              value={inputUrl}
              placeholder="Search the web or type an address"
              onChange={(e) => setInputUrl(e.target.value)}
              className="w-full bg-transparent font-mono text-[11px] text-slate-100 placeholder:text-slate-400 outline-none"
            />
          </form>
          <button
            type="button"
            onClick={() => navigate(url)}
            title="Reload"
            className="rounded border border-white/15 bg-white/10 p-1 hover:bg-orange-400/25"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={saveBookmark}
            className="flex items-center gap-1 rounded border border-amber-300/30 bg-amber-500/20 px-2 py-1 text-amber-200 hover:bg-amber-500/30"
          >
            <Bookmark className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 border-b border-white/10 bg-[#0d1322] px-3 py-1">
          <button
            type="button"
            onClick={() => setFfHome(true)}
            className="rounded px-2 py-0.5 font-mono text-[10px] text-orange-300 hover:bg-white/10"
          >
            abanto://home
          </button>
          {PAGES.map((p) => (
            <button
              key={p}
              type="button"
              onClick={() => navigate(p)}
              className="rounded px-2 py-0.5 font-mono text-[10px] text-sky-300/80 hover:bg-white/10"
            >
              {p}
            </button>
          ))}
        </div>

        {/* Volcano Crater New Tab Page / Viewport */}
        {ffHome ? (
          <div className={`relative flex flex-1 flex-col items-center justify-center bg-gradient-to-b ${wpClass} p-6`}>
            {/* Stylized Volcano Glow */}
            <div className="pointer-events-none absolute inset-x-0 bottom-0 h-32 bg-gradient-to-t from-orange-600/35 via-rose-900/20 to-transparent" />
            <div className="relative z-10 flex w-full max-w-md flex-col items-center gap-3 text-center">
              <div className="font-mono text-5xl font-bold tracking-tight text-white drop-shadow">
                12:00
              </div>
              <div className="text-[11px] font-medium tracking-wide text-orange-300">
                {emberMode ? 'Ember Private Tab — Volatile Zero-Wipe Active' : 'Good Day — Ember Living Crater'}
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  navigate(inputUrl);
                }}
                className="mt-2 flex w-full items-center gap-2 rounded-full border border-orange-400/50 bg-[#162033]/90 px-4 py-2 shadow-lg"
              >
                <Globe className="h-3.5 w-3.5 text-orange-300 shrink-0" />
                <input
                  type="text"
                  value={inputUrl}
                  placeholder="Search the web or type an address"
                  onChange={(e) => setInputUrl(e.target.value)}
                  className="w-full bg-transparent text-xs text-slate-100 placeholder:text-slate-400 outline-none"
                />
              </form>
            </div>

            {/* Bottom Ember tab & Wallpaper controls */}
            <div className="absolute inset-x-4 bottom-3 flex items-center justify-between">
              <button
                type="button"
                onClick={() => {
                  setEmberMode((v) => !v);
                  setStatus(!emberMode ? 'Ember private tab enabled (zero-fill on close)' : 'Returned to standard crater tab');
                }}
                className="rounded-md border border-orange-400/50 bg-[#1e293b]/90 px-3 py-1 text-[11px] font-semibold text-orange-300 hover:bg-orange-500/25"
              >
                🔥 Ember tab
              </button>
              <button
                type="button"
                onClick={() => setWallpaperIdx((i) => i + 1)}
                className="rounded-md border border-sky-400/50 bg-[#1e293b]/90 px-3 py-1 text-[11px] font-semibold text-sky-300 hover:bg-sky-500/25"
              >
                Wallpaper
              </button>
            </div>
          </div>
        ) : (
          <div className="flex-1 overflow-y-auto bg-[#0b0f19] p-5">
            <div className="mx-auto max-w-2xl rounded-xl border border-orange-400/30 bg-[#162033]/80 p-4 space-y-2">
              <div className="font-mono text-sm font-bold text-orange-300">{url}</div>
              <p className="text-slate-300">
                Rendered inside <span className="font-mono text-sky-300">firefox.aep</span> (Madify/Ember DOM Layout + JS Engine, TLS 1.3).
              </p>
              <button
                type="button"
                onClick={() => setFfHome(true)}
                className="mt-2 rounded border border-orange-400/40 bg-orange-500/20 px-3 py-1 text-[11px] text-orange-200 hover:bg-orange-500/30"
              >
                Back to Crater Home
              </button>
            </div>
          </div>
        )}

        <div className="border-t border-white/10 bg-[#05080f] px-3 py-1 font-mono text-[10px] text-slate-400">
          {status}
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col text-xs text-slate-200">
      {/* Address Bar */}
      <div className="flex items-center gap-2 border-b border-sky-300/20 bg-[#0b2040] px-3 py-2">
        <span
          className={`rounded px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
            variant === 'chrome'
              ? 'bg-blue-500/25 text-blue-200 border border-blue-400/40'
              : 'bg-orange-500/25 text-orange-200 border border-orange-400/40'
          }`}
        >
          {variant}.aep
        </span>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            navigate(inputUrl);
          }}
          className="flex flex-1 items-center gap-2 rounded-full border border-sky-300/30 bg-[#061326] px-3 py-1"
        >
          <Lock className="h-3 w-3 text-emerald-400 shrink-0" />
          <input
            type="text"
            value={inputUrl}
            onChange={(e) => setInputUrl(e.target.value)}
            className="w-full bg-transparent font-mono text-[11px] text-slate-100 outline-none"
          />
        </form>
        <button
          type="button"
          onClick={() => navigate(url)}
          title="Reload"
          className="rounded border border-white/15 bg-white/10 p-1.5 hover:bg-sky-400/25"
        >
          <RefreshCw className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={saveBookmark}
          title="Save bookmark to appdata"
          className="flex items-center gap-1 rounded border border-amber-300/30 bg-amber-500/20 px-2 py-1 text-amber-200 hover:bg-amber-500/30"
        >
          <Bookmark className="h-3.5 w-3.5" /> Bookmark
        </button>
      </div>

      {/* Quick Bookmarks Bar */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-white/10 bg-[#08172e] px-3 py-1">
        {PAGES.map((p) => (
          <button
            key={p}
            type="button"
            onClick={() => navigate(p)}
            className={`rounded px-2 py-0.5 font-mono text-[10px] transition-colors ${
              url === p
                ? 'bg-sky-500/30 text-white'
                : 'text-sky-300/80 hover:bg-white/10'
            }`}
          >
            {p}
          </button>
        ))}
      </div>

      {/* Rendered Viewport */}
      <div className="flex-1 overflow-y-auto bg-gradient-to-b from-[#071529] to-[#040d1b] p-5">
        {url.includes('system/drivers') ? (
          <div className="mx-auto max-w-2xl space-y-3">
            <h2 className="flex items-center gap-2 text-base font-bold text-white">
              <ShieldCheck className="h-5 w-5 text-cyan-300" /> Ring-3 Driver Registry (abanto://system/drivers)
            </h2>
            <div className="grid gap-2">
              {osState.drivers.map((d) => (
                <div
                  key={d.slot}
                  className="flex items-center justify-between rounded border border-white/10 bg-white/5 px-3 py-2 font-mono text-[11px]"
                >
                  <span className="text-white font-semibold">{d.name} (v{d.rev})</span>
                  <span className="text-emerald-300">PCI {d.pci} · IRQ {d.irq} · {d.state}</span>
                </div>
              ))}
            </div>
          </div>
        ) : url.includes('appdata') ? (
          <div className="mx-auto max-w-2xl space-y-3">
            <h2 className="text-base font-bold text-white">
              Isolated AppData Sandbox (abanto://users/appdata/{appName}/)
            </h2>
            <p className="text-slate-300">
              AEP8 apps are strictly restricted to RW access inside their own appdata directory. All other VFS trees and hardware BARs are capability-blocked by AKB8.
            </p>
            <pre className="rounded border border-sky-400/25 bg-black/40 p-3 font-mono text-[11px] text-emerald-300 whitespace-pre-wrap">
              {bookmarkNode?.content || '(No bookmarks saved yet)'}
            </pre>
          </div>
        ) : (
          <div className="mx-auto max-w-2xl space-y-4">
            <div className="flex items-center gap-3 rounded-xl border border-sky-400/30 bg-sky-500/10 p-4">
              <Globe className="h-8 w-8 text-sky-300 shrink-0" />
              <div>
                <h1 className="text-lg font-bold text-white">ABANTO-KERNEL v8.0 Mesh Portal</h1>
                <p className="text-slate-300">
                  Running inside <span className="font-mono text-cyan-300">{variant}.aep</span> (Zero-HW Sandbox: Heap + AFS + AsutraCommandRing)
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                <div className="text-[10px] uppercase text-sky-300">Active Filesystem</div>
                <div className="mt-1 font-mono text-sm font-bold text-emerald-300">
                  AFS-{osState.fsDriverVersion}
                </div>
                <div className="text-[11px] text-slate-400">0xAF240001 · Epoch #{osState.epoch}</div>
              </div>
              <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                <div className="text-[10px] uppercase text-sky-300">0xAB80 Mesh Nodes</div>
                <div className="mt-1 font-mono text-sm font-bold text-cyan-300">
                  {osState.meshPeers.length} Peers
                </div>
                <div className="text-[11px] text-slate-400">RTT 18us–64us</div>
              </div>
              <div className="rounded-lg border border-white/10 bg-white/5 p-3">
                <div className="text-[10px] uppercase text-sky-300">Isolation Mode</div>
                <div className="mt-1 font-mono text-sm font-bold text-purple-300">CR3 Zero-HW</div>
                <div className="text-[11px] text-slate-400">NO MMIO / DMA / IRQ</div>
              </div>
            </div>

            <div className="rounded-lg border border-white/10 bg-black/30 p-3">
              <div className="mb-2 font-semibold text-sky-200">Connected Mesh Peers</div>
              <div className="space-y-1.5 font-mono text-[11px]">
                {osState.meshPeers.map((p) => (
                  <div key={p.nodeId} className="flex items-center justify-between text-slate-300">
                    <span>{p.nodeId} ({p.ip})</span>
                    <span className="text-emerald-300">{p.role} · {p.rttUs}us</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Status Footer */}
      <div className="border-t border-white/10 bg-[#051020] px-3 py-1 font-mono text-[10px] text-slate-400">
        {status}
      </div>
    </div>
  );
};
