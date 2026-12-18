import React, { useState, useRef } from 'react';
import { X, Server, CheckCircle, AlertTriangle, RefreshCw, LogOut, ShieldAlert } from 'lucide-react';
import { getApiConfig, setApiConfig, clearCredentials, resetApiConfig, api } from '../../api/client';
import { useModalFocusTrap } from '../../utils/useModalFocusTrap';

export function SettingsModal({ isOpen, onClose, onConfigSaved }) {
  const current = getApiConfig();
  const [baseUrl, setBaseUrl] = useState(current.baseUrl);
  const [token, setToken] = useState(current.token);
  const [adminToken, setAdminToken] = useState(current.adminToken || '');
  const [analystName, setAnalystName] = useState(current.analystName || 'SOC Analyst');
  const [persistInSession, setPersistInSession] = useState(Boolean(current.persistInSession));
  const [testStatus, setTestStatus] = useState(null); // 'testing' | 'success' | 'error'
  const [testMessage, setTestMessage] = useState('');
  const dialogRef = useRef(null);
  const closeBtnRef = useRef(null);

  useModalFocusTrap({
    isOpen,
    onClose,
    dialogRef,
    initialFocusRef: closeBtnRef,
  });

  if (!isOpen) return null;

  const handleTest = async () => {
    if (!token.trim()) {
      setTestStatus('error');
      setTestMessage('Enter an Operator Bearer token before testing connectivity.');
      return;
    }
    setTestStatus('testing');
    setTestMessage('Pinging SOC backend...');
    try {
      const res = await api.testConnection({ baseUrl, tokenOverride: token });
      setTestStatus('success');
      setTestMessage(`Connected successfully. Observed ${Array.isArray(res) ? res.length : 0} incident(s) in current window.`);
    } catch (err) {
      setTestStatus('error');
      setTestMessage(err.message || 'Connection failed.');
    }
  };

  const handleSave = (e) => {
    if (e && e.preventDefault) e.preventDefault();
    setApiConfig(baseUrl, token, { adminToken, analystName, persistInSession });
    if (onConfigSaved) onConfigSaved();
    onClose();
  };

  const handleLogout = () => {
    clearCredentials();
    setToken('');
    setAdminToken('');
    setPersistInSession(false);
    setTestStatus(null);
    setTestMessage('Credentials cleared from memory and browser session.');
    if (onConfigSaved) onConfigSaved();
  };

  const handleReset = () => {
    resetApiConfig();
    const defaults = getApiConfig();
    setBaseUrl(defaults.baseUrl);
    setToken('');
    setAdminToken('');
    setPersistInSession(false);
    setAnalystName(defaults.analystName || 'SOC Analyst');
    setTestStatus(null);
    setTestMessage('');
    if (onConfigSaved) onConfigSaved();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="settings-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="relative w-full max-w-md rounded-xl bg-soc-surface border border-soc-border shadow-2xl p-6 max-h-[90vh] overflow-y-auto focus:outline-none"
      >
        <div className="flex items-center justify-between pb-4 border-b border-soc-border">
          <div className="flex items-center gap-2">
            <Server className="w-5 h-5 text-cyan-500" />
            <h3 id="settings-modal-title" className="text-base font-semibold text-soc-textMain">SOC Backend &amp; Auth Settings</h3>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="Close SOC configuration"
            className="p-1.5 rounded text-soc-textMuted hover:text-soc-textMain hover:bg-soc-panel transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSave} className="mt-4 space-y-4">
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-soc-textSecondary flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold text-soc-textMain">SHARED_TOKEN_PRINCIPAL Notice:</span>{' '}
              Operator and Admin Bearer tokens authenticate a shared credential principal; the analyst label below is self-asserted and does not prove independent human reviewer identity.
            </div>
          </div>

          <div>
            <label htmlFor="soc-api-base-url" className="block text-xs font-medium text-soc-textSecondary mb-1">
              API Base URL
            </label>
            <input
              id="soc-api-base-url"
              name="baseUrl"
              type="text"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="http://localhost:8000"
              className="w-full px-3 py-2 text-sm bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            />
            <p className="mt-1 text-xs text-soc-textMuted">Address of the FastAPI central SOC server.</p>
          </div>

          <div>
            <label htmlFor="soc-api-bearer-token" className="block text-xs font-medium text-soc-textSecondary mb-1">
              Operator Bearer Token
            </label>
            <input
              id="soc-api-bearer-token"
              name="token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Enter operator Bearer token"
              className="w-full px-3 py-2 text-sm bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            />
            <p className="mt-1 text-xs text-soc-textMuted">Held in memory by default. Never stored in localStorage.</p>
          </div>

          <div>
            <label htmlFor="soc-admin-bearer-token" className="block text-xs font-medium text-soc-textSecondary mb-1">
              Admin Bearer Token (Optional — Epoch / ML Admin)
            </label>
            <input
              id="soc-admin-bearer-token"
              name="adminToken"
              type="password"
              autoComplete="off"
              value={adminToken}
              onChange={(e) => setAdminToken(e.target.value)}
              placeholder="Separate admin Bearer token"
              className="w-full px-3 py-2 text-sm bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            />
            <p className="mt-1 text-xs text-soc-textMuted">Strictly isolated from operator token; never substituted automatically.</p>
          </div>

          <label className="flex items-start gap-2.5 p-2.5 rounded-lg bg-soc-panel/60 border border-soc-border cursor-pointer text-xs">
            <input
              type="checkbox"
              checked={persistInSession}
              onChange={(e) => setPersistInSession(e.target.checked)}
              className="mt-0.5 rounded border-soc-border text-cyan-600 focus:ring-cyan-500"
            />
            <span className="text-soc-textSecondary">
              Keep credentials in <span className="font-mono text-soc-textMain">sessionStorage</span> across tab reloads (cleared on logout/tab close; carries browser-tab XSS exposure).
            </span>
          </label>

          <div>
            <label htmlFor="soc-analyst-name" className="block text-xs font-medium text-soc-textSecondary mb-1">
              Analyst Attribution Label (Advisory)
            </label>
            <input
              id="soc-analyst-name"
              name="analystName"
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              placeholder="SOC Analyst"
              className="w-full px-3 py-2 text-sm bg-soc-panel border border-soc-border rounded-lg text-soc-textMain font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            />
          </div>

          {testStatus && (
            <div className={`p-3 rounded-lg border text-xs font-mono flex items-start gap-2 ${
              testStatus === 'success'
                ? 'bg-emerald-950/40 border-emerald-700/60 text-emerald-300'
                : testStatus === 'error'
                ? 'bg-rose-950/40 border-rose-700/60 text-rose-300'
                : 'bg-cyan-950/40 border-cyan-700/60 text-cyan-300'
            }`}>
              {testStatus === 'success' ? <CheckCircle className="w-4 h-4 shrink-0 text-emerald-400 mt-0.5" /> :
               testStatus === 'error' ? <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" /> :
               <RefreshCw className="w-4 h-4 shrink-0 animate-spin motion-reduce:animate-none text-cyan-400 mt-0.5" />}
              <span className="break-all">{testMessage}</span>
            </div>
          )}

          <div className="pt-4 border-t border-soc-border flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex items-center gap-1 text-xs text-rose-400 hover:text-rose-300 transition-colors rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Clear Tokens</span>
              </button>
              <button
                type="button"
                onClick={handleReset}
                className="text-xs text-soc-textMuted hover:text-soc-textMain transition-colors underline underline-offset-2 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                Reset
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTest}
                disabled={testStatus === 'testing'}
                className="px-3 py-1.5 rounded-lg bg-soc-panel hover:bg-soc-border text-xs font-medium text-soc-textMain border border-soc-border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              >
                Test Link
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              >
                Save &amp; Apply
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
