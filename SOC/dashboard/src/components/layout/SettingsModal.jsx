import React, { useState, useRef } from 'react';
import { X, Server, CheckCircle, AlertTriangle, RefreshCw } from 'lucide-react';
import { getApiConfig, setApiConfig, resetApiConfig, api } from '../../api/client';
import { useModalFocusTrap } from '../../utils/useModalFocusTrap';

export function SettingsModal({ isOpen, onClose, onConfigSaved }) {
  const current = getApiConfig();
  const [baseUrl, setBaseUrl] = useState(current.baseUrl);
  const [token, setToken] = useState(current.token);
  const [adminToken, setAdminToken] = useState(current.adminToken || '');
  const [analystName, setAnalystName] = useState(current.analystName || 'SOC Analyst');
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
    setTestStatus('testing');
    setTestMessage('Pinging SOC backend...');
    try {
      const res = await api.testConnection({ baseUrl, tokenOverride: token });
      setTestStatus('success');
      setTestMessage(`Connected successfully! Found ${Array.isArray(res) ? res.length : 0} incidents in database.`);
    } catch (err) {
      setTestStatus('error');
      setTestMessage(err.message || 'Connection failed.');
    }
  };

  const handleSave = (e) => {
    if (e && e.preventDefault) e.preventDefault();
    setApiConfig(baseUrl, token, { adminToken, analystName });
    if (onConfigSaved) onConfigSaved();
    onClose();
  };

  const handleReset = () => {
    resetApiConfig();
    const defaults = getApiConfig();
    setBaseUrl(defaults.baseUrl);
    setToken(defaults.token);
    setAdminToken(defaults.adminToken || '');
    setAnalystName(defaults.analystName || 'SOC Analyst');
    setTestStatus(null);
    setTestMessage('');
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
        className="relative w-full max-w-md rounded-xl bg-soc-surface border border-slate-700 shadow-2xl p-6 max-h-[90vh] overflow-y-auto focus:outline-none"
      >
        <div className="flex items-center justify-between pb-4 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <Server className="w-5 h-5 text-cyan-400" />
            <h3 id="settings-modal-title" className="text-base font-semibold text-white">SOC Backend Configuration</h3>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="Close SOC configuration"
            className="p-1.5 rounded text-slate-400 hover:text-white hover:bg-slate-800 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSave} className="mt-5 space-y-4">
          <div>
            <label htmlFor="soc-api-base-url" className="block text-xs font-medium text-slate-300 mb-1">
              API Base URL
            </label>
            <div className="relative">
              <input
                id="soc-api-base-url"
                name="baseUrl"
                type="text"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="http://localhost:8000"
                className="w-full px-3 py-2 text-sm bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">Address of the FastAPI central SOC server.</p>
          </div>

          <div>
            <label htmlFor="soc-api-bearer-token" className="block text-xs font-medium text-slate-300 mb-1">
              Bearer Authentication Token
            </label>
            <div className="relative">
              <input
                id="soc-api-bearer-token"
                name="token"
                type="password"
                autoComplete="off"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder="dev-token-123"
                className="w-full px-3 py-2 text-sm bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">Backend API secret token for Authorization header.</p>
          </div>

          <div>
            <label htmlFor="soc-admin-bearer-token" className="block text-xs font-medium text-slate-300 mb-1">
              Admin Token (Optional — Epoch Resolution)
            </label>
            <div className="relative">
              <input
                id="soc-admin-bearer-token"
                name="adminToken"
                type="password"
                autoComplete="off"
                value={adminToken}
                onChange={(e) => setAdminToken(e.target.value)}
                placeholder="Session-only admin token"
                className="w-full px-3 py-2 text-sm bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">Stored in session memory only for admin epoch-gap resolution.</p>
          </div>

          <div>
            <label htmlFor="soc-analyst-name" className="block text-xs font-medium text-slate-300 mb-1">
              Analyst Attribution Name
            </label>
            <div className="relative">
              <input
                id="soc-analyst-name"
                name="analystName"
                type="text"
                value={analystName}
                onChange={(e) => setAnalystName(e.target.value)}
                placeholder="SOC Analyst"
                className="w-full px-3 py-2 text-sm bg-slate-900 border border-slate-700 rounded-lg text-white font-mono focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">Recorded on governance approval and rejection audit logs.</p>
          </div>

          {/* Test connection output */}
          {testStatus && (
            <div className={`p-3 rounded-lg border text-xs font-mono flex items-start gap-2 ${
              testStatus === 'success'
                ? 'bg-emerald-950/40 border-emerald-800 text-emerald-300'
                : testStatus === 'error'
                ? 'bg-rose-950/40 border-rose-800 text-rose-300'
                : 'bg-cyan-950/40 border-cyan-800 text-cyan-300'
            }`}>
              {testStatus === 'success' ? <CheckCircle className="w-4 h-4 shrink-0 text-emerald-400 mt-0.5" /> :
               testStatus === 'error' ? <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" /> :
               <RefreshCw className="w-4 h-4 shrink-0 animate-spin motion-reduce:animate-none text-cyan-400 mt-0.5" />}
              <span className="break-all">{testMessage}</span>
            </div>
          )}

          <div className="pt-4 border-t border-slate-800 flex items-center justify-between">
            <button
              type="button"
              onClick={handleReset}
              className="text-xs text-slate-400 hover:text-slate-200 transition-colors underline underline-offset-2 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              Reset Defaults
            </button>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTest}
                disabled={testStatus === 'testing'}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-600 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              >
                Test Link
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 active:scale-[0.98]"
              >
                Save & Apply
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
