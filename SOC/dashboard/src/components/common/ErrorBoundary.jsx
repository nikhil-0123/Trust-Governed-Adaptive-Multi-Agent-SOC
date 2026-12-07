import React from 'react';
import { AlertTriangle, RefreshCw, LayoutDashboard } from 'lucide-react';

export class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = {
      hasError: false,
      error: null,
      lastResetValue: props.resetValue ?? null,
    };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      error: error instanceof Error ? error : new Error(String(error || 'Unexpected rendering failure')),
    };
  }

  static getDerivedStateFromProps(props, state) {
    const incomingReset = props.resetValue ?? null;
    if (incomingReset !== state.lastResetValue) {
      if (state.hasError) {
        return {
          hasError: false,
          error: null,
          lastResetValue: incomingReset,
        };
      }
      return { lastResetValue: incomingReset };
    }
    return null;
  }

  componentDidCatch(error, errorInfo) {
    if (typeof this.props.onError === 'function') {
      this.props.onError(error, errorInfo);
    }
  }

  handleReset = () => {
    this.setState({ hasError: false, error: null });
    if (typeof this.props.onRetry === 'function') {
      this.props.onRetry();
    }
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const scopeLabel = this.props.scopeName || 'Console View';
    const message = this.state.error?.message || 'An unexpected rendering error occurred.';

    return (
      <div
        role="alert"
        className="rounded-xl border border-rose-800/60 bg-rose-950/20 p-6 my-4 space-y-4"
      >
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-lg bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400 shrink-0">
            <AlertTriangle className="w-5 h-5" />
          </div>
          <div className="min-w-0 space-y-1">
            <h2 className="text-base font-semibold text-rose-200">
              {scopeLabel} Rendering Error
            </h2>
            <p className="text-xs text-slate-300 leading-relaxed">
              This view encountered a runtime or payload formatting fault. Other console tabs, backend settings, and navigation remain operational.
            </p>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950/70 border border-rose-900/50 text-xs font-mono text-rose-200 break-words">
          {message}
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={this.handleReset}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-soc-panel hover:bg-slate-700 text-xs font-medium text-white border border-slate-600 transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry View</span>
          </button>
          {typeof this.props.onReturnOverview === 'function' && (
            <button
              type="button"
              onClick={() => {
                this.setState({ hasError: false, error: null });
                this.props.onReturnOverview();
              }}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <LayoutDashboard className="w-3.5 h-3.5" />
              <span>Return to SOC Overview</span>
            </button>
          )}
        </div>
      </div>
    );
  }
}
