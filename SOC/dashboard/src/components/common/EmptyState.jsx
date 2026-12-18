import React from 'react';
import { Inbox } from 'lucide-react';

export function EmptyState({ title = 'No Records Found', description = 'No items available to display.', icon: Icon = Inbox }) {
  return (
    <div className="rounded-xl border border-dashed border-soc-borderLight bg-soc-card/40 p-8 text-center my-4">
      <div className="w-12 h-12 mx-auto mb-3 rounded-full bg-soc-panel border border-soc-border flex items-center justify-center text-soc-textMuted">
        <Icon className="w-6 h-6" aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-soc-textMain">{title}</h3>
      <p className="mt-1 text-xs text-soc-textMuted max-w-sm mx-auto">{description}</p>
    </div>
  );
}
