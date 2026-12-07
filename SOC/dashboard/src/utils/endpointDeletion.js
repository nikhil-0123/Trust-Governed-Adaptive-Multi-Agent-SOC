// Pure bulk endpoint deletion orchestrator with exact outcome accounting.

export async function executeBulkEndpointDeletion(targets, deleteFn, options = {}) {
  const list = Array.isArray(targets) ? targets : [];
  const inactiveOnly = Boolean(options.inactiveOnly);

  const succeeded = [];
  const failed = [];
  const skipped = [];
  const unattempted = [];

  for (let i = 0; i < list.length; i += 1) {
    const ep = list[i];
    const agentId = ep?.agent_id;
    const hostname = ep?.hostname || 'unknown-host';

    if (!agentId) {
      skipped.push({
        agent_id: 'unknown',
        hostname,
        reason: 'Missing agent_id',
      });
      continue;
    }

    if (ep?.isRegistered === false) {
      skipped.push({
        agent_id: agentId,
        hostname,
        reason: 'Evidence-inferred record is not registered in endpoint registry',
      });
      continue;
    }

    if (inactiveOnly && String(ep?.status || '').toUpperCase() === 'ONLINE') {
      skipped.push({
        agent_id: agentId,
        hostname,
        reason: 'Endpoint became ONLINE before deletion',
      });
      continue;
    }

    try {
      await deleteFn(agentId);
      succeeded.push({ agent_id: agentId, hostname });
    } catch (err) {
      const status = err?.status ?? null;
      const reason = err?.message || 'Deletion failed';
      failed.push({ agent_id: agentId, hostname, status, reason });

      // Stop remaining deletions immediately on auth failures so remaining targets stay unattempted
      if (status === 401 || status === 403) {
        for (let j = i + 1; j < list.length; j += 1) {
          const rem = list[j];
          unattempted.push({
            agent_id: rem?.agent_id || 'unknown',
            hostname: rem?.hostname || 'unknown-host',
            reason: `Aborted after HTTP ${status}`,
          });
        }
        break;
      }
    }
  }

  return {
    total: list.length,
    succeeded,
    failed,
    skipped,
    unattempted,
    allSucceeded:
      list.length > 0 &&
      failed.length === 0 &&
      unattempted.length === 0 &&
      skipped.length === 0,
  };
}

export function formatBulkDeletionSummary(result, mode = 'single') {
  if (!result || result.total === 0) {
    return {
      type: 'info',
      message: 'No endpoint targets were processed.',
    };
  }

  const sCount = result.succeeded.length;
  const fCount = result.failed.length;
  const skCount = result.skipped.length;
  const uCount = result.unattempted.length;

  if (fCount === 0 && uCount === 0 && skCount === 0) {
    return {
      type: 'success',
      message:
        mode === 'prune'
          ? `Successfully pruned ${sCount} inactive endpoint(s) and associated command history.`
          : `Endpoint ${result.succeeded[0]?.agent_id} and associated command history removed from registry.`,
    };
  }

  const failDetails = result.failed
    .slice(0, 3)
    .map((f) => `${f.agent_id} (${f.reason})`)
    .join('; ');
  const summaryCounts = `${sCount} deleted, ${fCount} failed, ${skCount} skipped, ${uCount} unattempted`;

  return {
    type: sCount > 0 ? 'warning' : 'error',
    message:
      sCount > 0
        ? `Partial endpoint deletion (${summaryCounts}). Failed: ${failDetails || 'see audit status'}`
        : `Endpoint deletion failed (${summaryCounts}). ${failDetails || ''}`.trim(),
  };
}
