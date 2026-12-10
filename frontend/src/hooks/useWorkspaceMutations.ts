import { useMutation, useQueryClient } from '@tanstack/react-query';
import { workspaceApi } from '../lib/api';
import type { ToastType } from '../components/ui';
import { getErrorMessage } from '../lib/errors';

type ShowToast = (toast: { type: ToastType; message: string }) => void;

/**
 * Encapsulates all workspace-related mutations to reduce boilerplate in the
 * Workspaces page component.
 */
export function useWorkspaceMutations(
  selectedWorkspace: string | null,
  showToast: ShowToast,
  callbacks?: {
    onCreateSuccess?: () => void;
    onDeleteSuccess?: (id: string) => void;
    onUpdateSuccess?: () => void;
  },
) {
  const queryClient = useQueryClient();

  /* Targets and scans change each other (linking a scan adds its target; removing a target drops its scans), so every
   * such change refreshes all of them, and the counts in the list of workspaces. */
  const refreshContents = () => {
    for (const key of ['workspace', 'workspace-targets', 'workspace-summary', 'workspace-scans']) {
      queryClient.invalidateQueries({ queryKey: [key, selectedWorkspace] });
    }
    queryClient.invalidateQueries({ queryKey: ['workspaces'] });
  };

  const createMutation = useMutation({
    mutationFn: (data: { name: string; description?: string }) => workspaceApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      callbacks?.onCreateSuccess?.();
      showToast({ type: 'success', message: 'Workspace created' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to create workspace' }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => workspaceApi.delete(id),
    onSuccess: (_r, id) => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      callbacks?.onDeleteSuccess?.(id);
      showToast({ type: 'success', message: 'Workspace deleted' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to delete workspace' }),
  });

  const cloneMutation = useMutation({
    mutationFn: (id: string) => workspaceApi.clone(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      showToast({ type: 'success', message: 'Workspace cloned' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to clone workspace' }),
  });

  const setActiveMutation = useMutation({
    mutationFn: (id: string) => workspaceApi.setActive(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      showToast({ type: 'success', message: 'Workspace set as active' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to set active workspace' }),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: { name?: string; description?: string } }) =>
      workspaceApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['workspaces'] });
      queryClient.invalidateQueries({ queryKey: ['workspace', selectedWorkspace] });
      callbacks?.onUpdateSuccess?.();
      showToast({ type: 'success', message: 'Workspace updated' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to update workspace' }),
  });

  const addTargetMutation = useMutation({
    mutationFn: (data: { target: string; target_type: string }) =>
      workspaceApi.addTarget(selectedWorkspace!, data),
    onSuccess: () => {
      refreshContents();
      showToast({ type: 'success', message: 'Target added' });
    },
    onError: (e) => showToast({ type: 'error', message: getErrorMessage(e, 'Failed to add target. Check the target value and type.') }),
  });

  const deleteTargetMutation = useMutation({
    mutationFn: (targetId: string) =>
      workspaceApi.deleteTarget(selectedWorkspace!, targetId),
    onSuccess: () => {
      refreshContents();
      showToast({ type: 'success', message: 'Target removed' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to remove target' }),
  });

  const linkScanMutation = useMutation({
    mutationFn: (scanId: string) =>
      workspaceApi.linkScan(selectedWorkspace!, scanId),
    onSuccess: () => {
      refreshContents();
      showToast({ type: 'success', message: 'Scan linked to workspace' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to link scan' }),
  });

  const unlinkScanMutation = useMutation({
    mutationFn: (scanId: string) =>
      workspaceApi.unlinkScan(selectedWorkspace!, scanId),
    onSuccess: () => {
      refreshContents();
      showToast({ type: 'success', message: 'Scan unlinked from workspace' });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to unlink scan' }),
  });

  const runCorrelationsMutation = useMutation({
    mutationFn: () => workspaceApi.runCorrelations(selectedWorkspace!),
    onSuccess: (r) => {
      queryClient.invalidateQueries({ queryKey: ['workspace-summary', selectedWorkspace] });
      showToast({ type: 'success', message: `Cross-scan correlations updated: ${r.results} finding(s) across ${r.scans} scan(s)` });
    },
    onError: () => showToast({ type: 'error', message: 'Failed to run cross-scan correlations' }),
  });

  return {
    refreshContents,
    createMutation,
    deleteMutation,
    cloneMutation,
    setActiveMutation,
    updateMutation,
    addTargetMutation,
    deleteTargetMutation,
    linkScanMutation,
    unlinkScanMutation,
    runCorrelationsMutation,
  };
}
