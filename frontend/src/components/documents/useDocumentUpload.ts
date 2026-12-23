import { useCallback, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { documentApi, type DocumentList, type SpiderDocument } from '../../lib/api';
import { getErrorMessage } from '../../lib/errors';

export interface Upload {
  key: number;
  name: string;
  /** 'sending' the file, 'reading' it on the server, or 'failed' (finished uploads leave the list). */
  state: 'sending' | 'reading' | 'failed';
  fraction: number;
  error?: string;
}

/** Uploads files one after the other (the server reads one at a time) and tells the page about each finished one. */
export function useDocumentUpload(onDone: (doc: SpiderDocument & { already_uploaded: boolean }) => void, maxBytes?: number) {
  const queryClient = useQueryClient();
  const [uploads, setUploads] = useState<Upload[]>([]);
  const nextKey = useRef(1);
  const queue = useRef<Promise<void>>(Promise.resolve());
  const done = useRef(onDone);
  done.current = onDone;

  const change = useCallback((key: number, patch: Partial<Upload>) => {
    setUploads((list) => list.map((u) => (u.key === key ? { ...u, ...patch } : u)));
  }, []);
  const dismiss = useCallback((key: number) => setUploads((list) => list.filter((u) => u.key !== key)), []);

  const add = useCallback((files: File[]) => {
    for (const file of files) {
      const key = nextKey.current++;
      const tooBig = maxBytes !== undefined && file.size > maxBytes;
      setUploads((list) => [...list, {
        key, name: file.name, fraction: 0, state: tooBig ? 'failed' : 'sending',
        error: tooBig ? `The file is larger than ${Math.round(maxBytes / 1024 ** 2)} MB.` : undefined,
      }]);
      if (tooBig) continue;
      queue.current = queue.current.then(async () => {
        try {
          const doc = await documentApi.upload(file, (fraction) => change(key, { fraction, state: fraction >= 1 ? 'reading' : 'sending' }));
          // Put it in the list at once, so that a page that selects it finds it there
          queryClient.setQueryData<DocumentList>(['documents'], (old) => old && {
            ...old, documents: [doc, ...old.documents.filter((d) => d.id !== doc.id)],
          });
          queryClient.invalidateQueries({ queryKey: ['documents'] });
          dismiss(key);
          done.current(doc);
        } catch (err) {
          change(key, { state: 'failed', error: getErrorMessage(err, 'The upload failed.') });
        }
      });
    }
  }, [change, dismiss, maxBytes, queryClient]);

  return { uploads, add, dismiss };
}
