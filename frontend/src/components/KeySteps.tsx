import type { ReactNode } from 'react';

// [text](https://...) or a bare https address; an address does not take in closing punctuation.
const LINK = /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)|(https?:\/\/[^\s<>"')]*[^\s<>"').,;:])/g;

function withLinks(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(LINK)) {
    out.push(text.slice(last, m.index));
    out.push(
      <a key={m.index} href={m[2] ?? m[3]} target="_blank" rel="noopener noreferrer"
        className="text-spider-400 hover:text-spider-300 break-words">
        {m[1] ?? m[3]}
      </a>,
    );
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return out;
}

/** How to get a module's key, as numbered steps. */
export default function KeySteps({ steps, open }: { steps: string[]; open: boolean }) {
  if (steps.length === 0) return null;
  return (
    <details open={open} className="mb-4 text-sm text-dark-300">
      <summary className="cursor-pointer font-medium">How to get a key</summary>
      <ol className="mt-2 list-decimal space-y-1 pl-5">
        {steps.map((step, i) => {
          const [text, ...items] = step.split('\n');
          return (
            <li key={i}>
              {withLinks(text)}
              {items.length > 0 && (
                <ul className="mt-1 list-disc space-y-0.5 pl-5">
                  {items.map((item) => <li key={item}>{withLinks(item)}</li>)}
                </ul>
              )}
            </li>
          );
        })}
      </ol>
    </details>
  );
}
