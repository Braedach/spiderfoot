import { useEffect, useState } from 'react';
import { HelpCircle } from 'lucide-react';
import examples from '../../lib/targetExamples.json';

/** The type names the target badge uses (lib/targetType.ts), per example group, to highlight the group that matches. */
const BADGE_FOR_GROUP: Record<string, string> = {
  'Domain or host name': 'Domain Name',
  'IP address': 'IP Address',
  'Network range': 'Network Range',
  'Email address': 'Email Address',
  'Phone number': 'Phone Number',
  'Person name': 'Human Name',
  Username: 'Username',
  ASN: 'ASN',
  'Bitcoin address': 'Bitcoin Address',
};

export const TARGET_EXAMPLE_GROUPS = examples.groups;

/**
 * "How to enter a target": one or more examples for each kind of target, with a tip on the format. Every example is
 * checked against the server's own reading of targets (test/unit/test_target_examples.py). Open while the box is empty
 * or the target is not recognised; it highlights the kind the typed target matches.
 */
export function TargetExamples({ detectedType }: { detectedType: string | null }) {
  const unrecognised = detectedType === 'Not recognised';
  const [open, setOpen] = useState(true);
  useEffect(() => { if (unrecognised) setOpen(true); }, [unrecognised]);

  return (
    <details
      className="mt-3 text-xs"
      open={open}
      onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}
      data-testid="target-examples"
    >
      <summary className="cursor-pointer select-none text-dark-400 hover:text-foreground inline-flex items-center gap-1">
        <HelpCircle className="h-3.5 w-3.5" /> How to enter a target
      </summary>
      {unrecognised && (
        <p className="mt-2 text-amber-400" role="alert" data-testid="target-unrecognised">
          This target is not in a form the scanner recognises, so it cannot start. Use one of the forms below.
        </p>
      )}
      <dl className="mt-2 grid grid-cols-1 gap-1.5">
        {examples.groups.map((g) => {
          const match = detectedType === BADGE_FOR_GROUP[g.label];
          return (
            <div
              key={g.label}
              className={`rounded-md px-2 py-1 ${match ? 'bg-spider-600/15 ring-1 ring-spider-500/40' : ''}`}
              data-testid={`target-example-${g.label}`}
              data-match={match || undefined}
            >
              <dt className="font-medium text-dark-300">{g.label}</dt>
              <dd className="text-dark-400">
                {g.examples.map((ex, i) => (
                  <span key={ex.value}>
                    {i > 0 && <span className="text-dark-500">, </span>}
                    <code className="font-mono text-foreground whitespace-nowrap">{ex.value}</code>
                  </span>
                ))}
                {g.tip && <span className="block text-dark-500">{g.tip}</span>}
              </dd>
            </div>
          );
        })}
      </dl>
    </details>
  );
}
