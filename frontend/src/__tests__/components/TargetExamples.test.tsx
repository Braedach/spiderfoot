import { render, screen, fireEvent } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import { TargetExamples, TARGET_EXAMPLE_GROUPS } from '../../components/scan/TargetExamples';

describe('New Scan "How to enter a target"', () => {
  it('lists every kind of target with its examples and a tip, open from the start', () => {
    render(<TargetExamples detectedType={null} />);
    const box = screen.getByTestId('target-examples') as HTMLDetailsElement;
    expect(box.open).toBe(true);
    for (const g of TARGET_EXAMPLE_GROUPS) {
      const row = screen.getByTestId(`target-example-${g.label}`);
      for (const ex of g.examples) expect(row.textContent).toContain(ex.value);
      expect(row.textContent).toContain(g.tip);
    }
    expect(screen.getByText('+1 (415) 555-2671')).toBeInTheDocument();
    expect(screen.getByText('64496')).toBeInTheDocument();
    expect(screen.queryByTestId('target-unrecognised')).toBeNull();
  });

  it('highlights the kind the target matches', () => {
    render(<TargetExamples detectedType="Phone Number" />);
    expect(screen.getByTestId('target-example-Phone number').dataset.match).toBe('true');
    expect(screen.getByTestId('target-example-Email address').dataset.match).toBeUndefined();
  });

  it('says so, and opens again, when the target is not recognised', () => {
    const { rerender } = render(<TargetExamples detectedType="Domain Name" />);
    const box = screen.getByTestId('target-examples') as HTMLDetailsElement;
    box.open = false;
    fireEvent(box, new Event('toggle'));
    expect(box.open).toBe(false);
    rerender(<TargetExamples detectedType="Not recognised" />);
    expect(screen.getByTestId('target-unrecognised')).toBeInTheDocument();
    expect(box.open).toBe(true);
  });
});
