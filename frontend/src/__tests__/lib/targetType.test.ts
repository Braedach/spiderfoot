import { describe, it, expect } from 'vitest';
import { detectTargetType } from '../../lib/targetType';

describe('New Scan target type badge', () => {
  it('shows a quoted first and last name as a human name, as the server treats it', () => {
    expect(detectTargetType('"Pat Example"')).toBe('Human Name');
  });
  it('shows any other quoted value as a username', () => {
    expect(detectTargetType('"pat_example"')).toBe('Username');
    expect(detectTargetType('"Pat Example 2"')).toBe('Username');   // a digit: the server says username
  });
  it('keeps the other types', () => {
    expect(detectTargetType('+61400000000')).toBe('Phone Number');
    expect(detectTargetType('pat@example.com')).toBe('Email Address');
    expect(detectTargetType('10.20.30.0/24')).toBe('IP Address');
    expect(detectTargetType('example.com')).toBe('Domain Name');
    expect(detectTargetType('pat_example')).toBe('Username');
    expect(detectTargetType('  ')).toBeNull();
  });
});
