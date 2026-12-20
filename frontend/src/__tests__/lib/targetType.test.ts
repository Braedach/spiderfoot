import { describe, it, expect } from 'vitest';
import { detectTargetType } from '../../lib/targetType';
import parity from '../fixtures/targetTypeParity.json';
import examples from '../../lib/targetExamples.json';

/** The badge names for the server's target types (null: the server refuses the target). */
const BADGE: Record<string, string> = {
  INTERNET_NAME: 'Domain Name', IP_ADDRESS: 'IP Address', NETBLOCK_OWNER: 'Network Range',
  NETBLOCKV6_OWNER: 'Network Range', EMAILADDR: 'Email Address', PHONE_NUMBER: 'Phone Number',
  HUMAN_NAME: 'Human Name', USERNAME: 'Username', BGP_AS_OWNER: 'ASN', BITCOIN_ADDRESS: 'Bitcoin Address',
};
const badgeFor = (serverType: string | null) => (serverType ? BADGE[serverType] : 'Not recognised');

describe('New Scan target type badge', () => {
  // the same cases test/unit/test_target_examples.py checks against SpiderFootHelpers.targetTypeFromString
  it.each(parity.cases)('names the type the server reads for $value', ({ value, server_type }) => {
    expect(detectTargetType(value)).toBe(badgeFor(server_type));
  });

  it.each(examples.groups.flatMap((g) => g.examples))('reads the example $value as its type', ({ value, server_type }) => {
    expect(detectTargetType(value)).toBe(badgeFor(server_type));
  });

  it('shows a quoted first and last name as a human name, anything else quoted as a username', () => {
    expect(detectTargetType('"Pat Example"')).toBe('Human Name');
    expect(detectTargetType('"pat_example"')).toBe('Username');
    expect(detectTargetType('"Pat Example 2"')).toBe('Username');   // a digit: the server says username
  });

  it('trims what the form trims, and shows nothing for an empty box', () => {
    expect(detectTargetType('  example.com ')).toBe('Domain Name');
    expect(detectTargetType('  ')).toBeNull();
  });
});
