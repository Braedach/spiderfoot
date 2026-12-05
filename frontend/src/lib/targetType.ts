/**
 * The target type New Scan shows under the target box. Display only: the server decides the type
 * (`SpiderFootHelpers.targetTypeFromString`), and the quoted-value rule here follows it exactly.
 */
export function detectTargetType(raw: string): string | null {
  const t = raw.trim();
  if (!t) return null;
  // quoted: letters and spaces with a space is a person's name, anything else a username (as the server decides)
  if (t.length > 2 && t.startsWith('"') && t.endsWith('"')) {
    const inner = t.slice(1, -1);
    return inner.includes(' ') && /^[a-zA-Z\s]+$/.test(inner) ? 'Human Name' : 'Username';
  }
  if (/^(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}$/.test(t)) return 'Bitcoin Address';
  if (/^(0x)?[0-9a-fA-F]{40}$/.test(t)) return 'Ethereum Address';
  if (/^(\d{1,3}\.){3}\d{1,3}(\/\d+)?$/.test(t)) return 'IP Address';
  if (/^[a-f0-9:]+$/i.test(t) && t.includes(':')) return 'IPv6 Address';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(t)) return 'Email Address';
  if (/^(\+?\d[\d\s-]{6,})$/.test(t)) return 'Phone Number';
  if (/^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t)) return 'Domain Name';
  if (/^AS\d+$/i.test(t)) return 'ASN';
  if (/^@?[a-zA-Z0-9_]{1,30}$/.test(t)) return 'Username';
  if (/\s/.test(t)) return 'Human Name';
  return 'Unknown';
}
