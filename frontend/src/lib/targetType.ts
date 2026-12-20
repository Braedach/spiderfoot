/**
 * The target type New Scan shows under the target box. Display only: the server decides the type, and this follows
 * `SpiderFootHelpers.targetTypeFromString` step for step and in the same order, so the badge names the type the scan
 * will run with, and "Not recognised" means the server will refuse the target ("Invalid target").
 */

/** IPv4 as Python's ipaddress reads it: four 0-255 parts, no leading zeros. */
function isIPv4(s: string): boolean {
  const parts = s.split('.');
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

/** IPv6, with :: compression and an optional trailing IPv4 part. */
function isIPv6(s: string): boolean {
  if (!s.includes(':') || /:::/.test(s) || (s.match(/::/g) ?? []).length > 1) return false;
  let groups = s.split(':');
  let width = 8;
  const last = groups[groups.length - 1];
  if (last.includes('.')) {
    if (!isIPv4(last)) return false;
    groups = groups.slice(0, -1);
    width = 6;
  }
  const compressed = s.includes('::');
  // a leading or trailing :: leaves empty strings at the ends
  const filled = groups.filter((g, i) => !(g === '' && (compressed || i === 0 || i === groups.length - 1)));
  if (!filled.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  if (groups.some((g, i) => g === '' && !compressed && i > 0 && i < groups.length - 1)) return false;
  return compressed ? filled.length < width : filled.length === width;
}

function networkFamily(s: string): 4 | 6 | null {
  const m = s.match(/^([^/]+)\/(\d{1,3})$/);
  if (!m) return null;
  const bits = Number(m[2]);
  if (isIPv4(m[1]) && bits <= 32) return 4;
  if (isIPv6(m[1]) && bits <= 128) return 6;
  return null;
}

/** A person's name, as config/constants.py HUMAN_NAME_PATTERN: two or more words of letters in any script; a word may
 * join parts with an apostrophe or hyphen (O'Brien, Mary-Jane) and end with a full stop (an initial). Python's
 * [^\W\d_] is a letter or a non-decimal number character, hence \p{L}\p{Nl}\p{No}. */
const NAME_WORD = "[\\p{L}\\p{Nl}\\p{No}]+(?:['\u2019\\-][\\p{L}\\p{Nl}\\p{No}]+)*\\.?";
const HUMAN_NAME = new RegExp(`^${NAME_WORD}(?:\\s+${NAME_WORD})+$`, 'u');

export function detectTargetType(raw: string): string | null {
  const target = raw.trim();   // the form sends the trimmed value
  if (!target) return null;

  // quoted: letters and spaces with a space is a person's name, anything else a username
  if (target.length > 2 && target.startsWith('"') && target.endsWith('"')) {
    const inner = target.slice(1, -1);
    return HUMAN_NAME.test(inner.trim()) ? 'Human Name' : 'Username';
  }
  const t = target.replace(/^["']+|["']+$/g, '');

  if (isIPv4(t) || isIPv6(t)) return 'IP Address';
  if (networkFamily(t)) return 'Network Range';
  if (/^[Aa][Ss]\d{1,10}$/.test(t)) return 'ASN';   // AS64496; a bare number is decided after phone numbers
  if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(t)) return 'Email Address';
  // 7 to 15 digits; spaces, dashes and brackets do not count
  const digits = t.replace(/\D/g, '').length;
  if (/^\+?[\d\s\-()]+$/.test(t) && digits >= 7 && digits <= 15) return 'Phone Number';
  if (HUMAN_NAME.test(t)) return 'Human Name';
  if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$|^bc1[a-z0-9]{39,59}$/.test(t)) return 'Bitcoin Address';
  if (/^\d+$/.test(t) && t.length <= 10) return 'ASN';
  if (t.startsWith('@') || t.toLowerCase().startsWith('username:')) return 'Username';
  if (/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/.test(t)) return 'Domain Name';
  return 'Not recognised';
}
