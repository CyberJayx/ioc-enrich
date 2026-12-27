// IOC Enrich — classify indicators, defang/refang, heuristic risk, and
// export a STIX 2.1 bundle. Pure logic, no lookups, defensive only, by Cyberjay.
// Heuristics are NOT reputation: no feed is consulted.

const SUSPICIOUS_TLDS = new Set(['zip', 'mov', 'top', 'xyz', 'click', 'loan', 'work', 'gq', 'tk', 'ml', 'cf', 'buzz', 'rest']);
const LURE_WORDS = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'wallet', 'signin', 'password', 'billing'];

export function refang(value) {
  return String(value)
    .replace(/hxxps/gi, 'https').replace(/hxxp/gi, 'http')
    .replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.').replace(/\{\.\}/g, '.')
    .replace(/\[dot\]/gi, '.').replace(/\s+dot\s+/gi, '.')
    .replace(/\[@\]/g, '@').replace(/\[at\]/gi, '@')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/').trim();
}

export function defang(value) {
  return String(value)
    .replace(/^https/i, 'hxxps').replace(/^http/i, 'hxxp')
    .replace(/\./g, '[.]').replace(/@/g, '[@]')
    .replace(/:(\d{2,5})(\/|$)/, '[:]$1$2');
}

// Suggested validity window per indicator type, in days. Network indicators
// rotate fast (IPs in days, domains in weeks); file hashes do not rotate but
// still age out of relevance. Sharing an indicator without an expiry creates
// stale blocklists, so every STIX object carries valid_until.
export const VALIDITY_DAYS = {
  'ipv4-addr': 7, 'ipv6-addr': 7, 'url': 14,
  'domain-name': 30, 'email-addr': 30,
  'file-md5': 180, 'file-sha1': 180, 'file-sha256': 180,
};

// RFC 5737 documentation ranges and other reserved space: never blockable,
// and a sign the indicator came from a sample or write-up, not live traffic.
function isDocumentationIp(ip) {
  return /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(ip);
}

function shannonEntropy(s) {
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

function isPrivateIp(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0;
}

function classify(token) {
  const v = refang(token).replace(/[,;]+$/, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v) && v.split('.').every((o) => Number(o) <= 255)) return { type: 'ipv4-addr', value: v };
  if (/^([0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}$/i.test(v) && v.includes(':')) return { type: 'ipv6-addr', value: v.toLowerCase() };
  if (/^[a-f0-9]{64}$/i.test(v)) return { type: 'file-sha256', value: v.toLowerCase() };
  if (/^[a-f0-9]{40}$/i.test(v)) return { type: 'file-sha1', value: v.toLowerCase() };
  if (/^[a-f0-9]{32}$/i.test(v)) return { type: 'file-md5', value: v.toLowerCase() };
  if (/^https?:\/\/\S+$/i.test(v)) return { type: 'url', value: v };
  if (/^[\w.+-]+@[\w-]+(\.[\w-]+)+$/.test(v)) return { type: 'email-addr', value: v.toLowerCase() };
  if (/^([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v)) return { type: 'domain-name', value: v.toLowerCase() };
  return { type: 'unknown', value: v };
}

function heuristicRisk(ioc) {
  const reasons = [];
  let iocDocHost = false;
  let risk = 10;
  const { type, value } = ioc;
  if (type === 'ipv4-addr') {
    if (isDocumentationIp(value)) { risk = 0; reasons.push('RFC 5737 documentation range (TEST-NET): sample data, never blockable'); }
    else if (isPrivateIp(value)) { risk = 5; reasons.push('private / reserved address range, internal context needed'); }
    else { risk = 35; reasons.push('public IP with no reputation data (heuristic only)'); }
  } else if (type === 'domain-name' || type === 'url' || type === 'email-addr') {
    const host = type === 'url' ? (() => { try { return new URL(value).hostname; } catch { return value; } })()
      : type === 'email-addr' ? value.split('@')[1] : value;
    const tld = host.split('.').pop();
    if (SUSPICIOUS_TLDS.has(tld)) { risk += 20; reasons.push(`frequently-abused TLD (.${tld})`); }
    const core = host.split('.')[0];
    const entropy = shannonEntropy(core);
    if (core.length >= 14 && entropy > 3.4) { risk += 25; reasons.push(`long, high-entropy label "${core}" (H=${entropy.toFixed(2)}) — possible DGA`); }
    if (/\d/.test(core) && /[a-z]/i.test(core) && core.length >= 10) { risk += 10; reasons.push('mixed letters/digits in a long label'); }
    if (host.includes('xn--')) { risk += 20; reasons.push('punycode label — check for homoglyph impersonation'); }
    if (type === 'url') {
      if (value.toLowerCase().startsWith('http://')) { risk += 10; reasons.push('plain HTTP'); }
      const lure = LURE_WORDS.filter((w) => value.toLowerCase().includes(w));
      if (lure.length) { risk += 15; reasons.push(`credential-lure path words: ${lure.join(', ')}`); }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { risk += 20; reasons.push('raw-IP host'); }
      if (isDocumentationIp(host)) { risk = Math.min(risk, 15); iocDocHost = true; reasons.push('host is an RFC 5737 documentation address: sample data, not live infrastructure'); }
    }
    if (!reasons.length) reasons.push('no heuristic red flags; reputation unknown without a feed lookup');
    risk = iocDocHost ? Math.min(risk, 15) : Math.max(risk, 20);
  } else if (type.startsWith('file-')) {
    risk = 40;
    reasons.push('file hash: risk cannot be judged from the hash alone — needs sandbox/AV reputation, which this offline tool does not query');
    if (type === 'file-md5') reasons.push('MD5 is collision-prone; prefer SHA-256 for sharing');
  } else {
    risk = 0;
    reasons.push('could not classify — check formatting or defanging');
  }
  return { risk: Math.min(100, risk), reasons };
}

// Deterministic pseudo-UUID from the indicator value (FNV-1a). Demo-grade:
// stable across runs so bundles diff cleanly; not a cryptographic identifier.
function stableId(type, value) {
  let hash = 0xcbf29ce484222325n;
  const s = `${type}:${value}`;
  for (let i = 0; i < s.length; i++) {
    hash ^= BigInt(s.charCodeAt(i));
    hash = (hash * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  const hex = hash.toString(16).padStart(16, '0');
  return `indicator--${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8000-${hex.padEnd(28, '0').slice(16, 28)}`;
}

function stixPattern(ioc) {
  const v = String(ioc.value).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  switch (ioc.type) {
    case 'ipv4-addr': return `[ipv4-addr:value = '${v}']`;
    case 'ipv6-addr': return `[ipv6-addr:value = '${v}']`;
    case 'domain-name': return `[domain-name:value = '${v}']`;
    case 'url': return `[url:value = '${v}']`;
    case 'email-addr': return `[email-addr:value = '${v}']`;
    case 'file-sha256': return `[file:hashes.'SHA-256' = '${v}']`;
    case 'file-sha1': return `[file:hashes.'SHA-1' = '${v}']`;
    case 'file-md5': return `[file:hashes.MD5 = '${v}']`;
    default: return null;
  }
}

export const tool = {
  id: 'ioc-enrich',
  name: 'IOC Enrich',
  suite: 'SOC / Detection',
  tagline: 'Classify and defang/refang indicators, score them heuristically, and export a STIX 2.1 bundle — fully offline.',
  mitre: ['T1071', 'T1105', 'T1566'],
  frameworks: ['STIX 2.1', 'MITRE ATT&CK', 'NIST CSF DE.AE'],
  inputLabel: 'Indicators (one per line; defanged values welcome)',
  sample: [
    'hxxp://198.51.100.23/login/verify-account',
    'secure-login-verify[.]top',
    '203.0.113.44',
    '10.0.0.15',
    'alerts@micros0ft-secure-verify[.]example[.]com',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'd41d8cd98f00b204e9800998ecf8427e',
  ].join('\n'),

  run(input) {
    const text = String(input ?? '');
    const tokens = text.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean);
    const reasoning = [];
    const findings = [];

    if (!tokens.length) {
      return {
        score: null,
        verdict: 'No indicators supplied.',
        findings: [{ severity: 'info', title: 'Empty input', detail: 'Paste IPs, domains, URLs, emails, or file hashes — one per line. Defanged values (hxxp, [.]) are refanged automatically.' }],
        output: '',
        reasoning: ['Input contained no tokens.'],
      };
    }

    const seen = new Set();
    const iocs = [];
    for (const token of tokens) {
      const ioc = classify(token);
      const key = `${ioc.type}:${ioc.value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      iocs.push({ ...ioc, original: token, ...heuristicRisk(ioc) });
    }
    reasoning.push(`Classified ${iocs.length} unique indicator(s) from ${tokens.length} token(s); duplicates removed.`);

    for (const ioc of iocs) {
      const severity = ioc.risk >= 70 ? 'high' : ioc.risk >= 45 ? 'medium' : ioc.risk > 0 ? 'low' : 'info';
      findings.push({
        severity,
        title: `${ioc.type}: ${defang(ioc.value)} (heuristic risk ${ioc.risk}/100)`,
        detail: ioc.reasons.join('; ') + '.',
      });
    }
    const unknown = iocs.filter((i) => i.type === 'unknown');
    if (unknown.length) {
      findings.push({ severity: 'medium', title: `${unknown.length} unclassifiable token(s)`, detail: unknown.map((i) => i.original).join(', ') + ' — excluded from the STIX bundle.' });
    }
    reasoning.push('Scored each indicator heuristically (TLD, entropy/DGA shape, lure words, private vs public). No reputation feed was consulted — say so when sharing.');

    const known = iocs.filter((i) => i.type !== 'unknown');
    const now = new Date().toISOString();
    const bundle = {
      type: 'bundle',
      id: `bundle--${stableId('bundle', known.map((i) => i.value).join('|')).slice('indicator--'.length)}`,
      objects: known.map((ioc) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: stableId(ioc.type, ioc.value),
        created: now,
        modified: now,
        name: `${ioc.type} ${defang(ioc.value)}`,
        description: `Heuristic risk ${ioc.risk}/100 (offline heuristics by Cyberjay; no reputation feed consulted). ${ioc.reasons.join('; ')}.`,
        indicator_types: ['malicious-activity'],
        pattern: stixPattern(ioc),
        pattern_type: 'stix',
        valid_from: now,
        valid_until: new Date(Date.parse(now) + (VALIDITY_DAYS[ioc.type] ?? 30) * 86400000).toISOString(),
        confidence: Math.min(60, 20 + Math.round(ioc.risk / 2)),
        labels: [ioc.type, `heuristic-risk-${ioc.risk}`],
      })),
    };
    reasoning.push(`Built a STIX 2.1 bundle with ${known.length} indicator object(s); IDs are deterministic hashes of type+value so re-exports diff cleanly. Each object carries valid_until (IPs 7d, URLs 14d, domains/emails 30d, hashes 180d) and a heuristic confidence capped at 60, because no feed was consulted.`);

    const score = known.length ? Math.max(...known.map((i) => i.risk)) : 0;
    const verdict = !known.length ? 'Nothing classifiable — check the input format.'
      : score >= 70 ? 'At least one indicator has strong heuristic red flags; prioritise it for feed lookup and hunting.'
      : score >= 45 ? 'Moderate heuristic risk; enrich against a reputation feed before blocking.'
      : 'Low heuristic risk; still verify against a feed — heuristics miss plenty.';

    const table = iocs.map((i) => `${i.type.padEnd(12)} ${defang(i.value).padEnd(48)} risk ${String(i.risk).padStart(3)}/100`).join('\n');
    const output = [
      'Indicators (defanged for safe sharing):',
      table,
      '',
      'STIX 2.1 bundle:',
      JSON.stringify(bundle, null, 2),
    ].join('\n');

    return { score, verdict, findings, output, reasoning };
  },
};
