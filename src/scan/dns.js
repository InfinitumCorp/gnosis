// DNS posture: does the domain resolve, is it signed (DNSSEC), who may issue its certificates (CAA).
// A lookup that fails is reported as "could not check", never as a missing record.
import { tryDns } from './resolve.js';
import { finding } from './util.js';

const unknown = (id, title) => finding(id, title, 'info', 'This could not be checked from here right now (the DNS lookup did not complete).', null, 0);

// Relevant CAA record set (RFC 8659 3): the first non-empty set found climbing from the name toward the
// registrable domain, so shop.example.com is covered by CAA at example.com. Returns { answers, at } or
// null when a lookup on the way failed (unknown, not "missing").
export const findCaa = (domain, lookup = tryDns) => findUp(domain, 'CAA', lookup);

// First non-empty record set of `type` climbing from the name toward its parent (never the bare TLD).
// Also used for NS: a subdomain that is not its own zone (docs.example.com) is served by the parent's
// name servers. Returns { answers, at } or null when a lookup on the way failed.
export async function findUp(domain, type, lookup = tryDns) {
  const labels = domain.split('.');
  for (let i = 0; labels.length - i >= 2; i++) {
    const name = labels.slice(i).join('.');
    const r = await lookup(name, type);
    if (!r) return null;
    if (r.answers.length) return { answers: r.answers, at: name };
  }
  return { answers: [], at: null };
}

// Is the name in DNS at all? false only when every lookup answered and found nothing: no address and
// no name servers for the name or any parent below the TLD (a typo, or a lapsed registration).
// A lookup that could not complete counts as "exists", so a flaky resolver never blocks a scan.
export async function domainExists(domain, lookup = tryDns) {
  const [a, aaaa, ns] = await Promise.all([lookup(domain, 'A'), lookup(domain, 'AAAA'), findUp(domain, 'NS', lookup)]);
  // NXDOMAIN on both address queries is definitive, even where a parent zone exists (a typo'd subdomain,
  // or a missing name under a multi-label suffix such as co.uk, whose NS the climb below would find).
  if (a?.nxdomain && aaaa?.nxdomain) return false;
  if (!a || !aaaa || !ns) return true;
  return a.answers.length > 0 || aaaa.answers.length > 0 || ns.answers.length > 0;
}

// Which authorities a CAA set allows. Only `issue` restricts ordinary certificates (RFC 8659 4.2-4.3):
// `issuewild` alone limits wildcard certificates and leaves every other name open, and iodef restricts
// nothing. issuers=[] with restricts=true means issuance is forbidden (issue ";"). wildOnly marks a set
// that has issuewild but no issue. A critical property whose tag a CA does not know forbids every CA from
// issuing (RFC 8659 4.1), so it locks issuance; criticalTag names it.
const KNOWN_CAA_TAGS = new Set(['issue', 'issuewild', 'iodef', 'issuemail', 'issuevmc', 'contactemail', 'contactphone']);
export function caaPolicy(answers) {
  const crit = answers.find((r) => r.critical && !KNOWN_CAA_TAGS.has(r.tag));
  if (crit) return { restricts: true, issuers: [], wildOnly: false, criticalTag: crit.tag || '(unreadable)' };
  const issue = answers.filter((r) => r.tag === 'issue');
  const issuers = [...new Set(issue.map((r) => String(r.value).split(';')[0].trim().toLowerCase()).filter(Boolean))].sort(); // CA names are case-insensitive; sorted so the report does not change with answer order
  return { restricts: issue.length > 0, issuers, wildOnly: !issue.length && answers.some((r) => r.tag === 'issuewild') };
}

export async function scanDns(domain, lookup = tryDns) {
  const out = [];
  const [a, aaaa, ns, caa] = await Promise.all([lookup(domain, 'A'), lookup(domain, 'AAAA'), findUp(domain, 'NS', lookup), findCaa(domain, lookup)]);

  // No address found is a failure only when both lookups answered: a failed A lookup next to an empty
  // AAAA answer says nothing about IPv4.
  const addrs = (a?.answers.length || 0) + (aaaa?.answers.length || 0);
  if (!addrs && (!a || !aaaa)) out.push(unknown('dns.resolve', 'Domain resolves'));
  else if (!addrs) {
    // A site served only on www is reachable, just not at the bare name people also type.
    const [wa, wq] = await Promise.all([lookup(`www.${domain}`, 'A'), lookup(`www.${domain}`, 'AAAA')]);
    out.push((wa?.answers.length || wq?.answers.length)
      ? finding('dns.resolve', 'Domain resolves', 'warn', `${domain} has no address of its own; only www.${domain} does, so visitors who type ${domain} get an error.`, `Point ${domain} at the site (A/AAAA or ALIAS record) and redirect it to www.${domain}.`, 1)
      : finding('dns.resolve', 'Domain resolves', 'fail', 'No A or AAAA record was found for the apex domain.', 'Publish an A/AAAA record (or confirm the domain is spelled correctly).', 3));
  }
  // A lookup that failed has no count: "0 IPv4" would claim there is no address.
  else out.push(finding('dns.resolve', 'Domain resolves', 'pass', !a ? `${aaaa.answers.length} IPv6 address(es); IPv4 could not be checked.`
    : !aaaa ? `${a.answers.length} IPv4 address(es); IPv6 could not be checked.`
    : `${a.answers.length} IPv4 and ${aaaa.answers.length} IPv6 address(es).`, null, 1));

  if (aaaa) out.push(finding('dns.ipv6', 'IPv6 reachable', aaaa.answers.length ? 'pass' : 'info',
    aaaa.answers.length ? 'The apex domain publishes IPv6 addresses.' : 'No IPv6 address published. Not a risk, but modern networks prefer it.', null, 0));

  if (!ns) out.push(unknown('dns.ns', 'Redundant name servers'));
  // Every registered zone has NS records, so an empty answer all the way up to the TLD means the resolver
  // asked from here dropped or filtered NS queries (seen with captive and ISP resolvers when DNS-over-HTTPS
  // is blocked), not that the domain runs on zero name servers: reported as unchecked, never as a warn.
  else if (!ns.answers.length) out.push(finding('dns.ns', 'Redundant name servers', 'info', 'No name servers were returned for this domain or its parent zones, which real DNS always has, so this could not be checked from here right now.', null, 0));
  else out.push(ns.answers.length >= 2
    ? finding('dns.ns', 'Redundant name servers', 'pass', `${ns.answers.length} name servers${ns.at && ns.at !== domain ? ` (zone ${ns.at})` : ''}: ${[...ns.answers].sort().slice(0, 4).join(', ')}${ns.answers.length > 4 ? ', …' : '.'}`, null, 1)
    : finding('dns.ns', 'Redundant name servers', 'warn', `Only ${ns.answers.length} name server found.`, 'Use at least two name servers on separate networks.', 1));

  if (!caa) out.push(unknown('dns.caa', 'Certificate issuance locked (CAA)'));
  else {
    const { restricts, issuers, wildOnly, criticalTag } = caaPolicy(caa.answers);
    const where = caa.at && caa.at !== domain ? ` (inherited from ${caa.at})` : '';
    out.push(caa.answers.length && restricts
      ? finding('dns.caa', 'Certificate issuance locked (CAA)', 'pass', criticalTag
        ? `No certificate authority may issue certificates${where}: the critical CAA property '${criticalTag}' is unknown to certificate authorities, so they must refuse (RFC 8659 4.1). Remove the critical flag if you still need certificates.`
        : issuers.length
        ? `Only these authorities may issue certificates${where}: ${issuers.join(', ')}.`
        : `No certificate authority may issue certificates${where}.`, null, 1)
      : wildOnly
      ? finding('dns.caa', 'Certificate issuance locked (CAA)', 'warn', `CAA${where} limits only wildcard certificates (issuewild), so any public certificate authority may still issue ordinary ones.`, 'Add CAA issue records naming only the certificate authorities you use.', 1)
      : caa.answers.length
      ? finding('dns.caa', 'Certificate issuance locked (CAA)', 'warn', `A CAA record exists${where} but names no issuer, so any public certificate authority may still issue.`, 'Add CAA issue records naming only the certificate authorities you use.', 1)
      : finding('dns.caa', 'Certificate issuance locked (CAA)', 'warn', 'No CAA record: any public certificate authority may issue certificates for this domain.', 'Add a CAA record naming only the certificate authorities you use.', 1));
  }

  const dnssec = a?.secure ?? aaaa?.secure ?? null; // the AD bit of either answer (A may have failed)
  out.push(dnssec === null
    ? finding('dns.dnssec', 'DNSSEC signed', 'info', 'DNSSEC status could not be checked right now.', null, 0)
    : dnssec
      ? finding('dns.dnssec', 'DNSSEC signed', 'pass', 'Answers for this domain are DNSSEC-validated.', null, 1)
      : finding('dns.dnssec', 'DNSSEC signed', 'warn', 'DNS answers are not signed, so they can be forged on hostile networks.', 'Enable DNSSEC at your DNS host and publish the DS record at your registrar.', 1));

  return { findings: out, facts: { ipv4: a?.answers || [], ipv6: aaaa?.answers || [], nameservers: ns?.answers || [], dnssec } };
}
