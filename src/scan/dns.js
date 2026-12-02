// DNS posture: does the domain resolve, is it signed (DNSSEC), who may issue its certificates (CAA).
// A lookup that fails is reported as "could not check", never as a missing record.
import { tryDns } from './resolve.js';
import { finding } from './util.js';

const unknown = (id, title) => finding(id, title, 'info', 'This could not be checked from here right now (the DNS lookup did not complete).', null, 0);

export async function scanDns(domain) {
  const out = [];
  const [a, aaaa, ns, caa] = await Promise.all([tryDns(domain, 'A'), tryDns(domain, 'AAAA'), tryDns(domain, 'NS'), tryDns(domain, 'CAA')]);

  if (!a && !aaaa) out.push(unknown('dns.resolve', 'Domain resolves'));
  else if (!(a?.answers.length) && !(aaaa?.answers.length)) out.push(finding('dns.resolve', 'Domain resolves', 'fail', 'No A or AAAA record was found for the apex domain.', 'Publish an A/AAAA record (or confirm the domain is spelled correctly).', 3));
  else out.push(finding('dns.resolve', 'Domain resolves', 'pass', `${a?.answers.length || 0} IPv4 and ${aaaa?.answers.length || 0} IPv6 address(es).`, null, 1));

  if (aaaa) out.push(finding('dns.ipv6', 'IPv6 reachable', aaaa.answers.length ? 'pass' : 'info',
    aaaa.answers.length ? 'The apex domain publishes IPv6 addresses.' : 'No IPv6 address published. Not a risk, but modern networks prefer it.', null, 0));

  if (!ns) out.push(unknown('dns.ns', 'Redundant name servers'));
  else out.push(ns.answers.length >= 2
    ? finding('dns.ns', 'Redundant name servers', 'pass', `${ns.answers.length} name servers: ${ns.answers.slice(0, 4).join(', ')}.`, null, 1)
    : finding('dns.ns', 'Redundant name servers', 'warn', `Only ${ns.answers.length} name server found.`, 'Use at least two name servers on separate networks.', 1));

  if (!caa) out.push(unknown('dns.caa', 'Certificate issuance locked (CAA)'));
  else {
    const issuers = [...new Set(caa.answers.filter((r) => r.tag === 'issue' || r.tag === 'issuewild').map((r) => r.value.split(';')[0].trim()).filter(Boolean))];
    out.push(caa.answers.length
      ? finding('dns.caa', 'Certificate issuance locked (CAA)', 'pass', `Only these authorities may issue certificates: ${issuers.join(', ') || 'see record'}.`, null, 1)
      : finding('dns.caa', 'Certificate issuance locked (CAA)', 'warn', 'No CAA record: any public certificate authority may issue certificates for this domain.', 'Add a CAA record naming only the certificate authorities you use.', 1));
  }

  const dnssec = a?.secure ?? null;
  out.push(dnssec === null
    ? finding('dns.dnssec', 'DNSSEC signed', 'info', 'DNSSEC status could not be checked right now.', null, 0)
    : dnssec
      ? finding('dns.dnssec', 'DNSSEC signed', 'pass', 'Answers for this domain are DNSSEC-validated.', null, 1)
      : finding('dns.dnssec', 'DNSSEC signed', 'warn', 'DNS answers are not signed, so they can be forged on hostile networks.', 'Enable DNSSEC at your DNS host and publish the DS record at your registrar.', 1));

  return { findings: out, facts: { ipv4: a?.answers || [], ipv6: aaaa?.answers || [], nameservers: ns?.answers || [], dnssec } };
}
