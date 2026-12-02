// A throwaway SAML identity provider for tests: a locally generated RSA key and certificate, and signed fixture
// responses. Nothing here is a real credential; the key never leaves the test process.
import { webcrypto, randomBytes } from 'node:crypto';
import 'reflect-metadata';
import * as x509 from '@peculiar/x509';
import { SignedXml } from 'xml-crypto';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const RSA = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' } as const;

export interface Idp { entity_id: string; cert_pem: string; key_pem: string }
export async function makeIdp(entityId = 'https://idp.test/entity', cn = 'Test IdP'): Promise<Idp> {
  const keys = (await webcrypto.subtle.generateKey(RSA, true, ['sign', 'verify'])) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: randomBytes(8).toString('hex'), name: `CN=${cn}`, notBefore: new Date(Date.now() - 86_400_000), notAfter: new Date(Date.now() + 86_400_000 * 30), keys, signingAlgorithm: RSA });
  const der = Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64').replace(/.{64}/g, '$&\n');
  return { entity_id: entityId, cert_pem: cert.toString('pem'), key_pem: `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----\n` };
}

const iso = (t: number) => new Date(t).toISOString();
const esc = (s: string) => s.replace(/[<>&"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' })[c]!);
export const newId = () => `_${randomBytes(16).toString('hex')}`;

export interface AssertionOpts {
  idp: Idp; acs: string; audience: string; inResponseTo: string; nameId: string; email?: string; groups?: string[];
  assertionId?: string; now?: number; notOnOrAfter?: number; notBefore?: number; issuer?: string;
}
/** The unsigned <saml:Assertion> element. */
export function assertionXml(o: AssertionOpts): string {
  const now = o.now ?? Date.now();
  const attrs = [
    o.email ? `<saml:Attribute Name="email"><saml:AttributeValue>${esc(o.email)}</saml:AttributeValue></saml:Attribute>` : '',
    o.groups ? `<saml:Attribute Name="groups">${o.groups.map((g) => `<saml:AttributeValue>${esc(g)}</saml:AttributeValue>`).join('')}</saml:Attribute>` : '',
  ].join('');
  return `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${o.assertionId ?? newId()}" Version="2.0" IssueInstant="${iso(now)}">`
    + `<saml:Issuer>${esc(o.issuer ?? o.idp.entity_id)}</saml:Issuer>`
    + `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${esc(o.nameId)}</saml:NameID>`
    + `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${iso(o.notOnOrAfter ?? now + 300_000)}" Recipient="${o.acs}" InResponseTo="${o.inResponseTo}"/></saml:SubjectConfirmation></saml:Subject>`
    + `<saml:Conditions NotBefore="${iso(o.notBefore ?? now - 60_000)}" NotOnOrAfter="${iso(o.notOnOrAfter ?? now + 300_000)}"><saml:AudienceRestriction><saml:Audience>${esc(o.audience)}</saml:Audience></saml:AudienceRestriction></saml:Conditions>`
    + `<saml:AuthnStatement AuthnInstant="${iso(now)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`
    + (attrs ? `<saml:AttributeStatement>${attrs}</saml:AttributeStatement>` : '')
    + `</saml:Assertion>`;
}

/** Signs the element carrying `ID=id` inside `xml` (enveloped signature, RSA-SHA256, exclusive c14n), placed after its Issuer. */
export function signElement(xml: string, id: string, key_pem: string, cert_pem: string, kind: 'Assertion' | 'Response' = 'Assertion'): string {
  const sig = new SignedXml({ privateKey: key_pem, publicCert: cert_pem, signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#' });
  sig.addReference({ xpath: `//*[@ID='${id}']`, digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256', transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'] });
  sig.computeSignature(xml, { location: { reference: `//*[@ID='${id}']/*[local-name(.)='Issuer']`, action: 'after' } });
  void kind;
  return sig.getSignedXml();
}

export function responseXml(o: { idp: Idp; acs: string; inResponseTo: string; inner: string; now?: number; responseId?: string; extensions?: string }): { xml: string; id: string } {
  const id = o.responseId ?? newId();
  const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${iso(o.now ?? Date.now())}" Destination="${o.acs}" InResponseTo="${o.inResponseTo}">`
    + `<saml:Issuer>${esc(o.idp.entity_id)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${o.extensions ?? ''}${o.inner}</samlp:Response>`;
  return { xml, id };
}

/** A complete, validly signed login response (assertion signed). */
export function signedLogin(o: AssertionOpts): { b64: string; assertionId: string; assertion: string; signedAssertion: string } {
  const assertionId = o.assertionId ?? newId();
  const assertion = assertionXml({ ...o, assertionId });
  const signedAssertion = signElement(assertion, assertionId, o.idp.key_pem, o.idp.cert_pem);
  const { xml } = responseXml({ idp: o.idp, acs: o.acs, inResponseTo: o.inResponseTo, inner: signedAssertion, now: o.now });
  return { b64: Buffer.from(xml).toString('base64'), assertionId, assertion, signedAssertion };
}
