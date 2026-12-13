import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { sign, signingKey, canonicalRequest } from '../src/broker/sigv4.ts';

// Worked examples from the AWS Signature Version 4 documentation (IAM ListUsers, credentials AKIDEXAMPLE).
const SECRET = 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY';

test('item 6: SigV4 signing key matches the documented derivation example', () => {
  assert.equal(signingKey(SECRET, '20120215', 'us-east-1', 'iam').toString('hex'), 'f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d');
});

test('item 6: SigV4 signature matches the documented ListUsers example', () => {
  const headers = { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' };
  const url = 'https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08';
  const { text } = canonicalRequest('GET', new URL(url), { ...headers, host: 'iam.amazonaws.com', 'x-amz-date': '20150830T123600Z' }, createHash('sha256').update('').digest('hex'));
  assert.equal(createHash('sha256').update(text).digest('hex'), 'f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59', 'canonical request hash');
  const h = sign({ method: 'GET', url, region: 'us-east-1', service: 'iam', headers, amzDate: '20150830T123600Z', credentials: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: SECRET } });
  assert.equal(h.authorization, 'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7');
});

test('item 6: SigV4 adds the session token header for temporary credentials', () => {
  const h = sign({ method: 'POST', url: 'https://secretsmanager.ap-south-1.amazonaws.com/', region: 'ap-south-1', service: 'secretsmanager', body: '{}', credentials: { accessKeyId: 'ASIA', secretAccessKey: 'x', sessionToken: 'tok' } });
  assert.equal(h['x-amz-security-token'], 'tok');
  assert.match(h.authorization!, /SignedHeaders=host;x-amz-date;x-amz-security-token/);
});
