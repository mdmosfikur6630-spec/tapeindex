import test from 'node:test';
import assert from 'node:assert/strict';
import { formatGatewayUrl, parseDeWebAddress } from '../src/address.js';

test('parses tape:// X Layer and BNB Chain circuit addresses', () => {
  const xl = parseDeWebAddress('tape://1.2.382');
  assert.equal(xl.ok, true);
  assert.equal(xl.kind, 'circuit');
  assert.equal(xl.chain, 'X Layer');
  assert.equal(xl.circuit, '1.2.382.tape');
  assert.equal(xl.canonical, 'tape://1.2.382');
  assert.equal(xl.gatewayUrl, 'https://1-2-382.tapekit.org/');

  const bnb = parseDeWebAddress('tape://4246.0');
  assert.equal(bnb.ok, true);
  assert.equal(bnb.kind, 'circuit');
  assert.equal(bnb.chain, 'BNB Chain');
  assert.equal(bnb.circuit, '4246.0.tape');
  assert.equal(bnb.gatewayUrl, 'https://4246-0.tapekit.org/');
});

test('parses #id@processor shorthand and tapekit.org gateway URLs', () => {
  const hashForm = parseDeWebAddress('#11648@0');
  assert.equal(hashForm.ok, true);
  assert.equal(hashForm.chain, 'BNB Chain');
  assert.equal(hashForm.canonical, 'tape://11648.0');
  assert.equal(hashForm.gatewayUrl, 'https://11648-0.tapekit.org/');

  const gw = parseDeWebAddress('https://1-2-416.tapekit.org/v1/index.html');
  assert.equal(gw.ok, true);
  assert.equal(gw.kind, 'circuit');
  assert.equal(gw.chain, 'X Layer');
  assert.equal(gw.canonical, 'tape://1.2.416');
  assert.equal(gw.path, '/v1/index.html');
});

test('parses raw ERC-6551 container addresses and standard web URLs', () => {
  const evm = parseDeWebAddress('0x86DD1234567890abcdef1234567890abcdefeA95');
  assert.equal(evm.ok, true);
  assert.equal(evm.kind, 'container');
  assert.equal(evm.canonical, '0x86dd1234567890abcdef1234567890abcdefea95');

  const web = parseDeWebAddress('https://forgeout.xyz/');
  assert.equal(web.ok, true);
  assert.equal(web.kind, 'https');
  assert.equal(web.gatewayUrl, 'https://forgeout.xyz/');
});

test('rejects invalid or unsafe javascript: addresses', () => {
  assert.equal(parseDeWebAddress('').ok, false);
  assert.equal(parseDeWebAddress('javascript:alert(1)').ok, false);
  assert.equal(parseDeWebAddress('not a valid url at all!!!').ok, false);
  assert.equal(formatGatewayUrl('1.2.382'), 'https://1-2-382.tapekit.org/');
});
