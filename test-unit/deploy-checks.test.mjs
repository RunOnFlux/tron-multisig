// scripts/lib/deploy-checks.mjs: what scripts/deploy.mjs decides without talking to a node.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { id } from 'ethers';
import {
  checkImmutables,
  compareRuntime,
  pendingVerdict,
  shortString,
  PENDING_KNOWN_WAIT_MS,
  PENDING_UNKNOWN_WAIT_MS,
} from '../scripts/lib/deploy-checks.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

describe('pendingVerdict: a pending transaction from an interrupted run', () => {
  const MIN = 60_000;
  it('a receipt always settles', () => {
    expect(pendingVerdict({ hasInfo: true, known: true, ageMs: 0 })).toBe(
      'settle',
    );
  });
  it('known to the node without a receipt is NEVER re-run, however old', () => {
    expect(pendingVerdict({ hasInfo: false, known: true, ageMs: MIN })).toBe(
      'wait',
    );
    for (const ageMs of [
      PENDING_KNOWN_WAIT_MS,
      11 * MIN,
      24 * 60 * MIN,
      365 * 24 * 60 * MIN,
    ])
      expect(pendingVerdict({ hasInfo: false, known: true, ageMs })).toBe(
        'stuck',
      );
  });
  it('unknown to the node: wait out the 60 s expiry, then (and only then) re-run', () => {
    expect(pendingVerdict({ hasInfo: false, known: false, ageMs: MIN })).toBe(
      'wait',
    );
    expect(
      pendingVerdict({
        hasInfo: false,
        known: false,
        ageMs: PENDING_UNKNOWN_WAIT_MS,
      }),
    ).toBe('expired');
  });
  it('an unreadable timestamp is never "expired"', () => {
    for (const known of [true, false])
      expect(pendingVerdict({ hasInfo: false, known, ageMs: NaN })).toBe(
        'stuck',
      );
  });
});

// A synthetic build: 3 immutables, one of them referenced twice.
const artifact = (names) => ({
  deployedBytecode:
    '60'.repeat(4) +
    '00'.repeat(32) +
    '61' +
    '00'.repeat(32) +
    '62' +
    '00'.repeat(32) +
    '63' +
    '00'.repeat(32),
  immutableReferences: {
    7: [
      { start: 4, length: 32 },
      { start: 103, length: 32 },
    ],
    8: [{ start: 37, length: 32 }],
    9: [{ start: 70, length: 32 }],
  },
  immutableNames: names,
});
const fill = (a, values) => {
  const b = Buffer.from(a.deployedBytecode, 'hex');
  for (const [idn, refs] of Object.entries(a.immutableReferences))
    refs.forEach(({ start }, i) => {
      const v = Array.isArray(values[idn]) ? values[idn][i] : values[idn];
      Buffer.from(v, 'hex').copy(b, start);
    });
  return b.toString('hex');
};
const addrWord = (a) => '0'.repeat(24) + a.slice(2);

describe('compareRuntime', () => {
  const a = artifact({ 7: 'x', 8: 'y', 9: 'z' });
  const v = { 7: 'aa'.repeat(32), 8: 'bb'.repeat(32), 9: 'cc'.repeat(32) };
  it('returns the immutable values by id and by name', () => {
    const cmp = compareRuntime('0x' + fill(a, v), a);
    expect(cmp.ok).toBe(true);
    expect(cmp.values).toEqual(v);
    expect(cmp.named).toEqual({ x: v[7], y: v[8], z: v[9] });
  });
  it('refuses other code, another length, and an immutable with two values', () => {
    const code = fill(a, v);
    expect(compareRuntime('ff' + code.slice(2), a).ok).toBe(false);
    expect(compareRuntime(code + '00', a).ok).toBe(false);
    expect(
      compareRuntime(fill(a, { ...v, 7: [v[7], 'ab'.repeat(32)] }), a).reason,
    ).toMatch(/differs between its occurrences/);
  });
});

describe('checkImmutables', () => {
  const IMPL = '0x' + '1a'.repeat(20);
  const FACTORY = '0x' + '2b'.repeat(20);
  const ctx = {
    chainId: 728126428n,
    implementation: IMPL,
    factory: FACTORY,
    domainSeparator: '0x' + 'd5'.repeat(32),
    hashedName: id('SSP Vault'),
    hashedVersion: id('1'),
  };
  const run = (name, a, values) =>
    checkImmutables(name, compareRuntime(fill(a, values), a), a, ctx);

  it('shortString is the OpenZeppelin ShortString layout', () => {
    expect(shortString('SSP Vault')).toBe(
      '535350205661756c74'.padEnd(62, '0') + '09',
    );
    expect(shortString('1')).toBe('31'.padEnd(62, '0') + '01');
  });

  it('factory: `implementation` must be the recorded implementation', () => {
    const a = {
      deployedBytecode: '00'.repeat(40),
      immutableReferences: { 5: [{ start: 4, length: 32 }] },
      immutableNames: { 5: 'implementation' },
    };
    expect(run('SSPVaultFactory', a, { 5: addrWord(IMPL) })).toEqual([]);
    // the TVM's 0x41 prefix above the address is tolerated
    expect(
      run('SSPVaultFactory', a, { 5: '0'.repeat(22) + '41' + IMPL.slice(2) }),
    ).toEqual([]);
    expect(run('SSPVaultFactory', a, { 5: addrWord(FACTORY) })).toEqual([
      expect.stringMatching(/^immutable implementation is 0x2b/),
    ]);
  });

  it('sponsor: `factory` must be the recorded factory', () => {
    const a = {
      deployedBytecode: '00'.repeat(40),
      immutableReferences: { 5: [{ start: 4, length: 32 }] },
      immutableNames: { 5: 'factory' },
    };
    expect(run('SSPSponsor', a, { 5: addrWord(FACTORY) })).toEqual([]);
    expect(run('SSPSponsor', a, { 5: addrWord(IMPL) })).toHaveLength(1);
  });

  // The real SSPVault artifact when a build exists (it always does before a deployment);
  // a synthetic one with the same eight names otherwise.
  const realFile = path.join(ROOT, 'build', 'SSPVault.json');
  const real = fs.existsSync(realFile)
    ? JSON.parse(fs.readFileSync(realFile, 'utf8'))
    : null;
  const NAMES = [
    '_implementation',
    '_cachedDomainSeparator',
    '_cachedChainId',
    '_cachedThis',
    '_hashedName',
    '_hashedVersion',
    '_name',
    '_version',
  ];
  const vaultArtifact = real?.immutableNames
    ? real
    : {
        deployedBytecode: '00'.repeat(33 * 8),
        immutableReferences: Object.fromEntries(
          NAMES.map((_, i) => [100 + i, [{ start: 33 * i + 1, length: 32 }]]),
        ),
        immutableNames: Object.fromEntries(NAMES.map((n, i) => [100 + i, n])),
      };
  const good = {
    _implementation: addrWord(IMPL),
    _cachedThis: addrWord(IMPL),
    _cachedChainId: ctx.chainId.toString(16).padStart(64, '0'),
    _cachedDomainSeparator: ctx.domainSeparator.slice(2),
    _hashedName: ctx.hashedName.slice(2),
    _hashedVersion: ctx.hashedVersion.slice(2),
    _name: shortString('SSP Vault'),
    _version: shortString('1'),
  };
  const byId = (named) =>
    Object.fromEntries(
      Object.entries(vaultArtifact.immutableNames).map(([i, n]) => [
        i,
        named[n],
      ]),
    );

  it('the SSPVault build names exactly the eight expected immutables', () => {
    expect(Object.values(vaultArtifact.immutableNames).sort()).toEqual(
      [...NAMES].sort(),
    );
  });

  it('SSPVault: a correct deployment passes', () => {
    expect(run('SSPVault', vaultArtifact, byId(good))).toEqual([]);
    // block.chainid may carry more than the 4 TIP-712 bytes
    expect(
      run(
        'SSPVault',
        vaultArtifact,
        byId({
          ...good,
          _cachedChainId: 'ab'.repeat(28) + ctx.chainId.toString(16),
        }),
      ),
    ).toEqual([]);
  });

  it('SSPVault: every single wrong immutable is reported, _implementation included', () => {
    const wrong = {
      _implementation: addrWord(FACTORY),
      _cachedThis: addrWord(FACTORY),
      _cachedChainId: 3448148188n.toString(16).padStart(64, '0'),
      _cachedDomainSeparator: 'ee'.repeat(32),
      _hashedName: id('SSP Vault 2').slice(2),
      _hashedVersion: id('2').slice(2),
      _name: shortString('SSP Vaulx'),
      _version: shortString('2'),
    };
    for (const name of NAMES) {
      const problems = run(
        'SSPVault',
        vaultArtifact,
        byId({ ...good, [name]: wrong[name] }),
      );
      expect(problems).toHaveLength(1);
      expect(problems[0]).toMatch(new RegExp(`^immutable ${name} `));
    }
  });

  it('fails closed: unnamed or unknown immutables, and code that does not match', () => {
    const a = {
      deployedBytecode: '00'.repeat(80),
      immutableReferences: {
        5: [{ start: 4, length: 32 }],
        6: [{ start: 40, length: 32 }],
      },
      immutableNames: { 5: 'implementation' },
    };
    const values = { 5: addrWord(IMPL), 6: addrWord(IMPL) };
    expect(run('SSPVaultFactory', a, values)).toEqual([
      expect.stringMatching(/immutable 6 has no name/),
    ]);
    a.immutableNames[6] = 'backdoor';
    expect(run('SSPVaultFactory', a, values)).toEqual([
      'immutable backdoor is not in the expected table',
    ]);
    expect(
      checkImmutables('SSPVaultFactory', { ok: false }, a, ctx),
    ).toHaveLength(1);
    expect(() =>
      checkImmutables('Nope', { ok: true, named: {} }, a, ctx),
    ).toThrow();
  });
});

describe('build/standard-input.json (when a build exists)', () => {
  const file = path.join(ROOT, 'build', 'standard-input.json');
  it.skipIf(!fs.existsSync(file))(
    'carries every source its own sources import',
    () => {
      const input = JSON.parse(fs.readFileSync(file, 'utf8'));
      const names = new Set(Object.keys(input.sources));
      expect(
        [...names].some((n) => n.startsWith('@openzeppelin/tron-contracts/')),
      ).toBe(true);
      const missing = [];
      for (const [name, { content }] of Object.entries(input.sources)) {
        for (const m of content.matchAll(
          /^\s*import\s+(?:[^"';]*?from\s+)?["']([^"']+)["']\s*;/gm,
        )) {
          const target = m[1].startsWith('.')
            ? path.posix.normalize(
                path.posix.join(path.posix.dirname(name), m[1]),
              )
            : m[1];
          if (!names.has(target)) missing.push(`${name} -> ${target}`);
        }
      }
      expect(missing).toEqual([]);
    },
  );
});
