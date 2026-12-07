// Pure decision logic of scripts/deploy.mjs (no I/O), unit-tested offline in
// test-unit/deploy-checks.test.mjs.

const strip0x = (h) => (h ?? '').replace(/^0x/i, '').toLowerCase();

/**
 * Compare on-chain runtime code with the build. Bytes inside the compiler's immutable references are
 * masked; every occurrence of one immutable must carry the same value. Returns the immutable values
 * by AST id (`values`) and, when the artifact names them, by variable name (`named`).
 */
export function compareRuntime(onChainHex, artifact) {
  const want = Buffer.from(strip0x(artifact.deployedBytecode), 'hex');
  const got = Buffer.from(strip0x(onChainHex), 'hex');
  if (got.length !== want.length)
    return {
      ok: false,
      reason: `runtime is ${got.length} bytes, build is ${want.length}`,
    };
  const masked = new Uint8Array(want.length);
  const values = {};
  for (const [id, refs] of Object.entries(artifact.immutableReferences)) {
    for (const { start, length } of refs) {
      masked.fill(1, start, start + length);
      const v = got.subarray(start, start + length).toString('hex');
      if (values[id] !== undefined && values[id] !== v)
        return {
          ok: false,
          reason: `immutable ${id} differs between its occurrences`,
        };
      values[id] = v;
    }
  }
  for (let i = 0; i < want.length; i++)
    if (!masked[i] && got[i] !== want[i])
      return {
        ok: false,
        reason: `runtime differs from the build at byte ${i}`,
      };
  const named = {};
  for (const [id, v] of Object.entries(values)) {
    const name = artifact.immutableNames?.[id];
    if (name !== undefined) {
      if (named[name] !== undefined)
        return { ok: false, reason: `two immutables are named ${name}` };
      named[name] = v;
    }
  }
  return { ok: true, values, named };
}

/** An OpenZeppelin ShortString: the UTF-8 bytes left-aligned, the length in the last byte. */
export function shortString(text) {
  const b = Buffer.from(text, 'utf8');
  if (b.length > 31) throw new Error('not a short string');
  const w = Buffer.alloc(32);
  b.copy(w);
  w[31] = b.length;
  return w.toString('hex');
}

const WORD = /^[0-9a-f]{64}$/;

/** A 32-byte word must hold exactly this value. */
const word = (expected) => (v) =>
  v === strip0x(expected) ? null : `is 0x${v}, expected 0x${strip0x(expected)}`;

/**
 * An address immutable: the low 20 bytes must be the address. The 12 bytes above it are not compared
 * (the TVM leaves its 0x41 prefix there after some opcodes, and Solidity masks them on every read).
 */
const address = (expected20) => (v) => {
  const want = strip0x(expected20);
  if (!/^[0-9a-f]{40}$/.test(want))
    return `has no expected address to compare with`;
  return v.slice(24) === want
    ? null
    : `is 0x${v.slice(24)}, expected 0x${want}`;
};

/** `block.chainid` at deployment: its low 4 bytes are the TIP-712 chain id. */
const chainIdWord = (chainId) => (v) =>
  (BigInt('0x' + v) & 0xffffffffn) === BigInt(chainId)
    ? null
    : `has low 4 bytes 0x${v.slice(-8)}, expected chain id ${chainId}`;

/**
 * What every immutable of a deployed production contract must hold. `ctx`:
 * `{ chainId, implementation, factory, domainSeparator, hashedName, hashedVersion }` — 0x-hex
 * 20-byte addresses, 0x-hex 32-byte hashes (the domain separator is the IMPLEMENTATION's own).
 */
export function expectedImmutables(contractName, ctx) {
  switch (contractName) {
    case 'SSPVault':
      return {
        _implementation: address(ctx.implementation),
        _cachedThis: address(ctx.implementation),
        _cachedChainId: chainIdWord(ctx.chainId),
        _cachedDomainSeparator: word(ctx.domainSeparator),
        _hashedName: word(ctx.hashedName),
        _hashedVersion: word(ctx.hashedVersion),
        _name: word(shortString('SSP Vault')),
        _version: word(shortString('1')),
      };
    case 'SSPVaultFactory':
      return { implementation: address(ctx.implementation) };
    case 'SSPSponsor':
      return { factory: address(ctx.factory) };
    default:
      throw new Error(`no immutable table for ${contractName}`);
  }
}

/**
 * Check the immutable values `compareRuntime` read from the chain against `expectedImmutables`.
 * Fails closed: an immutable the artifact does not name, one this table does not know, or one that
 * is missing on chain is an error. Returns a list of problems (empty = all good).
 */
export function checkImmutables(contractName, cmp, artifact, ctx) {
  if (!cmp?.ok) return ['the runtime code does not match the build'];
  const problems = [];
  const expected = expectedImmutables(contractName, ctx);
  const ids = Object.keys(artifact.immutableReferences ?? {});
  for (const id of ids) {
    const name = artifact.immutableNames?.[id];
    if (name === undefined) {
      problems.push(
        `immutable ${id} has no name (rebuild with the current scripts/compile.mjs)`,
      );
      continue;
    }
    if (!Object.hasOwn(expected, name))
      problems.push(`immutable ${name} is not in the expected table`);
  }
  for (const [name, check] of Object.entries(expected)) {
    const v = cmp.named?.[name];
    if (v === undefined) {
      problems.push(`immutable ${name} is not in the on-chain code`);
      continue;
    }
    if (!WORD.test(v)) {
      problems.push(`immutable ${name} is not a 32-byte word`);
      continue;
    }
    const why = check(v);
    if (why) problems.push(`immutable ${name} ${why}`);
  }
  return problems;
}

export const PENDING_KNOWN_WAIT_MS = 10 * 60_000;
export const PENDING_UNKNOWN_WAIT_MS = 2 * 60_000;

/**
 * What to do with a transaction an interrupted run recorded as pending.
 * - `info` (gettransactioninfobyid has it): `'settle'` — read its receipt.
 * - `known` (gettransactionbyid has it, i.e. it is in a block) but no info: NEVER run the step again;
 *   the transaction may well have executed, and re-running would deploy a second contract.
 *   `'wait'` while it is young, `'stuck'` afterwards (a human has to look).
 * - neither: `'wait'` until it must have expired (transactions live 60 s), then `'expired'` — only
 *   then is it safe to run the step again.
 */
export function pendingVerdict({ hasInfo, known, ageMs }) {
  if (hasInfo) return 'settle';
  if (!Number.isFinite(ageMs)) return 'stuck';
  if (known) return ageMs < PENDING_KNOWN_WAIT_MS ? 'wait' : 'stuck';
  return ageMs < PENDING_UNKNOWN_WAIT_MS ? 'wait' : 'expired';
}
