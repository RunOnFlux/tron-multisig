import { describe, expect, it } from 'vitest';
import { toHex41, ZERO_ADDRESS } from '../src/address.js';
import { decodeRevert, encodeTrc20Transfer, selector } from '../src/abi.js';
import { concatBytes, hexToBytes, utf8 } from '../src/bytes.js';
import { buildOp, trc10TransferCall, trc20TransferCall } from '../src/calls.js';
import { decodeOpForDisplay, type DisplayOptions } from '../src/display.js';
import { isTronMultisigError, PolicyError, RpcError } from '../src/errors.js';
import {
  isValidTrc10TokenId,
  MAX_TVM_AMOUNT,
  TRC10_TOKEN_ID_FLOOR,
  validateCall,
  validateOpForVault,
  type Call,
  type Op,
} from '../src/op.js';
import { TronHttpClient, type FetchLike } from '../src/rpc.js';
import { localSigner } from '../src/sign.js';
import {
  parseSignedOp,
  signedOpToJson,
  verifySignedOp,
} from '../src/signed.js';
import { opDigest, opTypedData } from '../src/tip712.js';
import {
  buildConfig,
  configHash,
  deriveVault,
  packSigners,
  unpackSigners,
  validateConfig,
} from '../src/vault.js';
import { fixture, LOCAL } from './helpers/fixture.js';
import { testKey } from './helpers/oracle.js';

/* Regression tests for the 2026-11 SDK review (F1–F6). */

const code = (fn: () => unknown): string | null => {
  try {
    fn();
    return null;
  } catch (e) {
    return isTronMultisigError(e) ? e.code : 'OTHER';
  }
};

const K1 = localSigner(testKey(1)).address;
const K2 = localSigner(testKey(2)).address;
const TO = 'TNUC9Qb1rRpS5CbWLmNMxXBjyFoydXjWFR';
const USDT = LOCAL.usdt!;

describe('F1: address(0) is never a vault signer', () => {
  // SSPVault._requireConfig walks the list with prev = 0 and reverts BadConfig
  // on `signer <= prev`: a vault derived from such a config can never execute.
  it('validateConfig / buildConfig / configHash / deriveVault refuse it', () => {
    expect(
      code(() => validateConfig({ signers: [ZERO_ADDRESS], threshold: 1 })),
    ).toBe('INVALID_CONFIG');
    expect(
      code(() => validateConfig({ signers: [ZERO_ADDRESS, K1], threshold: 1 })),
    ).toBe('INVALID_CONFIG');
    expect(code(() => buildConfig([K1, ZERO_ADDRESS], 1))).toBe(
      'INVALID_CONFIG',
    );
    expect(code(() => buildConfig(['0x' + '00'.repeat(20), K1], 1))).toBe(
      'INVALID_CONFIG',
    );
    expect(code(() => configHash([ZERO_ADDRESS, K1], 1))).toBe(
      'INVALID_CONFIG',
    );
    expect(
      code(() =>
        deriveVault(LOCAL, { signers: [ZERO_ADDRESS, K1], threshold: 1 }),
      ),
    ).toBe('INVALID_CONFIG');
    // unchanged for real signers
    expect(buildConfig([K1, K2], 2).signers).toHaveLength(2);
  });

  it('a signed op naming address(0) as a signer does not parse or verify', () => {
    const f = fixture([1, 2], 2);
    const json = signedOpToJson(f.signed);
    const withZero = { ...json, signers: [ZERO_ADDRESS, ...json.signers] };
    expect(code(() => parseSignedOp(JSON.stringify(withZero)))).toBe(
      'INVALID_CONFIG',
    );
    expect(
      code(() =>
        verifySignedOp(
          {
            ...f.signed,
            config: {
              signers: [ZERO_ADDRESS, ...f.signed.config.signers],
              threshold: 2,
            },
          },
          LOCAL,
        ),
      ),
    ).toBe('INVALID_CONFIG');
  });

  it('packed signers starting with 20 zero bytes do not validate', () => {
    const packed = concatBytes(new Uint8Array(20), packSigners([K1]));
    expect(
      code(() =>
        validateConfig({ signers: unpackSigners(packed), threshold: 1 }),
      ),
    ).toBe('INVALID_CONFIG');
  });
});

describe('F2: validateOpForVault needs the canonical vault', () => {
  const f = fixture([1, 2], 2);
  const vault = f.vault.address;
  const selfPay: Op = {
    calls: [
      {
        to: vault,
        value: 5n,
        data: new Uint8Array(0),
        tokenId: 0n,
        tokenValue: 0n,
      },
    ],
    nonce: 1n,
    deadline: 2n,
    fee: { token: ZERO_ADDRESS, amount: 0n, recipient: ZERO_ADDRESS },
  };

  it('throws INVALID_INPUT for a vault that is not canonical base58', () => {
    expect(code(() => validateOpForVault(selfPay, vault))).toBe('INVALID_OP');
    for (const bad of [
      toHex41(vault),
      '0x' + toHex41(vault).slice(2),
      vault.toLowerCase(),
      '',
      undefined,
      null,
      7,
    ]) {
      expect(
        code(() => validateOpForVault(selfPay, bad as unknown as string)),
      ).toBe('INVALID_INPUT');
      // ... even for an op that is otherwise fine
      expect(
        code(() => validateOpForVault(f.op, bad as unknown as string)),
      ).toBe('INVALID_INPUT');
    }
    expect(code(() => validateOpForVault(f.op, vault))).toBeNull();
  });

  it('opDigest / opTypedData refuse an op the vault rejects for its own address', () => {
    expect(code(() => opDigest(LOCAL.chainId, vault, selfPay))).toBe(
      'INVALID_OP',
    );
    expect(code(() => opTypedData(LOCAL.chainId, vault, selfPay))).toBe(
      'INVALID_OP',
    );
    const feeToVault: Op = {
      ...f.op,
      fee: { token: ZERO_ADDRESS, amount: 1n, recipient: vault },
    };
    expect(code(() => opDigest(LOCAL.chainId, vault, feeToVault))).toBe(
      'INVALID_OP',
    );
    // the same op is fine for ANOTHER vault, and valid digests are unchanged
    const other = fixture([3, 4], 2).vault.address;
    expect(opDigest(LOCAL.chainId, other, selfPay)).toHaveLength(32);
    expect(opDigest(LOCAL.chainId, vault, f.op)).toEqual(f.digest);
  });
});

describe('F3: TRC-20 transfers to address(0) or to the token contract', () => {
  const vault = fixture([1, 2], 2).vault.address;
  const rawTransfer = (to: string): Call => ({
    to: USDT,
    value: 0n,
    data: encodeTrc20Transfer(to, 5n),
    tokenId: 0n,
    tokenValue: 0n,
  });
  const opOf = (c: Call): Op =>
    buildOp({ calls: [c], nonce: 1n, deadline: 1_100n });
  const base: Omit<DisplayOptions, 'policy'> = {
    vault,
    now: 1_000n,
    feeCollector: null,
    feeCeilings: [],
    tokens: [{ address: USDT, symbol: 'USDT', decimals: 6 }],
  };

  it('trc20TransferCall refuses both (any spelling)', () => {
    expect(code(() => trc20TransferCall(USDT, ZERO_ADDRESS, 5n))).toBe(
      'INVALID_INPUT',
    );
    expect(
      code(() => trc20TransferCall(USDT, '0x' + '00'.repeat(20), 5n)),
    ).toBe('INVALID_INPUT');
    expect(code(() => trc20TransferCall(USDT, USDT, 5n))).toBe('INVALID_INPUT');
    expect(code(() => trc20TransferCall(USDT, toHex41(USDT), 5n))).toBe(
      'INVALID_INPUT',
    );
    expect(trc20TransferCall(USDT, TO, 5n).to).toBe(USDT);
  });

  it('the enterprise policy displays them with a warning (never throws)', () => {
    const zero = decodeOpForDisplay(opOf(rawTransfer(ZERO_ADDRESS)), {
      ...base,
      policy: 'enterprise',
    });
    expect(zero.calls[0]).toMatchObject({
      kind: 'trc20Transfer',
      to: ZERO_ADDRESS,
    });
    expect(zero.warnings).toEqual([
      { code: 'TRC20_TRANSFER_TO_ZERO_ADDRESS', index: 0 },
    ]);
    const self = decodeOpForDisplay(opOf(rawTransfer(USDT)), {
      ...base,
      policy: 'enterprise',
    });
    expect(self.warnings).toEqual([
      { code: 'TRC20_TRANSFER_TO_TOKEN_CONTRACT', index: 0 },
    ]);
    const fine = decodeOpForDisplay(opOf(rawTransfer(TO)), {
      ...base,
      policy: 'enterprise',
    });
    expect(fine.warnings).toEqual([]);
  });

  it('the consumer policy refuses them', () => {
    for (const to of [ZERO_ADDRESS, USDT]) {
      try {
        decodeOpForDisplay(opOf(rawTransfer(to)), {
          ...base,
          policy: 'consumer',
        });
        expect.unreachable();
      } catch (e) {
        expect(e).toBeInstanceOf(PolicyError);
        expect((e as PolicyError).reason).toBe(
          'TRANSFER_RECIPIENT_NOT_ALLOWED',
        );
        expect((e as PolicyError).callIndex).toBe(0);
      }
    }
    expect(
      decodeOpForDisplay(opOf(rawTransfer(TO)), { ...base, policy: 'consumer' })
        .warnings,
    ).toEqual([]);
  });
});

describe('F4: TRC-10 token id range (1,000,000 < id < 2^63)', () => {
  const trc10 = (tokenId: bigint): Call => ({
    to: TO,
    value: 0n,
    data: new Uint8Array(0),
    tokenId,
    tokenValue: 1n,
  });

  it('validateCall mirrors tron-solc transferToken', () => {
    expect(TRC10_TOKEN_ID_FLOOR).toBe(1_000_000n);
    for (const bad of [
      1n,
      5n,
      1_000_000n,
      MAX_TVM_AMOUNT + 1n,
      1n << 64n,
      1n << 200n,
    ]) {
      expect(isValidTrc10TokenId(bad)).toBe(false);
      expect(code(() => validateCall(trc10(bad)))).toBe('INVALID_OP');
      expect(code(() => trc10TransferCall(TO, bad, 1n))).toBe('INVALID_OP');
    }
    for (const good of [1_000_001n, 1_002_000n, MAX_TVM_AMOUNT]) {
      expect(isValidTrc10TokenId(good)).toBe(true);
      expect(code(() => validateCall(trc10(good)))).toBeNull();
    }
  });
});

describe('F5: decodeRevert knows every custom error of the contracts', () => {
  it('BadEnergyCap and the OpenZeppelin errors reachable from them', () => {
    for (const sig of [
      'BadEnergyCap()',
      'Create2EmptyBytecode()',
      'InvalidShortString()',
    ]) {
      expect(decodeRevert(selector(sig))).toEqual({
        kind: 'custom',
        name: sig.slice(0, sig.indexOf('(')),
        signature: sig,
        args: [],
      });
    }
    const word = (n: number): Uint8Array => {
      const w = new Uint8Array(32);
      w[31] = n;
      return w;
    };
    const text = new Uint8Array(32);
    text.set(utf8('abc'));
    const r = decodeRevert(
      concatBytes(selector('StringTooLong(string)'), word(32), word(3), text),
    );
    expect(r).toMatchObject({ kind: 'custom', name: 'StringTooLong' });
    expect(r.kind === 'custom' && r.args[0]).toEqual(utf8('abc'));
    expect(decodeRevert(hexToBytes('deadbeef')).kind).toBe('unknown');
  });
});

describe('F6: a contract receipt without a result is not a success', () => {
  const txid = 'ab'.repeat(32);
  const client = (info: Record<string, unknown>): TronHttpClient => {
    const fetch: FetchLike = () =>
      Promise.resolve({
        ok: true,
        status: 200,
        text: () => Promise.resolve(JSON.stringify({ id: txid, ...info })),
      });
    return new TronHttpClient('http://n', fetch);
  };
  const refused = async (p: Promise<unknown>): Promise<void> => {
    await expect(p).rejects.toBeInstanceOf(RpcError);
    await expect(p).rejects.toThrow(/has no result/);
  };

  it('a plain transfer receipt (no contract trace) still reads SUCCESS', async () => {
    for (const info of [
      { blockNumber: 5, contractResult: [''], receipt: { net_usage: 268 } },
      { blockNumber: 5, receipt: { net_fee: 100000 } },
      { blockNumber: 5 },
    ]) {
      const r = await client(info).getTransactionInfo(txid);
      expect(r!.result).toBe('SUCCESS');
      expect(r!.revert).toBeNull();
    }
  });

  it('any trace of contract execution without receipt.result is refused', async () => {
    for (const info of [
      { receipt: { energy_usage_total: 5 } },
      { receipt: { energy_usage: 5 } },
      { receipt: { origin_energy_usage: 5 } },
      { receipt: { energy_fee: 100 } },
      { receipt: { result: '', energy_fee: 100 } },
      { contract_address: '41' + '11'.repeat(20), receipt: { net_usage: 1 } },
      { contractResult: ['00'.repeat(32)], receipt: {} },
      { log: [], receipt: {} },
      { internal_transactions: [] },
    ]) {
      await refused(client(info).getTransactionInfo(txid));
    }
    await expect(
      client({ receipt: { result: 7 } }).getTransactionInfo(txid),
    ).rejects.toBeInstanceOf(RpcError);
  });

  it('expectContract refuses a bare receipt; waitForTransaction forwards it', async () => {
    const bare = client({ blockNumber: 5, receipt: { net_usage: 268 } });
    await refused(bare.getTransactionInfo(txid, { expectContract: true }));
    await refused(
      bare.waitForTransaction(txid, {
        sleep: () => Promise.resolve(),
        expectContract: true,
      }),
    );
    expect(
      (await bare.waitForTransaction(txid, { sleep: () => Promise.resolve() }))
        .result,
    ).toBe('SUCCESS');
    const ok = client({
      receipt: { result: 'SUCCESS', energy_usage_total: 5 },
    });
    expect(
      (await ok.getTransactionInfo(txid, { expectContract: true }))!.result,
    ).toBe('SUCCESS');
    const failed = client({
      result: 'FAILED',
      receipt: { result: 'OUT_OF_ENERGY', energy_usage_total: 5 },
    });
    expect(
      (await failed.getTransactionInfo(txid, { expectContract: true }))!.result,
    ).toBe('OUT_OF_ENERGY');
  });
});
