import { sha256 } from '@noble/hashes/sha2.js';
import { addressFromBytes20, type TronAddress } from '../../src/address.js';
import {
  bytesToBigint,
  concatBytes,
  MAX_UINT256,
  utf8,
} from '../../src/bytes.js';
import { MAX_TVM_AMOUNT, type Call, type Fee, type Op } from '../../src/op.js';
import { encodeTrc20Transfer } from '../../src/abi.js';
import { ZERO_ADDRESS } from '../../src/address.js';

/** Deterministic byte stream: sha256(seed ‖ counter). Reproducible fuzzing. */
export class Rng {
  private counter = 0;
  private readonly seed: Uint8Array;
  private pool: Uint8Array = new Uint8Array(0);

  constructor(seed: string) {
    this.seed = utf8(seed);
  }

  bytes(n: number): Uint8Array {
    while (this.pool.length < n) {
      const c = new Uint8Array(4);
      new DataView(c.buffer).setUint32(0, this.counter++);
      this.pool = concatBytes(this.pool, sha256(concatBytes(this.seed, c)));
    }
    const out = this.pool.slice(0, n);
    this.pool = this.pool.slice(n);
    return out;
  }

  /** Uniform-ish integer in [0, max). */
  int(max: number): number {
    return Number(bytesToBigint(this.bytes(6)) % BigInt(max));
  }

  bool(): boolean {
    return this.int(2) === 1;
  }

  pick<T>(arr: readonly T[]): T {
    return arr[this.int(arr.length)] as T;
  }

  /** Random bigint below 2^bits. */
  bits(bits: number): bigint {
    return (
      bytesToBigint(this.bytes(Math.ceil(bits / 8))) &
      ((1n << BigInt(bits)) - 1n)
    );
  }

  /** Edge-biased uint256. */
  u256(): bigint {
    switch (this.int(8)) {
      case 0:
        return 0n;
      case 1:
        return 1n;
      case 2:
        return MAX_UINT256;
      case 3:
        return 1n << BigInt(this.int(256));
      case 4:
        return this.bits(64);
      default:
        return this.bits(this.int(256) + 1);
    }
  }

  /** Positive edge-biased uint256. */
  u256pos(): bigint {
    const v = this.u256();
    return v === 0n ? 1n : v;
  }

  address(): TronAddress {
    // Never a TVM system address (1..0xffffffff): value transfers to those are
    // invalid Ops (validateCall), and a random 20-byte value is one with
    // negligible probability anyway.
    const b = this.bytes(20);
    if (b.subarray(0, 16).every((x) => x === 0)) b[0] = 1;
    return addressFromBytes20(b);
  }

  /** Positive TRX / TRC-10 amount (the TVM caps these at int64). */
  amount(): bigint {
    return (this.u256pos() % MAX_TVM_AMOUNT) + 1n;
  }
}

export function randomCall(rng: Rng): Call {
  switch (rng.int(5)) {
    case 0: // TRX
      return {
        to: rng.address(),
        value: rng.amount(),
        data: new Uint8Array(0),
        tokenId: 0n,
        tokenValue: 0n,
      };
    case 1: // TRC-20 transfer
      return {
        to: rng.address(),
        value: 0n,
        data: encodeTrc20Transfer(rng.address(), rng.u256()),
        tokenId: 0n,
        tokenValue: 0n,
      };
    case 2: // TRC-10
      return {
        to: rng.address(),
        value: 0n,
        data: new Uint8Array(0),
        // a transferable TRC-10 id: 1,000,000 < id < 2^63
        tokenId: 1_000_001n + (rng.u256pos() % (MAX_TVM_AMOUNT - 1_000_000n)),
        tokenValue: rng.amount(),
      };
    default: // arbitrary call
      return {
        to: rng.address(),
        value: rng.bool() ? 0n : rng.amount(),
        data: rng.bytes(rng.int(200)),
        tokenId: 0n,
        tokenValue: 0n,
      };
  }
}

export function randomFee(rng: Rng): Fee {
  if (rng.int(3) === 0) {
    return { token: ZERO_ADDRESS, amount: 0n, recipient: ZERO_ADDRESS };
  }
  const trx = rng.bool();
  return {
    token: trx ? ZERO_ADDRESS : rng.address(),
    amount: trx ? rng.amount() : rng.u256pos(),
    recipient: rng.address(),
  };
}

export function randomOp(rng: Rng, maxCalls = 16): Op {
  const n = rng.int(maxCalls + 1);
  return {
    calls: Array.from({ length: n }, () => randomCall(rng)),
    nonce: rng.u256(),
    deadline: rng.u256(),
    fee: randomFee(rng),
  };
}
