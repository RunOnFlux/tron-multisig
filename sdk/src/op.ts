import {
  addressToBytes20,
  addressToBytes21,
  parseAddress,
  ZERO_ADDRESS,
  type TronAddress,
} from './address.js';
import { hexToBytes, isArray, MAX_UINT256, parseHex0x, to0x } from './bytes.js';
import { invalidInput, invalidOp } from './errors.js';
import { expectKeys, parseDecimal, parseJsonAddress } from './json.js';

/** Maximum calls in one Op (the vault's `MAX_CALLS`). */
export const MAX_CALLS = 16;

/** TVM TRX / TRC-10 amounts are int64 (the vault's `MAX_TVM_AMOUNT`). */
export const MAX_TVM_AMOUNT = (1n << 63n) - 1n;
/** Addresses 1..0xffffffff are TVM precompiles / system addresses (the vault's `PRECOMPILE_BOUND`). */
export const PRECOMPILE_BOUND = 0xffffffffn;
/**
 * TRC-10 token ids are int64 values strictly above this (ids up to 1,000,000
 * are reserved): `TRC10_TOKEN_ID_FLOOR < tokenId ≤ MAX_TVM_AMOUNT`. tron-solc's
 * `transferToken` reverts on anything else, so the vault can never execute it.
 */
export const TRC10_TOKEN_ID_FLOOR = 1_000_000n;

/** Whether `tokenId` is a TRC-10 id the TVM can transfer (1,000,000 < id < 2^63). */
export function isValidTrc10TokenId(tokenId: bigint): boolean {
  return (
    typeof tokenId === 'bigint' &&
    tokenId > TRC10_TOKEN_ID_FLOOR &&
    tokenId <= MAX_TVM_AMOUNT
  );
}

function uint160(address: TronAddress): bigint {
  let x = 0n;
  for (const b of addressToBytes20(address)) x = (x << 8n) | BigInt(b);
  return x;
}

/**
 * Whether `to` is address(0) or a TVM system / precompile address
 * (1..`PRECOMPILE_BOUND`). None of them holds code a vault call could reach.
 */
export function isSystemAddress(to: TronAddress): boolean {
  return uint160(to) <= PRECOMPILE_BOUND;
}

/**
 * Mirrors `SSPVault._isHaltingTransfer` (minus the vault-self case, which
 * needs the vault — see `validateOpForVault`): a TRX / TRC-10 amount above
 * int64 or a transfer to a precompile makes java-tron THROW instead of fail
 * the call, burning the whole energy limit, so the vault refuses them.
 */
export function isHaltingRecipient(to: TronAddress, amount: bigint): boolean {
  if (amount > MAX_TVM_AMOUNT) return true;
  const u = uint160(to);
  return u !== 0n && u <= PRECOMPILE_BOUND;
}

/** Fee token meaning "TRX" (`address(0)`). */
export const TRX_FEE_TOKEN: TronAddress = ZERO_ADDRESS;

/**
 * One outgoing action. Exactly the `Call` struct of `ISSPVault.sol`:
 * - plain TRX: `data` empty, `value > 0`, `tokenId = tokenValue = 0`;
 * - TRC-20 / contract call: `data` = calldata, `value` = TRX attached, `tokenId = tokenValue = 0`;
 * - TRC-10: `tokenValue > 0`, `tokenId ≠ 0`, `data` empty, `value = 0`.
 */
export interface Call {
  readonly to: TronAddress;
  /** TRX in sun. */
  readonly value: bigint;
  readonly data: Uint8Array;
  /** TRC-10 token id; 0 = none. */
  readonly tokenId: bigint;
  /** TRC-10 amount. */
  readonly tokenValue: bigint;
}

/**
 * Network fee paid by the vault in the same transaction, BEFORE the calls
 * (an Op whose fee cannot be paid reverts before any call runs).
 */
export interface Fee {
  /** `TRX_FEE_TOKEN` (`address(0)`) = TRX; otherwise a TRC-20 contract. */
  readonly token: TronAddress;
  /** 0 = no fee (self-submitted ops). */
  readonly amount: bigint;
  readonly recipient: TronAddress;
}

/** A signed vault operation (TIP-712 `Op`). All integers are `bigint`. */
export interface Op {
  readonly calls: readonly Call[];
  /** Unordered (Permit2-style bitmap) nonce. */
  readonly nonce: bigint;
  /** Unix **seconds**. */
  readonly deadline: bigint;
  readonly fee: Fee;
}

function checkU256(v: unknown, what: string): void {
  if (typeof v !== 'bigint' || v < 0n || v > MAX_UINT256) {
    throw invalidOp(`${what} must be a uint256 bigint`);
  }
}

function checkAddress(v: unknown, what: string): void {
  if (typeof v !== 'string')
    throw invalidOp(`${what} must be a base58 address`);
  try {
    addressToBytes21(v);
  } catch {
    throw invalidOp(`${what} is not a valid TRON address`);
  }
}

/**
 * Validate one call against the vault's rules (the same checks the contract
 * enforces, so an invalid call can never be signed):
 * - `tokenValue > 0` ⇒ `tokenId ≠ 0`, `data` empty and `value = 0`, and
 *   `tokenId` a transferable TRC-10 id (`isValidTrc10TokenId`);
 * - `tokenValue = 0` ⇒ `tokenId = 0`;
 * - no TRX / TRC-10 above int64 or to a system address (the vault reverts
 *   `BadCall`; java-tron would halt);
 * - no calldata to address(0) or a system address: they hold no code, and the
 *   vault reverts `BadCall` for any call with calldata to a code-less target
 *   (a TVM CALL to such an account would otherwise "succeed" doing nothing).
 * And one rule stricter than the vault (it would execute it):
 * - no TRX / TRC-10 transfer to address(0), TRON's burn address — a missing
 *   recipient must never silently become a burn.
 */
export function validateCall(c: Call, index = 0): void {
  const at = `calls[${index}]`;
  if (typeof c !== 'object' || c === null)
    throw invalidOp(`${at} must be an object`);
  checkAddress(c.to, `${at}.to`);
  checkU256(c.value, `${at}.value`);
  if (!(c.data instanceof Uint8Array))
    throw invalidOp(`${at}.data must be bytes`);
  checkU256(c.tokenId, `${at}.tokenId`);
  checkU256(c.tokenValue, `${at}.tokenValue`);
  if (c.tokenValue > 0n) {
    if (c.tokenId === 0n)
      throw invalidOp(`${at}: TRC-10 call needs tokenId ≠ 0`);
    if (c.data.length !== 0)
      throw invalidOp(`${at}: TRC-10 call must have empty data`);
    if (c.value !== 0n) throw invalidOp(`${at}: TRC-10 call must have value 0`);
    if (!isValidTrc10TokenId(c.tokenId)) {
      throw invalidOp(
        `${at}: TRC-10 tokenId must be in 1,000,001..2^63-1 (the vault's transferToken reverts otherwise)`,
      );
    }
  } else if (c.tokenId !== 0n) {
    throw invalidOp(`${at}: tokenId must be 0 when tokenValue is 0`);
  }
  // The vault reverts BadCall for these (they would halt the TVM otherwise).
  if (c.tokenValue > 0n && isHaltingRecipient(c.to, c.tokenValue)) {
    throw invalidOp(`${at}: TRC-10 amount above int64 or to a system address`);
  }
  if (c.value > 0n && isHaltingRecipient(c.to, c.value)) {
    throw invalidOp(`${at}: TRX amount above int64 or to a system address`);
  }
  if ((c.value > 0n || c.tokenValue > 0n) && c.to === ZERO_ADDRESS) {
    throw invalidOp(`${at}: TRX / TRC-10 transfer to address(0) (a burn)`);
  }
  if (c.data.length > 0 && isSystemAddress(c.to)) {
    throw invalidOp(
      `${at}: calldata to address(0) or a system address (no code: the vault reverts BadCall)`,
    );
  }
}

/**
 * Validate an Op's shape and the vault's semantic rules: at most
 * `MAX_CALLS` calls, every call valid (`validateCall`), every integer a
 * uint256, every address valid, and a non-zero fee recipient whenever the fee
 * amount is non-zero (the vault reverts `FeeFailed` otherwise).
 */
export function validateOp(op: Op): void {
  if (typeof op !== 'object' || op === null)
    throw invalidOp('op must be an object');
  if (!isArray(op.calls)) throw invalidOp('op.calls must be an array');
  if (op.calls.length > MAX_CALLS) {
    throw invalidOp(`op has more than ${MAX_CALLS} calls`);
  }
  // An index loop, not forEach: a sparse array's holes must fail here as
  // `INVALID_OP` rather than be skipped and crash a later map/spread.
  for (let i = 0; i < op.calls.length; i++) {
    validateCall(op.calls[i] as Call, i);
  }
  checkU256(op.nonce, 'nonce');
  checkU256(op.deadline, 'deadline');
  if (typeof op.fee !== 'object' || op.fee === null) {
    throw invalidOp('op.fee must be an object');
  }
  checkAddress(op.fee.token, 'fee.token');
  checkU256(op.fee.amount, 'fee.amount');
  checkAddress(op.fee.recipient, 'fee.recipient');
  if (op.fee.amount > 0n && op.fee.recipient === ZERO_ADDRESS) {
    throw invalidOp('fee.recipient must not be address(0) when fee.amount > 0');
  }
  if (
    op.fee.amount > 0n &&
    op.fee.token === ZERO_ADDRESS &&
    isHaltingRecipient(op.fee.recipient, op.fee.amount)
  ) {
    throw invalidOp('TRX fee above int64 or to a system address');
  }
}

/**
 * The vault-dependent rules of `SSPVault` on top of `validateOp`: no TRX or
 * TRC-10 transfer to the vault itself (java-tron would halt; the vault
 * reverts `BadCall`) and no fee paid to the vault itself (`FeeFailed`).
 * `vault` must be the canonical base58 address (`INVALID_INPUT` otherwise).
 */
export function validateOpForVault(op: Op, vault: TronAddress): void {
  // The checks below compare canonical base58 strings: any other spelling of
  // the vault (hex, undefined) would silently match nothing.
  if (typeof vault !== 'string') {
    throw invalidInput('vault must be a canonical base58 TRON address');
  }
  try {
    addressToBytes21(vault);
  } catch {
    throw invalidInput('vault must be a canonical base58 TRON address');
  }
  validateOp(op);
  op.calls.forEach((c, i) => {
    if (c.to === vault && (c.value > 0n || c.tokenValue > 0n)) {
      throw invalidOp(`calls[${i}]: TRX / TRC-10 transfer to the vault itself`);
    }
  });
  if (op.fee.amount > 0n && op.fee.recipient === vault) {
    throw invalidOp('fee.recipient must not be the vault itself');
  }
}

// ------------------------------------------------------------------ normalization

/** Integer input accepted by `normalizeOp`: bigint, safe integer, or decimal string. */
export type IntegerInput = bigint | number | string;

export interface CallInput {
  /** base58, `41…` hex or `0x…` 20-byte hex. Required: never defaulted. */
  readonly to: string;
  readonly value?: IntegerInput;
  /** bytes or hex (optional `0x`). */
  readonly data?: Uint8Array | string;
  readonly tokenId?: IntegerInput;
  readonly tokenValue?: IntegerInput;
}

/**
 * `token` and `recipient` may only be omitted for a zero fee: a non-zero fee
 * must name both (a missing token never silently becomes TRX, a missing
 * recipient never address(0)).
 */
export interface FeeInput {
  readonly token?: string;
  readonly amount?: IntegerInput;
  readonly recipient?: string;
}

export interface OpInput {
  readonly calls: readonly CallInput[];
  readonly nonce: IntegerInput;
  readonly deadline: IntegerInput;
  /** Omitted = no fee (TRX token, amount 0, recipient address(0)). */
  readonly fee?: FeeInput;
}

function toBig(v: IntegerInput | undefined, what: string): bigint {
  if (v === undefined) return 0n;
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v))
      throw invalidOp(`${what} must be a safe integer`);
    return BigInt(v);
  }
  if (typeof v === 'string' && /^(0|[1-9][0-9]*)$/.test(v)) return BigInt(v);
  throw invalidOp(`${what} must be a non-negative integer`);
}

function toAddr(v: string | undefined, what: string): TronAddress {
  if (v === undefined) return ZERO_ADDRESS;
  return toRequiredAddr(v, what);
}

function toRequiredAddr(v: unknown, what: string): TronAddress {
  if (typeof v !== 'string') throw invalidOp(`${what} is required`);
  try {
    return parseAddress(v);
  } catch {
    throw invalidOp(`${what} is not a valid TRON address`);
  }
}

function toData(v: Uint8Array | string | undefined, what: string): Uint8Array {
  if (v === undefined) return new Uint8Array(0);
  if (v instanceof Uint8Array) return Uint8Array.from(v);
  try {
    return hexToBytes(v);
  } catch {
    throw invalidOp(`${what} must be bytes or hex`);
  }
}

/**
 * Build a canonical, validated, frozen `Op` from loosely typed input: any
 * unambiguous address spelling becomes base58, integers become `bigint`, hex
 * becomes bytes (copied). Throws `INVALID_OP` on anything the vault would reject.
 */
export function normalizeOp(input: OpInput): Op {
  if (typeof input !== 'object' || input === null)
    throw invalidOp('op must be an object');
  if (!isArray(input.calls)) throw invalidOp('op.calls must be an array');
  const calls = input.calls.map((c, i) => {
    if (typeof c !== 'object' || c === null) {
      throw invalidOp(`calls[${i}] must be an object`);
    }
    return Object.freeze({
      // Required: a missing `to` must never become address(0) (a burn).
      to: toRequiredAddr(c.to, `calls[${i}].to`),
      value: toBig(c.value, `calls[${i}].value`),
      data: toData(c.data, `calls[${i}].data`),
      tokenId: toBig(c.tokenId, `calls[${i}].tokenId`),
      tokenValue: toBig(c.tokenValue, `calls[${i}].tokenValue`),
    });
  });
  const fee = input.fee ?? {};
  if (typeof fee !== 'object' || fee === null) {
    throw invalidOp('op.fee must be an object');
  }
  const feeAmount = toBig(fee.amount, 'fee.amount');
  if (
    feeAmount > 0n &&
    (fee.token === undefined || fee.recipient === undefined)
  ) {
    throw invalidOp('a non-zero fee must name its token and recipient');
  }
  const op: Op = Object.freeze({
    calls: Object.freeze(calls),
    nonce: toBig(input.nonce, 'nonce'),
    deadline: toBig(input.deadline, 'deadline'),
    fee: Object.freeze({
      token: toAddr(fee.token, 'fee.token'),
      amount: feeAmount,
      recipient: toAddr(fee.recipient, 'fee.recipient'),
    }),
  });
  validateOp(op);
  return op;
}

// ------------------------------------------------------------------ JSON

/** JSON wire form: decimal-string integers, base58 addresses, `0x` lowercase hex data. */
export interface CallJson {
  readonly to: string;
  readonly value: string;
  readonly data: string;
  readonly tokenId: string;
  readonly tokenValue: string;
}

export interface FeeJson {
  readonly token: string;
  readonly amount: string;
  readonly recipient: string;
}

export interface OpJson {
  readonly calls: readonly CallJson[];
  readonly nonce: string;
  readonly deadline: string;
  readonly fee: FeeJson;
}

/** Op → JSON object (fixed key order). */
export function opToJson(op: Op): OpJson {
  validateOp(op);
  return {
    calls: op.calls.map((c) => ({
      to: c.to,
      value: c.value.toString(),
      data: to0x(c.data),
      tokenId: c.tokenId.toString(),
      tokenValue: c.tokenValue.toString(),
    })),
    nonce: op.nonce.toString(),
    deadline: op.deadline.toString(),
    fee: {
      token: op.fee.token,
      amount: op.fee.amount.toString(),
      recipient: op.fee.recipient,
    },
  };
}

/**
 * Strict JSON → Op. Only the canonical wire form is accepted (exact key sets,
 * canonical decimal strings, lowercase `0x` hex, base58 addresses), so
 * `opToJson(opFromJson(x))` reproduces `x` exactly. The result is validated
 * with `validateOp`.
 */
export function opFromJson(json: unknown): Op {
  const o = expectKeys(json, ['calls', 'nonce', 'deadline', 'fee'], 'op');
  if (!Array.isArray(o.calls)) throw invalidInput('op.calls must be an array');
  if (o.calls.length > MAX_CALLS) {
    throw invalidOp(`op has more than ${MAX_CALLS} calls`);
  }
  const calls = (o.calls as unknown[]).map((raw, i) => {
    const c = expectKeys(
      raw,
      ['to', 'value', 'data', 'tokenId', 'tokenValue'],
      `calls[${i}]`,
    );
    return Object.freeze({
      to: parseJsonAddress(c.to, `calls[${i}].to`),
      value: parseDecimal(c.value, `calls[${i}].value`),
      data: parseHex0x(c.data, `calls[${i}].data`),
      tokenId: parseDecimal(c.tokenId, `calls[${i}].tokenId`),
      tokenValue: parseDecimal(c.tokenValue, `calls[${i}].tokenValue`),
    });
  });
  const f = expectKeys(o.fee, ['token', 'amount', 'recipient'], 'fee');
  const op: Op = Object.freeze({
    calls: Object.freeze(calls),
    nonce: parseDecimal(o.nonce, 'nonce'),
    deadline: parseDecimal(o.deadline, 'deadline'),
    fee: Object.freeze({
      token: parseJsonAddress(f.token, 'fee.token'),
      amount: parseDecimal(f.amount, 'fee.amount'),
      recipient: parseJsonAddress(f.recipient, 'fee.recipient'),
    }),
  });
  validateOp(op);
  return op;
}

/** Canonical JSON text of an Op (fixed key order, no whitespace). */
export function stringifyOp(op: Op): string {
  return JSON.stringify(opToJson(op));
}

/** Parse Op JSON text strictly (see `opFromJson`). */
export function parseOp(text: string): Op {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw invalidInput('op is not valid JSON');
  }
  return opFromJson(v);
}

/** Structural equality of two Ops (same digest ⇔ equal). */
export function opsEqual(a: Op, b: Op): boolean {
  return stringifyOp(a) === stringifyOp(b);
}

// ------------------------------------------------------------------ nonces

/** Unordered-nonce bitmap position: `word = nonce >> 8`, `bit = nonce & 255`. */
export function nonceBitPosition(nonce: bigint): {
  readonly word: bigint;
  readonly bit: number;
} {
  checkU256(nonce, 'nonce');
  return { word: nonce >> 8n, bit: Number(nonce & 255n) };
}

/** Whether `nonce` is set in its bitmap word (as read from `nonceBitmap(word)`). */
export function isNonceSetInWord(bitmapWord: bigint, nonce: bigint): boolean {
  checkU256(bitmapWord, 'bitmapWord');
  const { bit } = nonceBitPosition(nonce);
  return ((bitmapWord >> BigInt(bit)) & 1n) === 1n;
}

/**
 * Group nonces into `invalidateNonces(word, mask)` arguments, one per bitmap
 * word, ascending by word.
 */
export function nonceInvalidations(
  nonces: readonly bigint[],
): readonly { readonly word: bigint; readonly mask: bigint }[] {
  const words = new Map<bigint, bigint>();
  for (const n of nonces) {
    const { word, bit } = nonceBitPosition(n);
    words.set(word, (words.get(word) ?? 0n) | (1n << BigInt(bit)));
  }
  return [...words.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([word, mask]) => Object.freeze({ word, mask }));
}
