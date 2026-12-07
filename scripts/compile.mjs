// Compile the contracts with TRON's solc fork (tron-solc 0.8.31, soljson from tronprotocol/solidity
// tv_0.8.31, sha256-pinned) through the solc-js wrapper. Legacy pipeline (no viaIR) so Tronscan can
// verify the flattened source. Artifacts -> build/<Name>.json (abi, bytecode, deployedBytecode) plus
// build/standard-input.json for reproducible verification: it carries EVERY source the production
// contracts import (OpenZeppelin included), and this script recompiles it without any import resolver
// and requires the same bytecode before it is written.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);

const COMPILER = path.join(ROOT, 'compilers/tron-soljson-0.8.31.cjs');
const COMPILER_SHA256 =
  'd0f2092759c99c3e983cf3dce38f75eb32377bf4cfc904cf34c2a6f8b04356b8';
const EXPECTED_VERSION = '0.8.31+commit.c2812a3d';

const digest = crypto
  .createHash('sha256')
  .update(fs.readFileSync(COMPILER))
  .digest('hex');
if (digest !== COMPILER_SHA256)
  throw new Error(`tron-solc sha256 mismatch: ${digest}`);
const solc = require('solc/wrapper')(require(COMPILER));
if (!solc.version().startsWith(EXPECTED_VERSION))
  throw new Error(`unexpected compiler ${solc.version()}`);

const PRODUCTION = ['SSPVault.sol', 'SSPVaultFactory.sol', 'SSPSponsor.sol'];
const TEST_ONLY = [
  'test/MockUSDT.sol',
  'test/TestTargets.sol',
  'test/Probes.sol',
  'test/LeanSponsor.sol',
];
const SETTINGS = {
  optimizer: { enabled: true, runs: 200 },
  evmVersion: 'cancun',
  outputSelection: {
    '*': {
      // the AST names the `immutable` variables (build/<Name>.json immutableNames); it is not part of
      // the bytecode or its metadata hash
      '': ['ast'],
      '*': [
        'abi',
        'evm.bytecode.object',
        'evm.deployedBytecode.object',
        'evm.deployedBytecode.immutableReferences',
        'metadata',
      ],
    },
  },
};

/** Every source the compiler asked for, by the exact name it asked with. */
const imported = new Map();
function resolveImport(p) {
  const candidates = [
    path.join(ROOT, 'contracts', p),
    path.join(ROOT, 'node_modules', p),
  ];
  for (const c of candidates)
    if (fs.existsSync(c)) {
      const contents = fs.readFileSync(c, 'utf8');
      imported.set(p, contents);
      return { contents };
    }
  return { error: `not found: ${p}` };
}

/** AST id -> name of every `immutable` state variable in the compilation. */
function immutableNamesOf(sources) {
  const names = {};
  const walk = (node) => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (!node || typeof node !== 'object') return;
    if (
      node.nodeType === 'VariableDeclaration' &&
      node.mutability === 'immutable'
    )
      names[node.id] = node.name;
    for (const v of Object.values(node)) walk(v);
  };
  for (const s of Object.values(sources ?? {})) walk(s.ast);
  return names;
}

const files = [...PRODUCTION, ...TEST_ONLY];
const input = {
  language: 'Solidity',
  sources: Object.fromEntries(
    files.map((f) => [
      f,
      { content: fs.readFileSync(path.join(ROOT, 'contracts', f), 'utf8') },
    ]),
  ),
  settings: SETTINGS,
};
const out = JSON.parse(
  solc.compile(JSON.stringify(input), { import: resolveImport }),
);
let failed = false;
for (const e of out.errors ?? []) {
  const line = e.formattedMessage.trim();
  if (e.severity === 'error') {
    failed = true;
    console.error(line);
  } else {
    console.warn(line);
  }
}
if (failed) process.exit(1);
const immutableNames = immutableNamesOf(out.sources);

const buildDir = path.join(ROOT, 'build');
fs.rmSync(buildDir, { recursive: true, force: true });
fs.mkdirSync(buildDir, { recursive: true });
for (const [file, contracts] of Object.entries(out.contracts)) {
  for (const [name, c] of Object.entries(contracts)) {
    if (!c.evm.bytecode.object) continue; // interfaces / abstract
    if (!files.includes(file)) continue; // OZ libraries: linked internally, no artifact
    const artifact = {
      contractName: name,
      sourceName: file,
      testOnly: TEST_ONLY.includes(file),
      compiler: solc.version(),
      settings: {
        optimizer: SETTINGS.optimizer,
        evmVersion: SETTINGS.evmVersion,
      },
      abi: c.abi,
      bytecode: c.evm.bytecode.object,
      deployedBytecode: c.evm.deployedBytecode.object,
      // Byte ranges of `immutable` values in the runtime code (filled in by the constructor);
      // scripts/deploy.mjs masks them when comparing on-chain runtime code with this build.
      immutableReferences: c.evm.deployedBytecode.immutableReferences ?? {},
      // AST id -> variable name for the ids above; scripts/deploy.mjs checks each immutable's
      // on-chain value by name.
      immutableNames: Object.fromEntries(
        Object.keys(c.evm.deployedBytecode.immutableReferences ?? {}).map(
          (id) => {
            if (!immutableNames[id])
              throw new Error(
                `${name}: immutable ${id} has no name in the AST`,
              );
            return [id, immutableNames[id]];
          },
        ),
      ),
      deployedBytecodeSha256: crypto
        .createHash('sha256')
        .update(Buffer.from(c.evm.deployedBytecode.object, 'hex'))
        .digest('hex'),
    };
    fs.writeFileSync(
      path.join(buildDir, `${name}.json`),
      JSON.stringify(artifact, null, 2) + '\n',
    );
    console.log(
      `${name.padEnd(16)} init ${String(artifact.bytecode.length / 2).padStart(6)} B  runtime ${String(artifact.deployedBytecode.length / 2).padStart(6)} B${artifact.testOnly ? '  (test only)' : ''}`,
    );
  }
}
// Self-contained standard input for the production contracts: their own sources plus everything the
// compiler imported. Test-only imports are harmless extras that solc ignores, but they are left out by
// compiling the production set once more and keeping only what THAT run asks for.
const productionSources = Object.fromEntries(
  Object.entries(input.sources).filter(([k]) => PRODUCTION.includes(k)),
);
const needed = new Map();
const probe = JSON.parse(
  solc.compile(JSON.stringify({ ...input, sources: productionSources }), {
    import: (p) => {
      if (!imported.has(p)) return { error: `not found: ${p}` };
      needed.set(p, imported.get(p));
      return { contents: imported.get(p) };
    },
  }),
);
if ((probe.errors ?? []).some((e) => e.severity === 'error'))
  throw new Error('the production contracts do not compile on their own');
const standardInput = {
  ...input,
  sources: {
    ...productionSources,
    ...Object.fromEntries(
      [...needed.keys()].sort().map((k) => [k, { content: needed.get(k) }]),
    ),
  },
};
// Proof: no import resolver at all, and byte-identical creation and runtime code.
const alone = JSON.parse(solc.compile(JSON.stringify(standardInput)));
const aloneErrors = (alone.errors ?? []).filter((e) => e.severity === 'error');
if (aloneErrors.length)
  throw new Error(
    `build/standard-input.json is not self-contained: ${aloneErrors[0].formattedMessage.trim()}`,
  );
for (const file of PRODUCTION) {
  for (const [name, c] of Object.entries(out.contracts[file])) {
    const a = alone.contracts?.[file]?.[name];
    if (
      a?.evm.bytecode.object !== c.evm.bytecode.object ||
      a?.evm.deployedBytecode.object !== c.evm.deployedBytecode.object
    )
      throw new Error(
        `${name}: build/standard-input.json compiles to different bytecode than the build`,
      );
  }
}
fs.writeFileSync(
  path.join(buildDir, 'standard-input.json'),
  JSON.stringify(standardInput, null, 2) + '\n',
);
console.log(
  `standard-input.json: ${Object.keys(standardInput.sources).length} sources, self-contained (recompiled without an import resolver: identical bytecode)`,
);
console.log(`compiled with ${solc.version()}`);
