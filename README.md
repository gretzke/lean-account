# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

[`LeanAccount`](src/LeanAccount.sol) is the default Frames wallet and the bootloader. You can receive ETH
at a predicted address, send and pay for the first Frame transaction from that address, and rotate keys
without changing wallets. On a chain without Frames, anyone can relay a signed migration to a compatible
wallet such as [`LeanAccountWith4337`](src/LeanAccountWith4337.sol).

The account has a list of keys. The list is outside the account, in the [`Keystore`](src/Keystore.sol), under
the account's address. A key is one row, `id | config | authenticator`, and each key
controls the account on its own. An authenticator is a contract with one function, `authenticate(hash, data)`,
which returns the `id` of the key that signed. A policy over several keys is an authenticator like any other. The default
profile is one key under [`AllOf`](src/verifiers/AllOf.sol), which signs when both an ECDSA key and a
leanSPHINCS key have signed. Other lists are supported.

```text
    Initial signers + index → UniversalAccountFactory
                                │
                                ▼
                   1. LeanAccount at the proxy
                  Native Frames · Key rotation
                  Stay here or change wallets
                                │
                migrate(implementation, initData)
                                ▼
                2. Optional wallet implementations

            LeanAccountWith4337            Other wallet
        Frames + 4337 + rotation          e.g. 4337 only

                 3. Minimal portable account core

                migrate(implementation, initData)

                One list of keys in the Keystore
                  Any one key authorizes migration
              Migration retains address and signers
                   Shared account update nonce
```

## Fresh accounts

[`UniversalAccountFactory`](src/UniversalAccountFactory.sol) is the common entry point for creating accounts
across compatible EVM chains. **Every proxy starts on `LeanAccount`.** The factory deploys that shared
implementation in its constructor. The signers can stay on it or choose any compatible wallet, including
a third-party implementation, at creation or later.

Wallets can use the same credentials for independent accounts, for example one for savings and one for
payments. The wallet chooses a `uint256 deploymentNonce` for each account. Use **0** as the default index.
The [ERC-1967 proxy](https://eips.ethereum.org/EIPS/eip-1967) uses the CREATE2 salt
`keccak256(abi.encode(initial, deploymentNonce))`. The factory has no counter, so wallets can predict
and prefund addresses before deployment and create them in any order on each chain.

```solidity
address primary = factory.getAddress(initial, 0);
address secondary = factory.getAddress(initial, 1);

factory.create(initial, 1);
factory.create(initial, 0);
```

Keep the index with the original ordered signer list to recover the address and initialize the proxy.
Neither the factory nor the account stores the index. Each account starts with `updateNonce() == 0`
regardless of its index. Rotation and migration advance that local nonce and leave the address unchanged.
The EntryPoint's ERC-4337 nonce and the native Frames transaction nonce order transactions independently.

**Breaking changes.** Even index zero uses the indexed salt and gives a different address from the previous
signer-only derivation. Pass the index directly after `initial` in `getAddress`, `create`, both installation
methods, `verifyInitialFrame` and `initializeProxy`. Replace calls to the former `createAndMigrate` with
`createAndMigrateWithSig`, or use `createAndMigrateWithClaim` for native claims. Keep the old factory,
ABI and derivation for addresses predicted with a previous version, including prefunded addresses.

Build `initial` from `(id, config, authenticator)` entries, each with an `id` of its own.
[`factory.getAddress(initial)`](src/interfaces/IUniversalAccountFactory.sol) checks for deployed
authenticator code, nonzero ids and a nonempty list. Before sending funds, check the actual authenticator
code, id encoding, and the intended wallet's `checkSigners(initial)`. The factory cannot check
scheme-specific key validity. For native Frames use, each key must resolve to supported proof claims.
Build `initial` from unique `(verifier, key)` pairs.
[`factory.getAddress(initial, deploymentNonce)`](src/interfaces/IUniversalAccountFactory.sol) checks for deployed
verifier code, nonempty keys and a nonempty list. Before sending funds, check the actual verifier code,
key encoding, and the intended wallet's `checkSigners(initial)`. The factory cannot check scheme-specific
key validity. For native Frames use, each key must resolve to a distinct, supported proof claim.

### Use the address directly with Frames

In the [draft deployment sequence](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment),
set `tx.sender` to `factory.getAddress(initial)` and prefund it for gas. One signer proves the
transaction signing hash, which covers these frames. No separate installation signature is needed.

```text
PROOF    One native claim for each claim of that signer
DEFAULT  factory.deploy(keccak256(abi.encode(initial)))     if no code yet
VERIFY   account.verifyInitialFrame(initial, signer, data)  execution + payment
SENDER   account.initializeProxy(initial)                   store the keys
```

set `tx.sender` to `factory.getAddress(initial, deploymentNonce)` and prefund it for gas. Every signer proves the same
transaction signing hash, which covers these frames. No separate installation signature is needed.

```text
PROOF    One native claim for each signer
DEFAULT  factory.deploy(keccak256(abi.encode(initial, deploymentNonce)))  if no code yet
VERIFY   account.verifyInitialFrame(initial, deploymentNonce)             execution + payment
SENDER   account.initializeProxy(initial, deploymentNonce)                store the keys
```

`signer` is the index of the key in `initial`. `data` is what its authenticator needs to name the claims:
nothing for a single key, the members for an `AllOf` key.

The deployment writes only the proxy's implementation slot. During `VERIFY`, `LeanAccount` recomputes
the address through its immutable factory, checks the claims and approves the requested scope without
writing storage. For sponsorship, approve execution only and add the payer's `VERIFY` before `SENDER`.
Use `verifyFrame(id, data)` on subsequent transactions once the list is stored. It names the key by its `id`.

Anyone can record the exact committed list. Repeating that step with the same keys is harmless.
If the storage step failed, check `signers()` and retry `initializeProxy(initial)`. Until then,
`verifyInitialFrame` still works. If deployment already happened, omit `DEFAULT` and sign the
updated transaction. The first successful rotation or migration closes all three activation paths
(`initializeProxy`, `verifyInitialFrame` and `migrateSigned`) on that chain. Restoring the original keys
Anyone can record the committed list with the correct index. Repeating that step is harmless.
If the storage step failed, check `signers()` and retry `initializeProxy(initial, deploymentNonce)`. Until then,
`verifyInitialFrame(initial, deploymentNonce)` still works. If deployment already happened, omit `DEFAULT` and sign the
updated transaction. The first successful rotation or migration closes `initializeProxy`,
`verifyInitialFrame`, `migrateSigned` and `migrateWithClaim` on that chain. Restoring the original keys
or returning to `LeanAccount` does not reopen them.

The [deployment test](test/GenericBootloader.t.sol) measures one nonzero slot and 141 runtime bytes.
Under [draft EIP-8037](https://eips.ethereum.org/EIPS/eip-8037#specification), deployment costs an estimated
`(64 + 141) × 1,530 = 313,650` state gas at a prefunded address or `497,250` at an empty address.
The [draft validation limits](https://eips.ethereum.org/EIPS/eip-8141#mempool) are 500,000 state gas and
100,000 execution gas including proofs. The [Frames tests](test/frame/Bootloader.t.sol) model approval
and storage behavior. Execution gas, fee settlement and public mempool acceptance need client testing.

### Install a wallet by relay

Without Frames, one initial signer can still authorize a migration with its signature. This also
works for authenticators without native claims, provided the
destination accepts them. Use empty `initData` for the supplied wallets. A third-party wallet can define
its own setup call. Deployment, key storage and installation succeed or revert together for a fresh address.
Every initial signer authorizes the same installation digest. A relay can deliver the authorization
as packed signatures or native Frames claims. Both factory calls require a fresh address. Deployment,
key storage and migration succeed or revert together. Use empty `initData` for the supplied wallets.
A third-party wallet can define its own setup call.

```solidity
address account = factory.getAddress(initial, deploymentNonce);
LeanAccount initialImplementation = factory.initialImplementation();
bytes32 digest = initialImplementation.migrationHash(account, implementation, initData, deadline);
// One signer signs digest. The signature is the address of its authenticator, then the data for it.
factory.createAndMigrate(initial, implementation, initData, deadline, signature);
```

The EIP-712 domain uses name `Bootloader`, version `1`, the chain ID and the predicted account as
`verifyingContract`. This binds the signature to the selected index through the account address.
The type remains `Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)`.
The `bootloader` field is `address(factory.initialImplementation())`. The deadline is a Unix timestamp in seconds.
[`SignerValidation`](src/libraries/SignerValidation.sol) calls `authenticate(hash, data)` on the authenticator
and accepts one 32-byte word that is the `id` of the signer. Any other answer fails.
Anyone can submit **that exact installation** until expiry or the first rotation or migration.
Setup sees the account itself as `msg.sender`. Avoid competing authorizations.

**Packed signatures.** Each signer signs `digest`. Concatenate the big-endian `uint16` length and proof
for each signer in order. This route works without Frames, including for plain ERC-7913 verifiers
accepted by the destination.

```solidity
factory.createAndMigrateWithSig(initial, deploymentNonce, implementation, initData, deadline, signatures);
```

[`SignerValidation`](src/libraries/SignerValidation.sol) requires the ABI-encoded [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913)
`verify` magic value `0x024ad318` from every verifier. A legacy boolean response fails.

**Native Frames claims.** Each initial signer supplies a [`PROOF` frame](https://eips.ethereum.org/EIPS/eip-8141#proof-frames)
with `digest` as its explicit message. Use the verifier, key and proof encoding described under
[Frames](#frames). A relay paying its own gas can use the following sequence.

**Already deployed?** `factory.create(initial)` deploys and records the keys for a new proxy. If code exists
it simply returns the address. `createAndMigrate` refuses to forward signatures into an existing wallet.
Verify the expected proxy still uses the original `LeanAccount` and has update nonce zero. If its list is
empty, call `initializeProxy(initial)` first. Then call
`migrateSigned(implementation, initData, deadline, signature)` directly on the proxy with the same proof.
```text
PROOF   One claim per initial signer with message = digest
PROOF   Relay's own claims with message = 0
VERIFY  Relay approves execution and payment
SENDER  factory.createAndMigrateWithClaim(initial, deploymentNonce, implementation, initData, deadline)
```

`LeanAccount` checks `HASCLAIM` for every distinct signer claim over `digest`. A zero message selects
the transaction signing hash and cannot authorize this installation. No packed signatures are passed
to the factory. The [modeled relay tests](test/frame/Bootloader.t.sol) cover both delivery methods.

**Already deployed?** `factory.create(initial, deploymentNonce)` records the keys only for a new proxy.
If code exists, it simply returns the address. Verify the proxy still uses the original `LeanAccount`
and has update nonce zero. If its list is empty, call `initializeProxy(initial, deploymentNonce)` first.
Then call `migrateSigned(implementation, initData, deadline, signatures)` or
`migrateWithClaim(implementation, initData, deadline)` directly on the proxy. The installation digest
stays the same. Include the claims in the transaction that calls `migrateWithClaim`.

### Who submits and who pays?

| Delivery | Sender | Gas payment |
| --- | --- | --- |
| Native Frames | The new account | Its own balance or an approved sponsor |
| Ordinary relay | An existing EOA calls the factory | The EOA |
| [ERC-4337 relay](https://eips.ethereum.org/EIPS/eip-4337) | An existing account executes the factory call in its UserOperation | That account or its paymaster reimburses the bundler |
| Frames relay | An existing account calls the factory in a `SENDER` frame | The approved payer |

The relay signs its outer transaction separately. In the 4337 path, installation runs during execution of
the relay's operation. Check the operation result and installed code even if the bundle succeeded.
Alice's own first UserOperation can still use nonce zero.

The [relay tests](test/AccountBootloader.t.sol) encode a hybrid installation inside an ECDSA-only sender's
UserOperation in 6,976 bytes, or 7,040 with the test paymaster. A second leanSPHINCS proof for the outer
UserOperation in 7,296 bytes, or 7,360 with the test paymaster. A second leanSPHINCS proof for the outer
sender would exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit.
These measurements do not establish public bundler acceptance.

### Default credential and address

[`DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot)`](src/libraries/DefaultVerifiers.sol)
builds a list of one key: `AllOf` over the ECDSA key and the leanSPHINCS key. `hybridMembers` returns the
two members, which every signature and Frames check of that key carries. `leanSphincsSigners(pkSeed, pkRoot)`
builds the PQ-only list. These optional Solidity library helpers check the id encodings and pinned
authenticator runtime hashes, including the underlying leanSPHINCS EVM verifier. Clients constructing the
list themselves should make the same checks.

| Authenticator | EVM address | `id` | Frames proof verifier |
| --- | --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0xCF749998F23C183CB4718cA715aF6639a9Bb9B40` | The nonzero address in a 32-byte word | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0xE50039Cc8b9e6fe6D48F6e053DB6517e03a6717c` | `keccak256(pkSeed \|\| pkRoot)`, 18 bytes each, with a nonzero root | `0x81a3` |
| [`AllOf`](src/verifiers/AllOf.sol) | `0xa4f9b2c0a39dC719814dE64a9389fd90eAe96F4e` | `keccak256(members)`, each member `authenticator (20 bytes) \|\| id (32 bytes)` | The claims of its members |

`config` is zero in every entry.
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0x0DdB9b0137405910e5f69682EC0b275e73acbafc` | 20-byte nonzero address | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0x7866f1D939bCb0FD32e61762aE7f99090E32B5E0` | `bytes18 pkSeed` followed by `bytes18 pkRoot`, with a nonzero root | `0x81a3` |

The [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) address commits to the ordered list and index in
the salt. The proxy constructor always receives the shared implementation and empty initialization data.

```solidity
LeanAccount initialImplementation = factory.initialImplementation();
IPortableAccountCore.Signer[] memory initial = DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot);
bytes32 salt = keccak256(abi.encode(initial, deploymentNonce));
bytes32 hash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), "")
));
address account = Create2.computeAddress(salt, hash, address(factory));
```

**What must match across chains?** Reusing the same ordered signers and index gives the same address
when the factory address and proxy init code (including the initial implementation address) match.
Deploy the same verifiers, Frame helper and `UniversalAccountFactory` through the same
deterministic deployer with the same salt. Pin the build, including compiler settings, metadata and dependencies.
The address commits to the authenticator addresses, ids, configs and order. The factory deploys the initial
implementation in its constructor, so changes to either contract's creation code change the deterministic
factory address and the predicted account addresses. Keep the original deployment recipe for previously
derived addresses, including undeployed ones. The `(id, config, authenticator)` key record and the
`authenticate` interface change both adapter addresses and add `AllOf`. The underlying leanSPHINCS EVM verifier is unchanged.
A verifier written for ERC-7913 `verify` or for a boolean answer needs an `authenticate` function before these wallets accept it.
The address commits to the verifier addresses, key encodings and order. Both default adapters now return
variable-length claim keys and have new addresses. Substituting them changes the salt even for the same
key bytes and deployment index. The new Frame helper and shared account code also change the deterministic
factory and implementation addresses and the proxy init code hash. **Keep the original factory and verifier
addresses for existing predictions.** Adapters returning the old fixed `bytes32` claim key cannot be used
for Frames with this version. Both new wallet implementations reject those adapters in `checkSigners`.
Wallets using boolean verifiers must transition to ERC-7913 records before relying on this release's signature validation.
The chain ID, wallet choice, setup data, payer and transport are absent from the creation inputs.

**What stays local?** Each chain has its own code, signers and nonces. Rotating keys on L1 leaves the original
keys in control of first use on untouched chains. Keep track of the initial public keys for address discovery
and of the original signing authority for future deployments. Check the actual implementation and signer list on
each chain before using the address. Deploying a new bootloader cannot recover an account whose keys are lost.

## Wallets and portability

| Implementation | Frames | ERC-4337 | Rotate keys | Migrate preserving keys |
| --- | --- | --- | --- | --- |
| [`LeanAccount`](src/LeanAccount.sol) | Yes | No | Yes | Yes |
| [`LeanAccountWith4337`](src/LeanAccountWith4337.sol) | Yes | Yes | Yes | Yes |

Both wallets inherit Frames validation, signer rotation, delegated EOA setup and migration from
[`LeanAccountBase`](src/LeanAccountBase.sol). Both accept ETH and token transfers. Only `LeanAccount`
handles first use of a factory proxy. Both transports on `LeanAccountWith4337` read the same signer list.
When compatible Frames instructions and verifiers become available, it can use either path with no account upgrade.

**Changing the default keys** takes one `SENDER` self-call to `setSigners(next, data)` in a transaction that
one current key approved, with claims from every key that joins the list. For example, Alice can drop ECDSA
by replacing her `AllOf` key with the leanSPHINCS key alone. Both original keys prove the transaction, and
the leanSPHINCS claim is also the proof of the key that joins. The address, original CREATE2 salt and
implementation stay the same.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`,
`keystore()`, `signers()` and `updateNonce()`. The account keeps no keys in its own storage. It reads them
from the [Keystore](#keystore) and writes them there. Each entry is one row: a 32-byte `id`,
12 bytes of `config` and the `authenticator` address. An account has one row for an `id`. The list must be nonempty and
any one key authorizes the account, so every key added to the list is a full owner. A key that needs
several signatures is one entry under an authenticator such as `AllOf`. `config` belongs to the account.
These wallets define no meaning for it and accept zero only. Both wallets can select other schemes,
including a single PQ key. Losing one member of an `AllOf` key blocks that key.
There is no threshold recovery or ERC-1271 message validation.
[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`,
`updateNonce()` and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a verifier address and key bytes.
The ordered list must be nonempty and every signer is required. Both wallets can select other
schemes, including a single PQ key. Losing any required key blocks authorized rotation and migration.
There is no threshold recovery.

### Keystore

[`Keystore`](src/Keystore.sol) holds the keys of every account as rows, and one update nonce for each account.
Every wallet implementation of an account reads the same rows there, so the keys survive a change of
implementation whatever storage layout the new wallet uses.

```text
row        id (32 bytes) | config (12 bytes) | authenticator (20 bytes)
stored     at (account, id): one slot, config (12 bytes) || authenticator (20 bytes)
signature  authenticator (20 bytes) || data
```

The Keystore files a row under the account and the `id`, so what it stores for a key is one 32-byte slot. It
also keeps the ids of each account in order, which `signers(account)` and the address of a new account use.
`config` is for the account, which decides how to read it. The Keystore stores and returns it and gives it
no meaning.

| Function | Who calls it | What it does |
| --- | --- | --- |
| `authenticate(account, hash, signature)` | Anyone | Returns the `id` and the `config` of the key of that account that signed `hash`, or zero. |
| `signer(account, id)` | Anyone | Returns the `config` and the `authenticator` of one row. |
| `signers(account)` | Anyone | Returns the rows of that account, in order. |
| `updateNonce(account)` | Anyone | Returns the update nonce of that account. |
| `setSigners(list)` | The account | Replaces the caller's rows. It refuses an empty list, a zero `id`, a zero `authenticator` and an `id` that the list has twice. |
| `increaseUpdateNonce()` | The account | Adds one to the caller's update nonce, which an account does when it migrates. |

An authenticator has one function,
[`authenticate(bytes32 hash, bytes data) returns (bytes32 id)`](src/interfaces/IAuthenticator.sol). It derives
the `id` from the key material in `data`, for example the hash of a public key, and returns zero when `data`
holds no signature of `hash`. It keeps no state.

`Keystore.authenticate` takes the first 20 bytes of the signature as the authenticator and passes it `hash`
and the rest. With the `id` that comes back it reads one slot, the account's row for that `id`, and requires
that the row names the authenticator it called. A contract that the account never chose can return any `id`,
and this check is what keeps it from signing for the account. The function never reverts. It returns zero
for everything that is no signature of one of the account's keys.

Only the account writes its own rows, because the Keystore uses the caller's address as the account.
`setSigners` checks no signature. The wallet code decides which lists it accepts and who may change them,
as described below.

Those checks run in `setSigners` of the wallet code. A call that the account sends to the Keystore itself,
through `execute` or a `SENDER` frame, replaces the list without them, so a new key joins without a proof.
One current key approves such a call, as it approves a migration to any code. A delegated EOA whose ECDSA
key still signs transactions can make the same call in a plain transaction.

`SignerAdded` and `SignerRemoved` come from the Keystore for every account, with the account, the `id` and
the authenticator as topics. One log filter on an `id` therefore finds every account that the key controls.

Each storage slot of the Keystore has the form `keccak256(account || x)`. ERC-7562 associates such a
slot with the account, and the [layout test](test/frame/Delegation.t.sol) checks the slots. Plain validation
reads one of them, the row of the key that signed. On Frames, the
draft's public mempool rules let validation read only the sender's own storage. `verifyFrame` reads the
row in the Keystore, so a public Frames mempool has to admit that read before it accepts these transactions.

### `AllOf`

[`AllOf`](src/verifiers/AllOf.sol) makes several keys one key that signs when every one of them has signed.
A member is `authenticator (20 bytes) || id (32 bytes)`, and the `id` of the key is the Keccak-256 hash of
the members in their order. The Keystore holds only that hash, so every use carries the members. `AllOf`
keeps no storage.

A member is a single key: it names exactly one Frames claim and takes no data of its own. `AllOf` refuses
two members that name the same claim, on both transports, so one proof never counts twice. A key that
validates through ERC-4337 therefore also names valid Frames claims. `checkSigners` has no members to read
and cannot look inside an `AllOf` key.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. One current signer authorizes a first signed installation, a
1. All current signers authorize an installation by signature or claim, a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The destination implementation must accept the live list through
   [`IPortableImplementation.checkSigners`](src/interfaces/IPortableImplementation.sol)
   and return the address of the Keystore that the account uses. Our implementations perform this check
   only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for installation or a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer list or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches a destination that reads another Keystore, and rejected keys. It cannot establish that an arbitrary
authenticator answers correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
destination on a chain without compatible Frames can strand the account. The factory retains no upgrade
authority and the wallets expose no separate UUPS upgrade function.

Each Frames authenticator maps its key to native claims via
[`IFrameVerifier.frameClaims(key, data)`](src/interfaces/IFrameVerifier.sol): one claim for a single key,
one per member for `AllOf`. The call reverts for a key that is not the authenticator's own, which is how
`checkSigners` refuses it. Dual-wallet adapters also need
[`IAuthenticator.authenticate`](src/interfaces/IAuthenticator.sol) for the same authority, even before Frames activates.
`checkSigners` does not call it. A key that joins by a rotation proves itself through it, and a key of the first list does not.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` also work for generic creation, rotations
and EOA initialization.

### ERC-1271 message signatures

Both wallets support [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) through `LeanAccountBase`.
This is optional for other portable wallets. Every current signer signs `account.messageHash(hash)`.
The app calls `account.isValidSignature(hash, signature)` with the **original** application hash.

| Mode | `signature` | How the account verifies it |
| --- | --- | --- |
| Inline (default) | Each proof with its two-byte big-endian length, in `signers()` order | Calls every ERC-7913 verifier. Works in an ordinary `eth_call` without Frames or an EntryPoint. |
| Frames | Exactly `0x01` | Checks one distinct native claim per signer over the same wrapped digest in this transaction. |

For example, a filler can verify an order inline offchain, then submit the same signatures in
[`PROOF` frames](#frames) with the wrapped digest as the explicit message. Convert inline ECDSA
`r || s || v` to `(v - 27) || r || s` and reuse the leanSPHINCS signature unchanged.
Each settlement check can then pass `0x01`. The sender's transaction proof alone cannot authorize an order.
Checking a message neither approves execution nor pays fees. Signers with only a Frames adapter
cannot verify inline.

Success returns `0x1626ba7e`. Missing or invalid proofs return `0xffffffff`. Outside Frames, the marker
returns failure through a gas-limited helper call. It never falls back to inline verification.

Both wallets use the EIP-712 type `AccountMessage(bytes32 hash)` with domain name `LeanAccount`,
version `1`, the chain ID and the account address as `verifyingContract`. Any caller can verify a signature.
The digest stays the same across rotations and migrations, so a signature survives a switch between
the two wallets with the same signers.

Verification always uses the current signer list. Removing a key stops its proof from counting.
Restoring the same list can make an old signature valid again. If a hybrid account drops ECDSA,
the original leanSPHINCS proof alone can satisfy the new policy. Apps must enforce their own replay
protection and cancellation rules, for example with nonces and deadlines bound to the application hash.

### Atomic rotation and migration

`migrate` always carries the active signer list forward. To change both keys and code in one authorized
operation, use one of the calls below. One current signer authorizes the complete call.
The wallet verifies the incoming keys, rotates the list, then checks the destination against the new list.
A failed step reverts both changes, including consumption of any staged proofs.

| Path | Call |
| --- | --- |
| Frames | `setSignersAndMigrate(next, data, implementation, initData)` as a `SENDER` self-call with claims from every key that joins |
| ERC-4337 validation | [Signed rotation and migration](#validation-updates-on-erc-4337) with optional independent application |
| ERC-4337 execution | `setSignersAndMigrate4337(next, proofs, implementation, initData)` directly as UserOperation `callData` |

For ERC-4337, pass an empty proof array after [staging proofs](#erc-4337) if the combined signatures
would exceed the public mempool limit. The migration is last. A delegated EOA continues to run its
previous implementation until the top-level frame commits.

The Keystore keeps `updateNonce` next to the list.
Initialization starts at zero. Each successful rotation or migration increments the nonce once,
so a combined update increments it twice.
Ordinary payments, proof registration and reverted updates leave it unchanged. It is independent of
the EntryPoint and transaction nonces. This release has no cross-chain history replay.

All destinations must read the same Keystore and implement `checkSigners`. A modular wallet keeps its own
storage layout. It has to read the keys from the Keystore and implement this interface before it can
be used directly. There is no separate arbitrary installation path.

## Four account flows

| User | Starting point | Active wallet | Code changes |
| --- | --- | --- | --- |
| Alice | Fresh proxy | `LeanAccount` on Frames or a relayed migration to `LeanAccountWith4337` | `migrate` through the active wallet |
| Bob | Existing EOA via Frames default code | `LeanAccount` | `migrate` by Frames with EIP-7851 |
| Carter | Existing EOA via Frames or sponsored EIP-7702 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames with EIP-7851 |
| Dan | Standalone deployment with constructor signers | `LeanAccount` | Fixed code, signer rotation by Frames |

Dan's standalone version takes a nonempty signer list and the helper address in its constructor. Only
the proxy and delegated EOA forms can change implementations.

### Bob and Carter · existing EOAs skip the factory

Bob can delegate directly to the same `LeanAccount` implementation used by the factory. The EOA keeps
its address and initializes once by self-call with claims from every incoming signer. The proxy-only
initialization and signed installation functions are unavailable to EOAs. Bob can rotate keys directly
with `setSigners(next, data)`. Carter can delegate directly to the dual account.
initialization and relayed installation functions are unavailable to EOAs. Bob can rotate keys directly
with `setSigners(next)`. Carter can delegate directly to the dual account.

Under the [Frames default-code migration proposal](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet),
an EOA with no code supplies claims for its original ECDSA key and all incoming signers. Default code
approves the operation. An atomic pair of `SENDER` frames installs the ECDSA-disabled delegation to the
chosen wallet and self-calls `initialize(signers, data)`. Initialization checks every incoming claim, so failure
must also roll back installation. Use a fresh ECDSA co-signer if keeping a hybrid policy. The legacy EOA
key authorizes the transition. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) separately addresses
application-level `ecRecover` signatures.

Once delegated to `LeanAccountWith4337` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation, initialization and first action can be
sponsored in one bundle even when the EOA holds zero ETH.

1. The original EOA signs the delegation to `LeanAccountWith4337` and separately signs
   `implementation.sponsoredSetupHash(eoa, signers)`. The EIP-712 domain remains `LeanAccount` version `1`
   with the chain ID and EOA as `verifyingContract`. The message binds the implementation and ordered keys.
2. Set `initCode` to the 20-byte `bytes20(hex"7702")` marker followed by the ABI call to
   `initializeSponsored4337(signers, setupSignature)`. Include the paymaster and first action.
   One incoming signer signs the UserOperation hash, which substitutes the delegate for the marker.
3. Submit the operation with [`eip7702Auth`](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations).
   Only the EntryPoint's `SenderCreator` may invoke the sponsored initializer on the delegated EOA.
   A self-funded EOA can still use a self-call to `initialize4337(signers)`.

**EIP-7702 alone leaves legacy ECDSA authority active.** On chains with EIP-7851, Carter can use a direct
`migrate(address(implementation), "")` as the first action to request retirement while retaining the same
wallet. This route needs no Frames. If execution fails, setup can persist with legacy delegation intact.
Check the UserOperation result, the actual `0xef0101` designation and `signers()` before treating retirement
as complete. See [the sponsored setup tests](test/SponsoredSetup.t.sol).

## Signing and rotation

Both wallets inherit `setSigners` and `setSignersAndMigrate` from [`LeanAccountBase`](src/LeanAccountBase.sol).
Frames uses native claims. `LeanAccountWith4337` also accepts inline or staged proofs through ERC-4337.
Both paths call [`PortableAccountCore._replaceSigners`](src/PortableAccountCore.sol), which hands the new
list to the Keystore. The Keystore replaces the list, emits the signer events and advances the update nonce.

### ERC-4337

One signer signs the EntryPoint's `userOpHash` for ordinary operations or the
For application calls, set UserOperation `callData` to
[`execute(bytes32,bytes)`](https://eips.ethereum.org/EIPS/eip-7821) on `LeanAccountWith4337`.
Only its EntryPoint can execute a batch. Use `bytes32(bytes1(0x01))` for the atomic batch mode
and `abi.encode(calls)` for an array of `(address target, uint256 value, bytes callData)` tuples.
Use a one-element array for a single call. A zero target calls the account itself.
Check `supportsExecutionMode(mode)` before signing. The wallet does not support `opData`.

Each signer signs the EntryPoint's `userOpHash` for ordinary operations or the
[validation update digest](#validation-updates-on-erc-4337) for mandatory changes. Both bind the chain,
account and EntryPoint. The signature is the address of the signer's authenticator, then the data that
authenticator expects: `authenticator (20 bytes) || data`. The account passes it to `Keystore.authenticate`.

| Authenticator | Data |
| --- | --- |
| `EcdsaVerifier` | `r \|\| s \|\| v` over the digest |
| `LeanSphincsVerifier` | The 36-byte public key, then the signature of `digest \|\| 0x00000000`. This is also the Frames proof |
| `AllOf` | The member count on one byte, the members, then a two-byte big-endian length and the data of each member in order |

Before any update prefix, hybrid signatures occupy 5,876 bytes and PQ-only signatures occupy 5,702 bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by one current signer. Every
signer that joins the list supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that
binds the account, chain and ordered list. A proof is the data for that signer's authenticator, without the address in front. A signer that stays in the list has an empty proof. There are two
ways to provide the proofs.
**Gas estimation.** Following [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337#smart-contract-account-interface),
validation checks each complete length-prefixed proof even if an earlier signer fails. The default adapters
also attempt signature verification for invalid keys. A failed check still invalidates the entire signature.
Missing lengths and truncated proofs stop parsing.

Use the actual keys and representative proof data for each signer. An all-zero placeholder can still
underestimate gas. The underlying leanSPHINCS verifier can reject a malformed proof before completing
all layers, and zero calldata bytes cost less than nonzero bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by the current signers. Every
proposed signer supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that binds the
account, chain and ordered list. There are two ways to provide the proofs.

- **Inline.** Include the proofs in the rotation UserOperation. A current and a proposed leanSPHINCS signature
  alone exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit for a packed
  UserOperation. A direct `handleOps` transaction can still execute an oversized operation if it fits the
  chain's transaction limits.
- **Staged.** Submit `proveSigners4337(next, proofs)` as a separate ordinary transaction. Anyone may relay it.
  It verifies a proof from every signer of the exact proposed list and leaves the active signers unchanged.
  Then send a UserOperation authorized by one current signer with an empty proof array in the validation update,
  or a self-call to `setSigners4337(next, [])` for execution-time rotation. Both consume the recorded proof.
  Alice can drop ECDSA this way by proposing only her existing leanSPHINCS signer. This reduces the
  size of the UserOperation at the cost of a separate proof-registration transaction.

### Validation updates on ERC-4337

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) can commit a rotation, migration or both during
UserOperation validation. If the subsequent application call fails, the update persists as long as the
outer transaction succeeds.

For a mandatory update, `op.signature` starts with the four ASCII bytes `BL01`, then the four-byte big-endian
update length, the update bytes and the usual signature.

| Mandatory change | Update bytes |
| --- | --- |
| Migrate | `bytes20(target)` |
| Rotate | `bytes.concat(bytes20(0), abi.encode(next, proofs))` |
| Rotate and migrate | `bytes.concat(bytes20(target), abi.encode(next, proofs))` |

The source implementation's `validationUpdateHash` uses EIP-712 domain `LeanAccount`, version `1`,
the chain ID and the account address. The type is
`ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)`.
Use `BL01` for `version`, `keccak256(abi.encode(sourceImplementation, updateNonce, currentSigners))`
for `state` and the full update bytes for `execution`. The EntryPoint's `userOpHash` covers the application
and remains the receipt identifier. It excludes `op.signature`. Paymasters that restrict updates must
also inspect and bind the update bytes.

A migration checks the destination against the resulting signers. With empty `callData`, any compatible
portable destination can be installed, including a Frames-only wallet. A follow-up application requires
the destination to accept the EntryPoint and selector via
[`supportsExecution4337`](src/interfaces/IExecution4337.sol). For `LeanAccountWith4337`, use the
[ERC-7821 batch](#erc-4337) above. A transient flag blocks later validation updates for the same account once
a call is pending in the bundle. This prevents a second update from redirecting the first call.
Third-party wallets accepting the handoff must work immediately with the shared signers and reject
later validation updates while the account's transient slot `keccak256("leanaccount.storage.PendingExecution")`
is set. The selector check alone cannot guarantee either property.

Validation updates never run arbitrary `initData`. For custom setup that must succeed together with
migration, sign the ordinary `userOpHash` with `migrate(target, initData)` as `callData`. That explicit
execution-time route keeps the old implementation on setup failure. Delegated EOAs also use the
execution-time migration route because `SETSELFDELEGATE` takes effect at the end of the outer transaction.

### Frames

This implementation targets the [December 17 EIP-8141 draft](https://github.com/ethereum/EIPs/blob/17e50434e1fa956e166e6904da52d7d704b8ed87/EIPS/eip-8141.md).
The helper passes `HASCLAIM(verifier, offset, length)` a memory slice containing
`uint8(key.length) || uint8(32) || key || digest`. The adapter supplies a nonzero 32–64 byte claim key.
Both native schemes use 32-byte messages. Claim errors identify the key by its Keccak-256 hash.

A `PROOF` frame proves a `(verifier, key, message)` claim. For an operation, its zero message selects the
canonical transaction signing hash. `verifyFrame(id, data)` reads the row of that `id` from the Keystore, asks
its authenticator for the claims, checks `HASCLAIM` for each against that hash and calls `APPROVE` for the scope requested
by the frame. The protocol then executes the `SENDER` frames as the account. The account adapters define which
claims to check through [`IFrameVerifier`](src/interfaces/IFrameVerifier.sol).

The following byte strings are the resolved claims followed by their proofs. ECDSA uses a left-padded
address and recovery ID 0 or 1. The leanSPHINCS claim carries the full 36-byte public key.

```text
0x81a1   0x2020 || leftpad32(owner) || digest || v || r || s
0x81a3   0x2420 || pkSeed || pkRoot || digest || signature (5,646 bytes)
```

To rotate keys on either wallet, supply the claims of one current signer and of every signer that joins the
list, then call `setSigners(next, data)` in a `SENDER` frame targeting the account itself. `data` has one
entry per signer of `next`, used only for a signer that joins.

A `SENDER` self-call relies on the approval given in `VERIFY`. It does not check the current signer's claims
a second time. Outside a frame transaction the Frame instructions halt, so `setSigners` and a delegated EOA's
`migrate` revert there.

For a mandatory update, place `setSigners`, `migrate` or `setSignersAndMigrate` in its own `SENDER` frame.
To run an application only after a successful update, start the next atomic batch with a call to
`requireUpdateSuccess()` directly on the trusted source implementation. This stays callable even after migration.
The guard checks that the preceding frame targeted the sender and succeeded. An application revert leaves
the earlier update intact. See [the modeled update sequences](test/frame/Updates.t.sol).

## Build and test

Clone with `--recurse-submodules`, or run `git submodule update --init --recursive` in an existing checkout.
The build uses Solidity 0.8.33, via IR, with a Cancun EVM target. [`foundry.toml`](foundry.toml) pins the
import remappings because auto-detecting nested test dependencies can change metadata and CREATE2 addresses.

```sh
forge test
forge test --isolate -vv
python3 script/kat.py --check
python3 script/yul.py --check
```

If needed, pass `forge test --use /path/to/solc-0.8.33` and set `SOLC` to that executable for `script/yul.py`.
Both the pinned upstream reference signer and a Solidity test signer are used. The Solidity signer is for tests
only and derives different keys from upstream for the same seed.

[`test/LeanAccount.t.sol`](test/LeanAccount.t.sol) runs the ERC-4337 path against an actual EntryPoint v0.9 in
Foundry. It covers execution and signer replacement, including staged rotation within the UserOperation
size limit. [`test/AccountBootloader.t.sol`](test/AccountBootloader.t.sol) covers relayed hybrid installation,
sponsorship and a separate first UserOperation. [Validation update tests](test/Validation4337.t.sol)
cover stale authority, mixed bundles, rollback of invalid updates and continued control by the new keys
after a failed application.
[`test/GenericBootloader.t.sol`](test/GenericBootloader.t.sol) covers deterministic creation, PQ-only
installation, a P-256 authenticator, typed relay signatures, destination checks and rollback.
[`test/GenericBootloader.t.sol`](test/GenericBootloader.t.sol) checks CREATE2 predictions and deploys the same
indices in opposite orders on two modeled chains. It also covers PQ-only installation, an ERC-7913 P-256
verifier, typed relay signatures, destination checks and rollback.
[ERC-4337](test/Updates.t.sol) and [Frames](test/frame/Updates.t.sol) update tests cover atomic rotation,
nonce continuity and migration failure for proxies and delegated EOAs.
[ERC-1271 tests](test/ERC1271.t.sol) reuse a hybrid signature inline and in native claims, and
exercise the deployed helper on an EVM without Frames.

[`test/frame`](test/frame) models the Frame instructions, proof verification, approvals and delegated execution.
It separately checks the generated instruction helper and contract proof verifier. The model supplies the
transaction signing hash and uses Prague delegation for dispatch. It does not validate network transaction
encoding, actual `0xef0101` dispatch, live inclusion or live Frame gas budgets.

The upstream verifier and reference signer come from
[`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) at
`79f5ff35279a9925965e460dd00649b293465926`. The pinned profile is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`.
Upstream labels this revision under audit and unsuitable for production. The scheme specifies 340,000 signatures
for a standard key and 32,610,000 for an automated key. Distinct signed digests count across transports,
including operations that never land and signer-possession proofs.

The test suite checks the upstream verifier hash against the one pinned in [`script/yul.py`](script/yul.py).
That script generates an optional contract `PROOF` verifier for the same scheme and embeds the Yul helper used
to issue Frame instructions.

## Deployment

After checking the chain and using a test key, run the deployment script for the required profile.

```sh
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --slow --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) first deploys or reuses `EcdsaVerifier`, `LeanSphincs`,
`LeanSphincsVerifier` and `AllOf` through the shared [CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997)
with zero salt. It checks all four addresses and code hashes, including on reruns. To deploy only these dependencies,
add `--sig "deployVerifiers()"` to the command above.

The full script deploys or reuses the Frame helper, the `Keystore` and `UniversalAccountFactory`, which
creates the shared `LeanAccount`. It also deploys `LeanAccountWith4337` if code exists at the canonical EntryPoint address.
Check the deployer and EntryPoint code on each network. The script does not authenticate those deployments.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys or reuses the same helper, Keystore and factory and returns
`factory.initialImplementation()`. This address also works as the EOA delegation target. Supply the signer
adapters separately when using this script.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`UNIVERSAL_ACCOUNT_FACTORY` and `IMPLEMENTATION` (the dual wallet). Set `DEPLOYMENT_NONCE` to select an index
(default `0`). Reuse the same index and key file to return to that account. The script checks `updateNonce()` before
signing an installation for a predeployed proxy. The funded key submits the signed installation, then
funds the new account. Separate UserOperations make a hybrid payment, rotate to leanSPHINCS alone
after staging the proof, and make a PQ-only payment. The script submits directly to `handleOps` by default
and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json` or
`E2E_STATE`. Use a disposable environment.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
