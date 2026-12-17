---
title: Keystore for Smart Account Keys
description: A shared contract that holds the keys of every account as rows and tells an account which of its keys signed
author: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-16
requires: 7562
---

## Abstract

The keys of an account are stored outside the account, as rows in one shared contract called the Keystore. A row is `id | config | authenticator`. An authenticator is a contract that verifies signatures of one key type and answers with the id of the key that signed.

To check a signature, an account asks the Keystore which of its keys signed a hash. The Keystore calls the authenticator that the signature names and reads one storage slot, the account's row for the id that comes back.

Every wallet implementation of an account reads the same rows. An account can therefore change its code and keep its keys. A wallet that holds a user's key can find the user's accounts from the Keystore's events and sign for them. It needs to know nothing about the wallet that created them.

The Keystore names no transport. [ERC-4337](./eip-4337.md) accounts and [EIP-8141](./eip-8141.md) frame transactions use the same rows.

## Motivation

A seed phrase carries a plain account to any wallet. A smart account does not carry over, for three reasons:

- Finding it. Every implementation stores keys in its own layout and logs them in its own events, or in none. Another wallet cannot find the accounts of a key.
- Signing for it. Every implementation expects its own signature format.
- Keeping the keys. When an account changes its code, the new code has to find the old code's keys in storage. A mistake there loses the account.

Post-quantum keys raise the cost of this. Today the secp256k1 key of an [EIP-7702](./eip-7702.md) account can always point the account at new code. Once that key is switched off ([EIP-7851](./eip-7851.md)), the account depends on the keys that its code reads.

This ERC takes the keys out of the account. Key storage, the signature format and the events are written once, in one contract. Wallets then differ only in how their accounts execute. A plain account has the same split today: the key is outside the account, and the account holds the assets.

## Specification

The key words "MUST", "MUST NOT", "SHOULD" and "MAY" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Rows

A key of an account is one row.

```text
id (32 bytes) | config (12 bytes) | authenticator (20 bytes)
```

| Part | What it is | What it does |
|---|---|---|
| `id` | A 32-byte name for the key. The authenticator derives it from the public key. | The Keystore files the row under the account and the id, and logs the id. It never stores the public key. A wallet that holds the key computes the same id and searches the logs for it. |
| `config` | 12 bytes for the account. | The Keystore stores and returns them and gives them no meaning. The account decides how to read them. Zero has one fixed meaning, given below. |
| `authenticator` | The address of the contract that verifies signatures of one key type. | A signature counts for a row only if the row names the authenticator that verified it. Otherwise any contract could vouch for any id. |

- An account has at most one row for an id.
- `id` is never zero, and `authenticator` is never the zero address.
- A row with a zero `config` is a full key. Its signature authorizes any action of the account, key changes and code changes included.
- This ERC gives nonzero `config` values no meaning. An account MUST reject a signature whose row has a `config` value that the account's code does not define.

The authenticator fixes how an id is formed. Three examples:

- secp256k1: the key's address in a 32-byte word.
- leanSPHINCS: the Keccak-256 hash of the 36-byte public key.
- Several keys that must sign together: one row. Its id is the hash of the keys' authenticators and ids, in order.

### Authenticator

```solidity
interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
}
```

This function is the whole interface. `data` holds what the authenticator needs: the signature and, where the id is a hash of the public key, the public key itself.

- It MUST return the id of the key that signed `hash`. It MUST return zero when `data` holds no valid signature of `hash`.
- It MUST be infeasible to make it return an id without the private key that the id was derived from.
- Its answer MUST depend on `hash` and `data` alone. It MUST NOT read storage, the caller, the block or the transaction.
- Its code MUST NOT be replaceable.
- It SHOULD return zero where it could revert. The Keystore treats a revert as zero.

Anyone can deploy an authenticator. A new key type needs no change to the Keystore or to the protocol.

### Signature

A signature is the authenticator's address, followed by the data that this authenticator expects.

```text
authenticator (20 bytes) || data
```

### Keystore

```solidity
interface IKeystore {
    struct Signer {
        bytes32 id;
        bytes12 config;
        address authenticator;
    }

    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    error NoSigners();
    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(address authenticator, bytes32 id);

    function authenticate(address account, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes32 id, bytes12 config);
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);
    function signers(address account) external view returns (Signer[] memory);

    function setSigners(Signer[] calldata list) external;
}
```

A `Signer` is a row. The interface keeps the name that the reference code uses.

`authenticate(account, hash, signature)` answers which key of `account` signed `hash`.

1. If `signature` is shorter than 20 bytes, return zero.
2. Take the first 20 bytes as the authenticator. Call its `authenticate(hash, rest)` by `STATICCALL`, where `rest` is the signature after those 20 bytes.
3. If the call fails, or the answer is not exactly 32 bytes, or the id is zero, return zero.
4. Read the row of `account` for that id. If there is no row, or the row names another authenticator, return zero.
5. Return the id and the row's `config`.

It MUST NOT revert. It MUST read no storage except the row in step 4.

`signer(account, id)` returns one row. It returns zeros when the account has no row for that id.

`signers(account)` returns all rows of the account, in the order in which the account gave them.

`setSigners(list)` replaces all rows of the caller. The caller is the account. It MUST revert for an empty list, a zero id, a zero authenticator and an id that the list holds twice. It emits `SignerRemoved` for every row that the account had, then `SignerAdded` for every row of the list.

No other function changes rows. The Keystore MUST have no owner, and its code MUST NOT be replaceable.

### Storage

- Every slot that the Keystore reads or writes for an account MUST be `keccak256(abi.encode(account, x))` for some 32-byte `x`. [ERC-7562](./eip-7562.md) calls such a slot associated with the account and lets the account's validation use it.
- A row MUST take one slot, with `config` in the high 12 bytes and `authenticator` in the low 20.

The canonical instance uses this layout:

| What | Slot | Value |
|---|---|---|
| Number of rows | `keccak256(abi.encode(account, 0))` | The number of rows |
| Id at position `i` of the list | `keccak256(abi.encode(account, keccak256(abi.encode(i, 1))))` | The id |
| Row of `id` | `keccak256(abi.encode(account, keccak256(abi.encode(id, 2))))` | `config (12 bytes) \|\| authenticator (20 bytes)` |

### Canonical instance

Two wallet implementations can share the keys of an account only if both read the same Keystore. One canonical instance is therefore deployed on every chain at the same address, from the reference code, through a deterministic deployer. The address is set before this ERC becomes final.

### Accounts

An account that uses the Keystore follows these rules.

1. Check. The account computes the hash that its transport defines and calls `authenticate(address(this), hash, signature)` on the Keystore. It accepts when the id is nonzero and the `config` is a value that it defines.
2. Hash. `authenticate` binds no account, chain or transport. The hash MUST commit to the account's address, the chain and the action, and the transport MUST prevent its reuse.
3. Full keys are rows. The account's code MUST NOT accept a full key that is not a row. It MAY accept other signers for limited actions.
4. Key changes. Rows change only when the account calls `setSigners`. The account MUST require a full key for that call. It SHOULD require a signature from every key that joins, over a hash that commits to the account, the chain and the new list.
5. Code changes. A code change does not touch the rows. The new code MUST read the same Keystore instance.

### Transports

- ERC-4337. `validateUserOp` passes `userOpHash` and `userOp.signature` to `authenticate`. The row is associated storage of the sender, which ERC-7562 allows once the account exists.
- EIP-8141. The protocol verifies signatures in proof frames. The account's verify frame names the key by its id, reads the row with `signer(account, id)` and checks that the transaction carries the proofs that this key needs. How a row maps to a proof is not part of this version.
- Other transports. A new transport needs a hash that follows rule 2. The rows and the signature format stay the same.

### Reference wallet message signatures and installation

The reference wallets implement ERC-1271 over `messageHash(hash)`. This is the EIP-712 digest of
`AccountMessage(bytes32 hash)` with domain name `LeanAccount`, version `1`, chain ID and account address.
Inline signatures are `authenticator (20 bytes) || data`. The Keystore must return a current id with zero
config. Claim-mode signatures are `bytes20(0) || id (32 bytes) || data`. The account reads that row and
requires every claim over the same digest. Claim mode returns failure outside a frame transaction. An
invalid signature returns `0xffffffff`. A valid signature returns `0x1626ba7e`. A retained key keeps its
signature across rotation of other keys and migration to an implementation using the same Keystore.
Removing a key invalidates it.

The reference `frameClaims(id, data)` accepts the 32-byte id and the information the id commits to but the
row does not store. ECDSA takes empty data. leanSPHINCS takes its 36-byte public key and checks its hash
against the id. `AllOf` takes `abi.encode(bytes members, bytes[] memberData)`, with each member's claim
data in the corresponding entry. It concatenates claims and returns an empty list when a member has no
claims or when claims are duplicated. The rule applies to Frames validation, rotation, claim-based
installation and ERC-1271 claim mode.

For a signed installation, every initial row signs the migration digest. The proof list contains one
big-endian two-byte length followed by a full `authenticator || data` proof per row, in order. For a
claim-based installation, `claimData` contains one entry per row and every row must supply all its claims
over the migration digest. The relay's own transaction claim does not authorize installation.

### How a wallet imports an account

1. Derive the id of the user's key, as the authenticator of that key type forms it.
2. Filter the `SignerAdded` logs of the canonical instance by that id. Each log names an account.
3. For each account, read `signers(account)`. Confirm that the row is still there with a zero `config`, and review the other rows.
4. Sign for the account with `authenticator || data`.

Moving the account to the wallet's own code is outside this ERC.

## Rationale

- Keys live outside the account. Key handling is written once and audited once. A code change cannot lose or alter the keys, because the code does not hold them.
- A row belongs to one account. Each slot is derived from the account's address, and only the account writes its rows. One write can void the pending transactions of one account. Voiding 10,000 takes 10,000 paid writes. A plain account has the same property today.
- Validation reads one slot. The signature names the authenticator, the authenticator returns the id, and the id locates the row. A pending transaction then depends on one slot of the Keystore.
- The authenticator returns the id. A function of the form `verify(key, hash, signature)` needs the key first, so the public key would have to be stored or the list searched. Here the signature carries the public key, and the stored row stays one slot for every key type.
- The row names the authenticator. Anyone can deploy a contract that returns any id. The row decides which contract may speak for it.
- Authenticators hold no state. No write anywhere can change the answer for a given hash and signature.
- `config` is left open. Twelve bytes fit beside the address in one slot. Expiry, roles or limits can go there later with no new row format. Zero is fixed as a full key, so that a wallet that finds a row knows what the row allows.
- `setSigners` replaces the whole list. One function writes rows, and a list is never half changed. Accounts hold few keys.
- The list is kept in order. New account code can read every row on chain before it takes over. Validation never reads the list.
- The Keystore checks no signature on a write. The account decides who may change its keys. The Keystore then needs no nonce handling, no signing domain and no rule for relayers.

## Backwards Compatibility

Existing accounts are not affected. An account adopts the Keystore by moving to code that reads it and writing its keys as rows.

A verifier with the `verify(key, hash, signature)` function of [ERC-7913](./eip-7913.md) does not fit the authenticator interface. It needs a contract around it that derives the id and returns it.

## Security Considerations

- A full key controls the keys and the code of the account. Wallets should show every row.
- Anyone can create an account that lists another person's key. A wallet MUST review all rows of an account before it treats a found account as the user's.
- A row is as safe as its authenticator. An authenticator that reads state or can be replaced lets someone else sign for the account. Wallets SHOULD write rows only for authenticator code they know.
- `setSigners` does not test that a key can sign for a new row. A wrong row can lock the account. Rule 4 asks the account to demand a signature from every key that joins.
- The Keystore keeps no counter for key changes. An account that accepts a signed key change or code change outside its transport's nonce has to make that signature usable once, for example with a counter in its own storage.
- An account that can make any call can call `setSigners` on the Keystore directly. That skips the account's own checks on new keys. A full key already has this authority.
- An account that accepts a `config` value it does not define can turn another wallet's limited key into a full key after a code change.
- On an EIP-7702 account the original secp256k1 key keeps full authority until the protocol switches it off. It is not a row unless the account adds it.
- A node that keeps the state that validation reads holds every row. A row costs its writer one storage slot for the row and one for the list. The 12 `config` bytes are the only bytes of a row that are free to choose. This version sets no limit on the rows of an account.

## Open points

- Frame transactions in the public mempool. The EIP-8141 draft lets validation read the sender's own storage only. It needs one addition: validation may read the sender's own rows in the Keystore. Nodes that validate with partial state need those rows as well.
- Proofs for a row on EIP-8141. The account has to learn which protocol proofs a row stands for. The reference authenticators answer that through a second function, which this version leaves out.
- First operation of an EIP-7702 account on ERC-4337. An operation that carries an `initCode` may use associated storage only with a staked factory, and this setup has no factory. The setup has to happen outside the operation, or the rule needs a case for it.
- Limit on rows. A cap per account would bound the state a row writer can add at the price of one slot.
- Canonical address. The deployer, the salt and the resulting address are not fixed yet.
- Signed key changes. A function that takes a signed list from anyone would let a relayer change keys. It is left out to keep the Keystore small.
- Names. The interface says `Signer` where the text says row and key.
- Message signing. The reference wallet supports the ERC-1271 modes described below. This ERC does not require every wallet to implement them.
- Key derivation. Two wallets have to derive the same post-quantum key from the same seed phrase.

## Reference Implementation

The contract below implements `IKeystore` in 59 code lines. It makes one call to another contract, the `STATICCALL` to the authenticator.

```solidity
contract Keystore is IKeystore {
    /// One slot: the config in the high 12 bytes, the authenticator in the low 20.
    struct Row {
        address authenticator;
        bytes12 config;
    }

    /// The account is the last key of every mapping, so every slot is keccak256(account || x).
    /// This mapping holds the number of rows of the account.
    mapping(address account => uint256) private _count;
    /// The ids of the account's rows, in the order of its list. Validation does not read them.
    mapping(uint256 index => mapping(address account => bytes32)) private _ids;
    mapping(bytes32 id => mapping(address account => Row)) private _rows;

    function authenticate(address account, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (signature.length < 20) return (0, 0);
        address authenticator = address(bytes20(signature[:20]));
        id = _ask(authenticator, abi.encodeCall(IAuthenticator.authenticate, (hash, signature[20:])));
        Row storage row = _rows[id][account];
        // The authenticator vouches only for the rows that name it.
        if (id == 0 || row.authenticator != authenticator) return (0, 0);
        config = row.config;
    }

    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    function signers(address account) external view returns (Signer[] memory list) {
        list = new Signer[](_count[account]);
        for (uint256 i; i < list.length; ++i) {
            bytes32 id = _ids[i][account];
            Row storage row = _rows[id][account];
            list[i] = Signer(id, row.config, row.authenticator);
        }
    }

    function setSigners(Signer[] calldata list) external {
        require(list.length != 0, NoSigners());
        uint256 count = _count[msg.sender];
        for (uint256 i; i < count; ++i) {
            bytes32 id = _ids[i][msg.sender];
            Row storage old = _rows[id][msg.sender];
            emit SignerRemoved(msg.sender, id, old.authenticator, old.config);
            delete _rows[id][msg.sender];
            if (i >= list.length) delete _ids[i][msg.sender];
        }
        for (uint256 i; i < list.length; ++i) {
            Signer calldata next = list[i];
            require(next.id != 0 && next.authenticator != address(0), InvalidKey(next.authenticator, next.id));
            Row storage row = _rows[next.id][msg.sender];
            require(row.authenticator == address(0), DuplicateSigner(next.authenticator, next.id));
            row.authenticator = next.authenticator;
            row.config = next.config;
            _ids[i][msg.sender] = next.id;
            emit SignerAdded(msg.sender, next.id, next.authenticator, next.config);
        }
        _count[msg.sender] = list.length;
    }

    /// A revert, or an answer that is not one word, is no key.
    function _ask(address authenticator, bytes memory input) private view returns (bytes32 id) {
        (bool ok, bytes memory result) = authenticator.staticcall(input);
        if (ok && result.length == 32) id = bytes32(result);
    }
}
```

Reference authenticators exist for the three key types named under Rows: secp256k1, leanSPHINCS, and several keys that must sign together.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
