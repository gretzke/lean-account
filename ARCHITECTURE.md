# Architecture

A short map of how the account works. The [README](README.md) has the details.

There are four parts:

1. The account address. It holds the funds and runs the wallet code.
2. The wallet code. It decides when a transaction is approved. It can be replaced.
3. The Keystore. One contract for all accounts. It holds the keys of each account, one row for each key.
4. Authenticators. These are separate contracts. Each one checks signatures for one kind of key and says
   which key signed.

## The account in one picture

The example account below has two keys. Either key controls the account on its own.

```mermaid
flowchart LR
    subgraph ACC["Account, one address"]
        CODE["Wallet code<br/>replaceable"]
    end

    subgraph KS["Keystore, one contract for all accounts"]
        subgraph LIST["Rows of this account"]
            K0["Row of key A<br/>id, config, authenticator"]
            K1["Row of key B<br/>id, config, authenticator"]
        end
    end

    subgraph AUTH["Authenticators, separate contracts"]
        AO["AllOf<br/>every member key must sign"]
        EV["EcdsaVerifier"]
        LV["LeanSphincsVerifier"]
    end

    CODE -->|"reads and writes"| LIST
    K0 -->|"authenticator"| AO
    K1 -->|"authenticator"| LV
    AO -->|"member"| EV
    AO -->|"member"| LV
```

- The account stores no keys. Its wallet code knows the address of the Keystore and reads the account's rows
  from it.
- Only the account can write its own rows. The Keystore takes the caller's address as the account.
- Each row stores the address of its authenticator. That address is the only link from a key to an
  authenticator.
- `AllOf` is an authenticator like the others. Its key stands for several member keys, and all of them must
  sign.
- The default account has one key: an `AllOf` key over an ECDSA key and a leanSPHINCS key.

## How keys are stored

The [Keystore](src/Keystore.sol) holds one row for each key of each account. Every wallet code reads the
same Keystore, so the keys survive a change of wallet code.

A row has three fields:

| Field | Size | What it is |
| --- | --- | --- |
| `id` | 32 bytes | Names the key. The authenticator derives it from the public key. |
| `config` | 12 bytes | For the account, which decides how to read it. These wallets accept zero only. |
| `authenticator` | 20 bytes | The address of the contract that checks this key's signatures. |

The Keystore files a row under the account and the `id`. What it stores for a key is therefore one 32-byte
slot, which holds `config` and `authenticator`. An account has one row for an `id`.

What goes in `id` depends on the authenticator:

| Authenticator | `id` |
| --- | --- |
| `EcdsaVerifier` | The signer's address |
| `LeanSphincsVerifier` | The hash of the public key |
| `AllOf` | The hash of its member keys |

The Keystore does not hold a leanSPHINCS public key or the members of an `AllOf` key. The signature or
Frames claim data carries them, and the authenticator hashes them to get the `id`.

The Keystore emits an event for each key that joins or leaves a list, with the account and the `id` as
topics. One log filter on an `id` finds every account that the key controls.

## How a transaction is approved

```mermaid
sequenceDiagram
    participant S as Sender
    participant A as Account
    participant K as Keystore
    participant U as Authenticator named in the signature

    S->>A: Transaction and signature
    A->>K: Which of my keys signed this?
    K->>U: Which key signed this?
    U-->>K: The id of the key
    Note over K: Read the account's row for that id
    K-->>A: The id and its config, or nothing
    Note over A: On an id, approve and run the transaction
```

A signature is the address of an authenticator, followed by the data that authenticator expects.

An authenticator has one function, `authenticate(hash, data)`. It returns the `id` of the key that signed,
or zero. It keeps no state.

The Keystore reads one storage slot here: the account's row for the `id` that came back. The row must name
the authenticator that answered. Anyone can deploy a contract that returns any `id`, and this check keeps
such a contract from signing for the account.

`AllOf` passes the question on to the authenticator of each member key. It answers with its own `id` only
when every member signed.

The steps depend on the transaction type:

| Transaction type | How the key is checked |
| --- | --- |
| ERC-4337 | As in the picture. The call is `authenticate`. |
| Frames (EIP-8141) | The transaction names the key by its `id`. The account reads that row from the Keystore and asks the authenticator "Which proofs does this key need?" The call is `frameClaims`. The protocol checks the proofs, and the account checks that the transaction has them. |

`frameClaims(id, data)` takes a 32-byte id and data for key material that the row does not store.
ECDSA needs empty data. leanSPHINCS takes the 36-byte public key and checks its hash against the id.
`AllOf` takes `abi.encode(bytes members, bytes[] memberData)` and passes each entry to its member. It
concatenates their claims and returns an empty list for a missing or duplicate claim. The same data format
applies to verification, rotation, claim-based installation and ERC-1271 claim mode.

Both wallets implement ERC-1271. Inline signatures are `authenticator (20 bytes) || data`, checked by the
Keystore over `messageHash(hash)`. The EIP-712 domain is `LeanAccount`, version `1`, chain ID and account,
and the type is `AccountMessage(bytes32 hash)`. Claim signatures are `bytes20(0) || id || data` and require
all claims of the current zero-config row over the same digest. Claim mode returns failure outside Frames.
Retaining a key preserves its signature through other key rotations and migration to code using the same
Keystore. Removing the key invalidates it.

For installation by signature, every initial row signs the migration digest. The packed input contains one
two-byte big-endian length and one full `authenticator || data` proof per row in order. For claim-based
installation, `claimData` contains one Frames data entry per initial row. Every row must prove all its claims
on the migration digest.

On Frames, the draft public mempool rules let validation read only the account's own storage. Reading the
Keystore needs an addition to that rule.

## What can change

| Action | Call | What changes | What stays |
| --- | --- | --- | --- |
| Rotate keys | `setSigners`, or `setSigners4337` on ERC-4337 | The rows in the Keystore | The address and the wallet code |
| Change wallet | `migrate` | The wallet code | The address and the rows |

One current key approves either action. `setSigners` asks every new key to prove itself before it joins.
Before a migration, the new wallet code confirms that it reads the same Keystore and can use the current
keys.

## Where the code is

| Part | File |
| --- | --- |
| Keystore | [`src/Keystore.sol`](src/Keystore.sol) |
| Row | [`src/interfaces/IPortableAccountCore.sol`](src/interfaces/IPortableAccountCore.sol) |
| Authenticator interface | [`src/interfaces/IAuthenticator.sol`](src/interfaces/IAuthenticator.sol) |
| Wallet code for Frames, the first code of every new account | [`src/LeanAccount.sol`](src/LeanAccount.sol) |
| Wallet code for Frames and ERC-4337 | [`src/LeanAccountWith4337.sol`](src/LeanAccountWith4337.sol) |
| Authenticators | [`src/verifiers/`](src/verifiers) |
| Account creation, at an address fixed by the first key list | [`src/UniversalAccountFactory.sol`](src/UniversalAccountFactory.sol) |
