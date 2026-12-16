# Architecture

A short map of how the account works. The [README](README.md) has the details.

There are four parts:

1. **The account address.** It holds the funds and runs the wallet code.
2. **The wallet code.** It decides when a transaction is approved. It can be replaced.
3. **The Keystore.** One contract for all accounts. It holds the key list of each account.
4. **Authenticators.** These are separate contracts. Each one checks signatures for one kind of key.

## The account in one picture

The example account below has two keys. Either key controls the account on its own.

```mermaid
flowchart LR
    subgraph ACC["Account, one address"]
        CODE["Wallet code<br/>replaceable"]
    end

    subgraph KS["Keystore, one contract for all accounts"]
        subgraph LIST["Key list of this account"]
            K0["Key 0<br/>id, config, authenticator"]
            K1["Key 1<br/>id, config, authenticator"]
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

- The account stores no keys. Its wallet code knows the address of the Keystore and reads the account's list
  from it.
- Only the account can write its own list. The Keystore takes the caller's address as the account.
- Each key stores the address of its authenticator. That address is the only link from a key to an
  authenticator.
- `AllOf` is an authenticator like the others. Its key stands for several member keys, and all of them must
  sign.
- The default account has one key: an `AllOf` key over an ECDSA key and a leanSPHINCS key.

## How keys are stored

The [Keystore](src/Keystore.sol) holds one ordered list of keys for each account. Every wallet code reads
the same Keystore, so the keys survive a change of wallet code.

A key has three fields:

| Field | Size | What it is |
| --- | --- | --- |
| `id` | 32 bytes | Names the key under its authenticator. |
| `config` | 12 bytes | Reserved. It must be zero today. |
| `authenticator` | 20 bytes | The address of the contract that checks this key's signatures. |

What goes in `id` depends on the authenticator:

| Authenticator | `id` |
| --- | --- |
| `EcdsaVerifier` | The signer's address |
| `LeanSphincsVerifier` | The hash of the public key |
| `AllOf` | The hash of its member keys |

The Keystore does not hold a leanSPHINCS public key or the members of an `AllOf` key. The signature carries
them, and the authenticator checks them against the hash in `id`.

The Keystore emits an event for each key that joins or leaves a list, with the account and the `id` as
topics. One log filter on an `id` finds every account that the key controls.

## How a transaction is approved

```mermaid
sequenceDiagram
    participant S as Sender
    participant A as Account
    participant K as Keystore
    participant U as Authenticator of that key

    S->>A: Transaction, key number, signature
    A->>K: Which keys does this account have?
    K-->>A: The key list
    A->>U: Did key id sign this transaction?
    U-->>A: Yes or no
    Note over A: On yes, approve and run the transaction
```

`AllOf` passes the question on to the authenticator of each member key. It answers yes only when all of
them do.

The question depends on the transaction type:

| Transaction type | What the account asks the authenticator |
| --- | --- |
| ERC-4337 | "Is this a valid signature for key `id`?" The call is `verify`. |
| Frames (EIP-8141) | "Which proofs does key `id` need?" The call is `frameClaims`. The protocol checks the proofs, and the account checks that the transaction has them. |

On Frames, the draft public mempool rules let validation read only the account's own storage. Reading the
Keystore needs an addition to that rule.

## What can change

| Action | Call | What changes | What stays |
| --- | --- | --- | --- |
| Rotate keys | `setSigners`, or `setSigners4337` on ERC-4337 | The key list in the Keystore | The address and the wallet code |
| Change wallet | `migrate` | The wallet code | The address and the key list |

One current key approves either action. `setSigners` asks every new key to prove itself before it joins the
list. Before a
migration, the new wallet code confirms that it reads the same Keystore and can use the current keys.

## Where the code is

| Part | File |
| --- | --- |
| Keystore | [`src/Keystore.sol`](src/Keystore.sol) |
| Key record | [`src/interfaces/IPortableAccountCore.sol`](src/interfaces/IPortableAccountCore.sol) |
| Wallet code for Frames, the first code of every new account | [`src/LeanAccount.sol`](src/LeanAccount.sol) |
| Wallet code for Frames and ERC-4337 | [`src/LeanAccountWith4337.sol`](src/LeanAccountWith4337.sol) |
| Authenticators | [`src/verifiers/`](src/verifiers) |
| Account creation, at an address fixed by the first key list | [`src/UniversalAccountFactory.sol`](src/UniversalAccountFactory.sol) |
