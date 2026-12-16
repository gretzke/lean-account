// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice One ordered, nonempty list of keys. Each key controls the account on its own. A policy over several
///         keys, such as "all of them", is an authenticator that holds them as one key (see AllOf).
///         The keys live in the Keystore as rows, under the address of the account. They survive migration,
///         including any prior rotations.
interface IPortableAccountCore {
    /// @notice One key, which is one row of the Keystore: id | config | authenticator. `authenticator` is the
    ///         contract that checks its signatures (see IAuthenticator), and `id` is what that contract
    ///         answers for the key: an address in a word, or the hash of a public key or of a key set. An
    ///         account has one key for an id. `config` is 12 bytes for the account to read. The accounts
    ///         here define no value for it and accept only zero.
    struct Signer {
        bytes32 id;
        bytes12 config;
        address authenticator;
    }

    event Migrated(address indexed implementation);

    error AlreadyInitialized();
    error NoKeystore();
    error NoSigners();
    error NotAVerifier(address authenticator);
    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(address authenticator, bytes32 id);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignersChanged();
    error UpdateNonceChanged();

    /// @notice The Keystore that holds the keys of this account. See IKeystore.
    function keystore() external view returns (address);

    /// @notice The list the Keystore holds for this account.
    function signers() external view returns (Signer[] memory);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one. It is the
    ///         Keystore's count for this account, independent of the transport's transaction or UserOperation
    ///         nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
