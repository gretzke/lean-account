// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

/// @notice One ordered, nonempty list. Every signer must authorize a change of implementation.
///         The list lives in the shared Keystore and survives migration, including any prior rotations.
interface IPortableAccountCore {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);
    event Migrated(address indexed implementation);

    error InvalidKeystore();
    error AlreadyInitialized();
    error NoSigners();
    error NotAVerifier(IVerifier verifier);
    error InvalidKey(IVerifier verifier, bytes key);
    error DuplicateSigner(IVerifier verifier, bytes key);
    error DuplicateFrameClaim(address frameVerifier, bytes32 frameKey);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignersChanged();
    error UpdateNonceChanged();

    function keystore() external view returns (address);

    function signers() external view returns (Signer[] memory);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
