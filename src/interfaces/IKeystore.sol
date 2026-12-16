// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice The keys of every account, held outside the account as rows. A row is
///
///             id (32 bytes) | config (12 bytes) | authenticator (20 bytes)
///
///         and the Keystore files it under the account and the id. Only the account writes its own rows.
///         Every wallet implementation of an account reads the rows here, so the keys survive a change of
///         implementation. The events of every account come from this one contract, with the id of the key
///         as a topic.
interface IKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    /// @notice The key of `account` that signed `hash`, with its config. `signature` is
    ///
    ///             authenticator (20 bytes) || data
    ///
    ///         The Keystore asks the authenticator which key signed `data`, and reads the row of that key.
    ///         The id is zero when no key of the account signed. It never reverts.
    function authenticate(address account, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes32 id, bytes12 config);

    /// @notice The row of one key. All zero when the account has no key with that id.
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);

    /// @notice All rows of the account, in the order the account gave them.
    function signers(address account) external view returns (IPortableAccountCore.Signer[] memory);

    /// @notice Zero while the account has its first rows. Each later call of setSigners adds one, and so does
    ///         each call of increaseUpdateNonce.
    function updateNonce(address account) external view returns (uint256);

    /// @notice Replace the rows of the caller. The account decides which keys it accepts and who may change
    ///         them. The Keystore refuses an empty list, a zero id, a zero authenticator and an id that is
    ///         in the list twice.
    function setSigners(IPortableAccountCore.Signer[] calldata list) external;

    /// @notice Add one to the update nonce of the caller. An account does this when it changes implementation.
    function increaseUpdateNonce() external returns (uint256);
}
