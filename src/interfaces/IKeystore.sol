// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice One ordered list of keys for each account, held outside the account. Only the account writes its
///         own list. Every wallet implementation of an account reads the list here, so the keys survive a
///         change of implementation. The events of every account come from this one contract, with the id
///         of the key as a topic.
interface IKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    function signers(address account) external view returns (IPortableAccountCore.Signer[] memory);

    /// @notice Zero while the account has its first list. Each later list adds one, and so does each call
    ///         of increaseUpdateNonce.
    function updateNonce(address account) external view returns (uint256);

    /// @notice Replace the list of the caller. The Keystore keeps what the account gives it: the account
    ///         decides which lists it accepts and who may change them. It refuses only an empty list.
    function setSigners(IPortableAccountCore.Signer[] calldata list) external;

    /// @notice Add one to the update nonce of the caller. An account does this when it changes implementation.
    function increaseUpdateNonce() external returns (uint256);
}
