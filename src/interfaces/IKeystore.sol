// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice Stores one ordered signer list and update nonce per account.
/// @dev Only the caller writes its record. The account checks keys and verifiers, not the Keystore.
interface IKeystore {
    error NoSigners();
    error ListTooLong();

    event SignersSet(address indexed account, uint256 updateNonce);

    /// @notice Return the account's list, or an empty list if it has no record.
    function signers(address account) external view returns (IPortableAccountCore.Signer[] memory);
    /// @notice Return the account's update nonce, initially zero.
    function updateNonce(address account) external view returns (uint256);
    /// @notice Replace the caller's nonempty list. The first write leaves the nonce at zero.
    ///         Each later write increments it once.
    function setSigners(IPortableAccountCore.Signer[] calldata list) external;
    /// @notice Increment and return the caller's nonce. Reverts if the caller has no list.
    function increaseUpdateNonce() external returns (uint256);
}
