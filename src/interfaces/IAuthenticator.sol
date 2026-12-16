// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice A contract that checks the signatures of one kind of key and says which key signed. This one
///         function is the whole interface.
interface IAuthenticator {
    /// @param hash The 32 bytes that were signed.
    /// @param data The key material and the signature, in the authenticator's own format.
    /// @return id The id of the key that signed, or zero when `data` is no signature of `hash`.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
}
