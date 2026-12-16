// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";

/// @title EcdsaVerifier
/// @notice The id of a key is its Ethereum address in a 32-byte word, which is also the key of its Frames claim.
///         ERC-4337 uses `r || s || v` with v = 27 or 28 over the unprefixed hash. The Frames proof
///         verifier uses `v || r || s` with v = 0 or 1.
contract EcdsaVerifier is IAuthenticator, IFrameVerifier {
    /// @dev The protocol verifier address in the EIP-8141 draft.
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    /// @inheritdoc IAuthenticator
    function authenticate(bytes32 hash, bytes calldata data) external pure returns (bytes32) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, data);
        return err == ECDSA.RecoverError.NoError ? bytes32(uint256(uint160(recovered))) : bytes32(0);
    }

    function frameClaims(bytes calldata key, bytes calldata data) external pure returns (Claim[] memory claims) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        require(key.length == 32 && bytes32(key) != 0 && uint256(bytes32(key)) >> 160 == 0, UnsupportedKey());
        if (data.length != 0) return claims;
        claims = new Claim[](1);
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        claims[0] = Claim(SECP256K1_FRAME_VERIFIER, bytes32(key));
    }
}
