// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "../interfaces/ILeanSphincs.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";

/// @title LeanSphincsVerifier
/// @notice leanSphincs. The id of a key is the Keccak-256 hash of the public key, which is also the key of its
///         Frames claim. The public key is 36 bytes: the public seed `P` then the root, 18 bytes each. The
///         `data` it authenticates is the public key, then the 5,646 bytes that sign the 36-byte message
///
///             hash || 0x00000000
///
///         which is the proof the Frames proof verifier takes.
/// @dev    It puts the public key and the hash in the words that upstream's verifier takes, and asks it: that
///         contract answers false to anything that is not a signature.
contract LeanSphincsVerifier is IAuthenticator, IFrameVerifier {
    uint256 private constant PUBLIC_KEY = 36;

    ILeanSphincs public immutable leanSphincs;
    /// @notice The proof frame verifier for the same leanSPHINCS parameters and key encoding.
    address public immutable frameVerifier;

    /// @notice There is no code at the address of the leanSphincs verifier.
    error NoLeanSphincs();
    /// @notice A proof frame verifier address is required.
    error NoFrameVerifier();

    constructor(ILeanSphincs leanSphincs_, address frameVerifier_) {
        require(address(leanSphincs_).code.length != 0, NoLeanSphincs());
        // A protocol verifier can have no EVM bytecode.
        require(frameVerifier_ != address(0), NoFrameVerifier());
        leanSphincs = leanSphincs_;
        frameVerifier = frameVerifier_;
    }

    /// @inheritdoc IAuthenticator
    /// @dev A `bytes18` widens to a word with zeros after it, which is how the verifier takes the two halves of
    ///      the public key; the bytes 32 to 35 of the message are the zeros of `m1`. A zero root is not a
    ///      public key: it is an argument left unset.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        bool hasKey = data.length >= PUBLIC_KEY;
        bool validKey = hasKey && bytes18(data[18:PUBLIC_KEY]) != 0;
        bytes18 seed = validKey ? bytes18(data[:18]) : bytes18(0);
        bytes18 root = validKey ? bytes18(data[18:PUBLIC_KEY]) : bytes18(0);
        bytes calldata proof = hasKey ? data[PUBLIC_KEY:] : data[data.length:];
        bool verified = leanSphincs.verify(seed, root, hash, 0, proof);
        return validKey && verified ? keccak256(data[:PUBLIC_KEY]) : bytes32(0);
    }

    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory claims) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        require(key.length == 32 && bytes32(key) != 0, UnsupportedKey());
        if (data.length != PUBLIC_KEY || bytes18(data[18:]) == 0 || keccak256(data) != bytes32(key)) return claims;
        claims = new Claim[](1);
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        claims[0] = Claim(frameVerifier, data);
    }
}
