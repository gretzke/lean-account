// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";
import {SignerValidation} from "../libraries/SignerValidation.sol";

/// @title AllOf
/// @notice Several keys as one key, which signs when every one of them has signed. A member is the 52 bytes
///
///             authenticator (20 bytes) || id (32 bytes)
///
///         and the id of the key is the Keccak-256 hash of the members, in their order. The id therefore fixes
///         which keys sign and under which authenticators. The Keystore holds only that hash, so the members
///         travel with every use. The `data` it authenticates is
///
///             count (1 byte) || members || for each member: length (2 bytes, big-endian) || its data
///
///         and the `data` of a Frames check is the members alone.
/// @dev    It has no storage. A member is a single key: it names exactly one Frames claim and takes no `data`
///         there. No two members may name the same claim, on either path, so one proof never counts twice.
contract AllOf is IAuthenticator, IFrameVerifier {
    uint256 private constant MEMBER = 52;

    /// @inheritdoc IAuthenticator
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (data.length == 0) return 0;
        uint256 membersEnd = 1 + uint8(data[0]) * MEMBER;
        if (data.length < membersEnd || _claims(data[1:membersEnd]).length == 0) return 0;
        uint256 offset = membersEnd;
        for (uint256 member = 1; member < membersEnd; member += MEMBER) {
            if (data.length < offset + 2) return 0;
            uint256 end = offset + 2 + uint16(bytes2(data[offset:offset + 2]));
            if (data.length < end) return 0;
            Core.Signer memory signer =
                Core.Signer(bytes32(data[member + 20:member + MEMBER]), 0, address(bytes20(data[member:member + 20])));
            if (!SignerValidation.verifyCalldata(signer, hash, data[offset + 2:end])) return 0;
            offset = end;
        }
        return offset == data.length ? keccak256(data[1:membersEnd]) : bytes32(0);
    }

    /// @dev No claims when `data` is not the members that the key commits to.
    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory claims) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        require(key.length == 32 && bytes32(key) != 0, UnsupportedKey());
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        if (keccak256(data) == bytes32(key)) claims = _claims(data);
    }

    /// @dev The claim of each member, or nothing when `members` is not a list of members, when a member does
    ///      not answer with one claim, or when two members answer with the same one.
    function _claims(bytes calldata members) private view returns (Claim[] memory claims) {
        if (members.length == 0 || members.length % MEMBER != 0) return claims;
        claims = new Claim[](members.length / MEMBER);
        for (uint256 i; i < claims.length; ++i) {
            bytes calldata member = members[i * MEMBER:(i + 1) * MEMBER];
            (bool ok, bytes memory answer) =
                address(bytes20(member[:20])).staticcall(abi.encodeCall(IFrameVerifier.frameClaims, (member[20:], "")));
            // One claim is an offset, a length of one and two words.
            if (!ok || answer.length != 128) return new Claim[](0);
            Claim[] memory one = abi.decode(answer, (Claim[]));
            if (one.length != 1) return new Claim[](0);
            for (uint256 j; j < i; ++j) {
                if (one[0].verifier == claims[j].verifier && one[0].key == claims[j].key) return new Claim[](0);
            }
            claims[i] = one[0];
        }
    }
}
