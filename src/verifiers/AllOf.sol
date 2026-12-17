// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";
import {SignerValidation} from "../libraries/SignerValidation.sol";

/// @title AllOf
/// @notice Several keys as one key, which signs when every member has signed. A member is
///         authenticator (20 bytes) || id (32 bytes). The key id is the Keccak-256 hash of the ordered
///         members, fixing which keys sign and under which authenticators.
/// @dev    The Keystore holds only the id, so members travel with every use. Authentication data is
///         count (1 byte) || members || for each member: length (2 bytes, big-endian) || its data.
///         Frames data is abi.encode(bytes members, bytes[] memberData). Each member receives its own
///         claim data, such as a leanSPHINCS public key. Duplicate members cannot authenticate and duplicate
///         claims across members return an empty list, so one proof cannot count twice.
contract AllOf is IAuthenticator, IFrameVerifier {
    uint256 private constant MEMBER = 52;

    /// @inheritdoc IAuthenticator
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (data.length == 0) return 0;
        uint256 membersEnd = 1 + uint8(data[0]) * MEMBER;
        if (membersEnd == 1 || data.length < membersEnd) return 0;
        bool valid = true;
        uint256 offset = membersEnd;
        for (uint256 member = 1; member < membersEnd; member += MEMBER) {
            if (data.length < offset + 2) return 0;
            uint256 end = offset + 2 + uint16(bytes2(data[offset:offset + 2]));
            if (data.length < end) return 0;
            Core.Signer memory signer =
                Core.Signer(bytes32(data[member + 20:member + MEMBER]), 0, address(bytes20(data[member:member + 20])));
            for (uint256 previous = 1; previous < member; previous += MEMBER) {
                if (keccak256(data[previous:previous + MEMBER]) == keccak256(data[member:member + MEMBER])) {
                    valid = false;
                }
            }
            if (!SignerValidation.verifyCalldata(signer, hash, data[offset + 2:end])) valid = false;
            offset = end;
        }
        return valid && offset == data.length ? keccak256(data[1:membersEnd]) : bytes32(0);
    }

    /// @inheritdoc IFrameVerifier
    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory claims) {
        require(key.length == 32 && bytes32(key) != 0, UnsupportedKey());
        if (data.length == 0) return claims;
        (bytes memory members, bytes[] memory memberData) = abi.decode(data, (bytes, bytes[]));
        if (members.length == 0 || members.length % MEMBER != 0 || keccak256(members) != bytes32(key)) return claims;
        uint256 count = members.length / MEMBER;
        if (count > type(uint8).max || memberData.length != count) return claims;
        Claim[][] memory parts = new Claim[][](count);
        uint256 total;
        for (uint256 i; i < count; ++i) {
            address authenticator;
            bytes32 id;
            assembly ("memory-safe") {
                let start := add(add(members, 32), mul(i, 52))
                authenticator := shr(96, mload(start))
                id := mload(add(start, 20))
            }
            for (uint256 j; j < i; ++j) {
                address previousAuthenticator;
                bytes32 previousId;
                assembly ("memory-safe") {
                    let start := add(add(members, 32), mul(j, 52))
                    previousAuthenticator := shr(96, mload(start))
                    previousId := mload(add(start, 20))
                }
                if (previousAuthenticator == authenticator && previousId == id) return new Claim[](0);
            }
            if (authenticator.code.length == 0) return new Claim[](0);
            try IFrameVerifier(authenticator).frameClaims(abi.encodePacked(id), memberData[i]) returns (
                Claim[] memory part
            ) {
                if (part.length == 0) return new Claim[](0);
                parts[i] = part;
                total += part.length;
            } catch {
                return new Claim[](0);
            }
        }
        claims = new Claim[](total);
        uint256 cursor;
        for (uint256 i; i < count; ++i) {
            for (uint256 j; j < parts[i].length; ++j) {
                Claim memory next = parts[i][j];
                for (uint256 k; k < cursor; ++k) {
                    if (next.verifier == claims[k].verifier && keccak256(next.key) == keccak256(claims[k].key)) {
                        return new Claim[](0);
                    }
                }
                claims[cursor++] = next;
            }
        }
    }
}
