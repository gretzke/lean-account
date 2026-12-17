// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";
import {SignerValidation} from "../libraries/SignerValidation.sol";

/// @title AllOf
/// @notice An ordered list of authenticator and id pairs that must all sign.
contract AllOf is IAuthenticator, IFrameVerifier {
    uint256 private constant MEMBER = 52;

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

    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory claims) {
        require(key.length == 32 && bytes32(key) != 0, UnsupportedKey());
        if (data.length == 0) return claims;
        (bytes memory members, bytes[] memory memberData) = abi.decode(data, (bytes, bytes[]));
        if (members.length == 0 || members.length % MEMBER != 0 || keccak256(members) != bytes32(key)) return claims;
        uint256 count = members.length / MEMBER;
        if (memberData.length != count) return claims;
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
