// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystore} from "./interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";

/// @notice Stores each account's signer list and update nonce without checking verifier keys.
/// @dev Each record occupies keccak256(abi.encode(account, 0)) + n, for n <= 127.
///      This is ERC-7562 associated storage and can be read during validation.
contract Keystore is IKeystore {
    /// @dev The header packs uint128 updateNonce and uint128 byteLength into one word.
    ///      Up to 127 data words hold verifier (20 bytes), key length (2 bytes), and key per signer.
    struct Record {
        uint128 updateNonce;
        uint128 byteLength;
        bytes32[127] data;
    }

    mapping(address account => Record) private records;

    function signers(address account) external view returns (Core.Signer[] memory list) {
        Record storage record = records[account];
        uint256 length = record.byteLength;
        bytes memory packed = new bytes(length);
        for (uint256 i; i < (length + 31) / 32; ++i) {
            bytes32 word = record.data[i];
            assembly ("memory-safe") { mstore(add(add(packed, 32), mul(i, 32)), word) }
        }
        uint256 count;
        for (uint256 pos; pos < length; ++count) {
            uint256 keyLength = (uint256(uint8(packed[pos + 20])) << 8) | uint8(packed[pos + 21]);
            pos += 22 + keyLength;
        }
        list = new Core.Signer[](count);
        uint256 offset;
        for (uint256 i; i < count; ++i) {
            address verifier;
            assembly ("memory-safe") { verifier := shr(96, mload(add(add(packed, 32), offset))) }
            uint256 keyLength = (uint256(uint8(packed[offset + 20])) << 8) | uint8(packed[offset + 21]);
            bytes memory key = new bytes(keyLength);
            offset += 22;
            assembly ("memory-safe") {
                mcopy(add(key, 32), add(add(packed, 32), offset), keyLength)
            }
            offset += keyLength;
            list[i] = Core.Signer(IVerifier(verifier), key);
        }
    }

    function updateNonce(address account) external view returns (uint256) {
        return records[account].updateNonce;
    }

    function setSigners(Core.Signer[] calldata list) external {
        require(list.length != 0, NoSigners());
        uint256 length;
        for (uint256 i; i < list.length; ++i) {
            require(list[i].key.length <= type(uint16).max, ListTooLong());
            length += 22 + list[i].key.length;
            require(length <= 4064, ListTooLong());
        }
        // A full word is written for each address, including beyond a short final header.
        bytes memory packed = new bytes(length + 32);
        assembly ("memory-safe") { mstore(packed, length) }
        uint256 offset;
        for (uint256 i; i < list.length; ++i) {
            Core.Signer calldata signer = list[i];
            address verifier = address(signer.verifier);
            bytes calldata key = signer.key;
            assembly ("memory-safe") {
                let dest := add(add(packed, 32), offset)
                mstore(dest, shl(96, verifier))
                mstore8(add(dest, 20), shr(8, key.length))
                mstore8(add(dest, 21), key.length)
                calldatacopy(add(dest, 22), key.offset, key.length)
            }
            offset += 22 + key.length;
        }
        Record storage record = records[msg.sender];
        if (record.byteLength != 0) ++record.updateNonce;
        record.byteLength = uint128(length);
        for (uint256 i; i < (length + 31) / 32; ++i) {
            bytes32 word;
            assembly ("memory-safe") { word := mload(add(add(packed, 32), mul(i, 32))) }
            record.data[i] = word;
        }
        emit SignersSet(msg.sender, record.updateNonce);
    }

    function increaseUpdateNonce() external returns (uint256) {
        Record storage record = records[msg.sender];
        require(record.byteLength != 0, NoSigners());
        return ++record.updateNonce;
    }
}
