// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "../src/Keystore.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";

contract KeystoreTest is Test {
    Keystore store;
    address alice = address(0xa11ce);
    address bob = address(0xb0b);

    function setUp() public {
        store = new Keystore();
    }

    function list(uint256 length) internal pure returns (Core.Signer[] memory result) {
        result = new Core.Signer[](1);
        bytes memory key = new bytes(length);
        for (uint256 i; i < length; ++i) {
            key[i] = bytes1(uint8(i));
        }
        result[0] = Core.Signer(IVerifier(address(0x1234)), key);
    }

    function test_roundTripAndReplacement() public {
        uint256[7] memory sizes = [uint256(0), 1, 20, 32, 36, 64, 105];
        for (uint256 i; i < sizes.length; ++i) {
            Core.Signer[] memory expected = list(sizes[i]);
            store.setSigners(expected);
            assertEq(abi.encode(store.signers(address(this))), abi.encode(expected));
        }
        Core.Signer[] memory pair = new Core.Signer[](2);
        pair[0] = list(100)[0];
        pair[1] = list(32)[0];
        store.setSigners(pair);
        assertEq(abi.encode(store.signers(address(this))), abi.encode(pair));
        Core.Signer[] memory shorter = list(1);
        store.setSigners(shorter);
        assertEq(abi.encode(store.signers(address(this))), abi.encode(shorter));
    }

    function testFuzz_wordBoundaries(bytes memory first, bytes memory second, bytes memory third) public {
        vm.assume(first.length <= 128 && second.length <= 128 && third.length <= 128);
        Core.Signer[] memory expected = new Core.Signer[](3);
        expected[0] = Core.Signer(IVerifier(address(0x1234)), first);
        expected[1] = Core.Signer(IVerifier(address(0x5678)), second);
        expected[2] = Core.Signer(IVerifier(address(0x9abc)), third);
        store.setSigners(expected);
        assertEq(abi.encode(store.signers(address(this))), abi.encode(expected));

        bytes memory packed = abi.encodePacked(
            address(expected[0].verifier),
            uint16(first.length),
            first,
            address(expected[1].verifier),
            uint16(second.length),
            second,
            address(expected[2].verifier),
            uint16(third.length),
            third
        );
        uint256 base = uint256(keccak256(abi.encode(address(this), uint256(0))));
        for (uint256 i; i < (packed.length + 31) / 32; ++i) {
            bytes32 word;
            assembly ("memory-safe") { word := mload(add(add(packed, 32), mul(i, 32))) }
            assertEq(vm.load(address(store), bytes32(base + 1 + i)), word);
        }
    }

    function test_nonceAndIsolation() public {
        vm.prank(alice);
        vm.expectRevert(IKeystore.NoSigners.selector);
        store.increaseUpdateNonce();
        vm.prank(alice);
        store.setSigners(list(32));
        assertEq(store.updateNonce(alice), 0);
        vm.prank(alice);
        store.setSigners(list(20));
        assertEq(store.updateNonce(alice), 1);
        vm.prank(alice);
        assertEq(store.increaseUpdateNonce(), 2);
        vm.prank(bob);
        store.setSigners(list(1));
        assertEq(store.updateNonce(bob), 0);
        assertEq(store.updateNonce(alice), 2);
    }

    function test_capacityAndEmpty() public {
        vm.expectRevert(IKeystore.NoSigners.selector);
        store.setSigners(new Core.Signer[](0));
        Core.Signer[] memory exact = list(4042);
        store.setSigners(exact);
        assertEq(abi.encode(store.signers(address(this))), abi.encode(exact));
        vm.expectRevert(IKeystore.ListTooLong.selector);
        store.setSigners(list(4043));
        vm.expectRevert(IKeystore.ListTooLong.selector);
        store.setSigners(list(65536));
    }

    function test_associatedStorage() public {
        vm.record();
        vm.prank(alice);
        store.setSigners(list(100));
        store.signers(alice);
        store.updateNonce(alice);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(store));
        uint256 base = uint256(keccak256(abi.encode(alice, uint256(0))));
        for (uint256 i; i < reads.length; ++i) {
            assertLe(uint256(reads[i]) - base, 127);
        }
        for (uint256 i; i < writes.length; ++i) {
            assertLe(uint256(writes[i]) - base, 127);
        }
    }
}
