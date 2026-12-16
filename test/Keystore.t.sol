// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Keystore} from "../src/Keystore.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The Keystore on its own, with plain addresses as accounts, and then under an account.
contract KeystoreTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address bob = makeAddr("bob");

    function _list(uint256 from, uint256 count) private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](count);
        for (uint256 i; i < count; ++i) {
            list[i] = Core.Signer(bytes32(from + i), 0, address(ecdsaVerifier));
        }
    }

    function _assertList(address account, Core.Signer[] memory expected) private view {
        Core.Signer[] memory held = keystore.signers(account);
        assertEq(held.length, expected.length, "the number of signers");
        for (uint256 i; i < held.length; ++i) {
            assertEq(held[i].id, expected[i].id, "an id");
            assertEq(held[i].config, expected[i].config, "a config");
            assertEq(held[i].authenticator, expected[i].authenticator, "an authenticator");
        }
    }

    function test_anAccountWithoutAListHasNoSigners() public view {
        assertEq(keystore.signers(bob).length, 0);
        assertEq(keystore.updateNonce(bob), 0);
    }

    function test_setSigners_writesTheListOfTheCallerOnly() public {
        Core.Signer[] memory alices = _list(1, 2);
        Core.Signer[] memory bobs = _list(10, 1);
        vm.prank(alice);
        keystore.setSigners(alices);
        vm.prank(bob);
        keystore.setSigners(bobs);
        _assertList(alice, alices);
        _assertList(bob, bobs);

        // Bob replaces his list. Alice's is what it was.
        bobs = _list(20, 3);
        vm.prank(bob);
        keystore.setSigners(bobs);
        _assertList(alice, alices);
        _assertList(bob, bobs);
    }

    function test_setSigners_refusesAnEmptyList() public {
        vm.expectRevert(Core.NoSigners.selector);
        vm.prank(alice);
        keystore.setSigners(new Core.Signer[](0));

        vm.prank(alice);
        keystore.setSigners(_list(1, 1));
        vm.expectRevert(Core.NoSigners.selector);
        vm.prank(alice);
        keystore.setSigners(new Core.Signer[](0));
        _assertList(alice, _list(1, 1));
    }

    function test_updateNonce_countsEveryListAfterTheFirst() public {
        vm.startPrank(alice);
        keystore.setSigners(_list(1, 1));
        assertEq(keystore.updateNonce(alice), 0);
        keystore.setSigners(_list(2, 1));
        assertEq(keystore.updateNonce(alice), 1);
        // the same list again is a change as well
        keystore.setSigners(_list(2, 1));
        assertEq(keystore.updateNonce(alice), 2);
        assertEq(keystore.increaseUpdateNonce(), 3);
        assertEq(keystore.updateNonce(alice), 3);
        vm.stopPrank();
        assertEq(keystore.updateNonce(bob), 0);
    }

    function test_setSigners_emitsWhatLeavesThenWhatJoins() public {
        Core.Signer[] memory first = _list(1, 2);
        Core.Signer[] memory second = _list(5, 1);
        vm.prank(alice);
        keystore.setSigners(first);

        vm.expectEmit(address(keystore));
        emit IKeystore.SignerRemoved(alice, first[0].id, first[0].authenticator, 0);
        vm.expectEmit(address(keystore));
        emit IKeystore.SignerRemoved(alice, first[1].id, first[1].authenticator, 0);
        vm.expectEmit(address(keystore));
        emit IKeystore.SignerAdded(alice, second[0].id, second[0].authenticator, 0);
        vm.prank(alice);
        keystore.setSigners(second);
    }

    /// A shorter list leaves nothing of the longer one behind.
    function test_setSigners_clearsTheSignersBeyondAShorterList() public {
        vm.prank(alice);
        keystore.setSigners(_list(1, 3));
        vm.prank(alice);
        keystore.setSigners(_list(7, 1));
        _assertList(alice, _list(7, 1));
        for (uint256 index = 1; index < 3; ++index) {
            uint256 slot = uint256(keccak256(abi.encode(alice, keccak256(abi.encode(index, uint256(1))))));
            assertEq(vm.load(address(keystore), bytes32(slot)), 0, "an id left behind");
            assertEq(vm.load(address(keystore), bytes32(slot + 1)), 0, "an authenticator left behind");
        }
        vm.prank(alice);
        keystore.setSigners(_list(1, 3));
        _assertList(alice, _list(1, 3));
    }

    // ------------------------------------------------------------------ under an account

    function test_anAccountReadsItsSignersFromTheKeystore() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        assertEq(account.keystore(), address(keystore));
        _assertList(address(account), _hybridSigners(alice, key));
        _assertSigners(account, keystore.signers(address(account)));
        assertEq(account.updateNonce(), keystore.updateNonce(address(account)));
    }

    /// The Keystore takes any call from the account. A list that the account sends there itself, here through
    /// `execute`, skips the checks of the wallet code: the new key gave no proof.
    function test_aDirectCallFromTheAccountSkipsTheChecksOfTheWalletCode() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        vm.deal(address(account), 1 ether);
        Core.Signer[] memory next = _list(99, 1);
        bytes memory call = abi.encodeCall(keystore.setSigners, (next));
        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(account.execute, (address(keystore), 0, call)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertList(address(account), next);
        assertEq(account.updateNonce(), 1);
    }

    function test_theAccountCodeNeedsAKeystore() public {
        vm.expectRevert(Core.NoKeystore.selector);
        new LeanAccountWith4337(entryPoint, frameHelper, IKeystore(recipient));
    }

    /// Code that reads another Keystore would not find the keys of the account.
    function test_anAccountRefusesCodeThatReadsAnotherKeystore() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper, new Keystore());

        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, address(other)));
        vm.prank(address(entryPoint));
        account.migrate(address(other), "");
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);

        LeanAccountWith4337 same = new LeanAccountWith4337(entryPoint, frameHelper, keystore);
        vm.prank(address(entryPoint));
        account.migrate(address(same), "");
        assertEq(account.implementation(), address(same));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, _hybridSigners(alice, key));
    }
}
