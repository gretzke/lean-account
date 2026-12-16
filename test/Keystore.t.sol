// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Keystore} from "../src/Keystore.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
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
            bytes32 slot = keccak256(abi.encode(alice, keccak256(abi.encode(index, uint256(1)))));
            assertEq(vm.load(address(keystore), slot), 0, "an id left behind");
        }
        for (uint256 id = 1; id <= 3; ++id) {
            (bytes12 config, address authenticator) = keystore.signer(alice, bytes32(id));
            assertEq(authenticator, address(0), "a row left behind");
            assertEq(config, 0, "a config left behind");
        }
        vm.prank(alice);
        keystore.setSigners(_list(1, 3));
        _assertList(alice, _list(1, 3));
    }

    /// A row is one slot under the account and the id: the config in the high 12 bytes, the authenticator in
    /// the low 20.
    function test_aRowIsOneSlot() public {
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = Core.Signer(keccak256("an id"), bytes12(uint96(7)), address(ecdsaVerifier));
        vm.prank(alice);
        keystore.setSigners(list);
        bytes32 slot = keccak256(abi.encode(alice, keccak256(abi.encode(list[0].id, uint256(2)))));
        assertEq(
            vm.load(address(keystore), slot), bytes32(abi.encodePacked(bytes12(uint96(7)), address(ecdsaVerifier)))
        );
        (bytes12 config, address authenticator) = keystore.signer(alice, list[0].id);
        assertEq(config, bytes12(uint96(7)));
        assertEq(authenticator, address(ecdsaVerifier));
        (config, authenticator) = keystore.signer(bob, list[0].id);
        assertEq(authenticator, address(0), "the row of another account");
        assertEq(config, 0);
    }

    /// The Keystore asks the authenticator that the signature names, and answers with the row of the key
    /// that signed.
    function test_authenticate_findsTheRowOfTheKeyThatSigned() public {
        (address carol, uint256 carolKey) = makeAddrAndKey("carol");
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = Core.Signer(bytes32(uint256(uint160(carol))), bytes12(uint96(7)), address(ecdsaVerifier));
        vm.prank(alice);
        keystore.setSigners(list);
        bytes32 hash = keccak256("a message");
        bytes memory proof = _ecdsa(carolKey, hash);
        IAuthenticator other = new EcdsaVerifier();

        (bytes32 id, bytes12 config) = keystore.authenticate(alice, hash, _by(ecdsaVerifier, proof));
        assertEq(id, list[0].id);
        assertEq(config, bytes12(uint96(7)));

        (id, config) = keystore.authenticate(bob, hash, _by(ecdsaVerifier, proof));
        assertEq(id, 0, "another account");
        assertEq(config, 0);
        (id,) = keystore.authenticate(alice, keccak256("another message"), _by(ecdsaVerifier, proof));
        assertEq(id, 0, "another hash");
        (id,) = keystore.authenticate(alice, hash, _by(other, proof));
        assertEq(id, 0, "an authenticator that the row does not name");
        (id,) = keystore.authenticate(alice, hash, _by(IAuthenticator(recipient), proof));
        assertEq(id, 0, "an authenticator without code");
        (id,) = keystore.authenticate(alice, hash, abi.encodePacked(address(ecdsaVerifier)));
        assertEq(id, 0, "no data");
        (id,) = keystore.authenticate(alice, hash, proof);
        assertEq(id, 0, "no authenticator in front");
        (id,) = keystore.authenticate(alice, hash, hex"0102");
        assertEq(id, 0, "less than an address");
        (id,) = keystore.authenticate(alice, hash, "");
        assertEq(id, 0, "nothing");
    }

    function test_setSigners_refusesWhatIsNoRow() public {
        Core.Signer[] memory list = _list(1, 2);
        list[1].id = 0;
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, list[1].authenticator, bytes32(0)));
        vm.prank(alice);
        keystore.setSigners(list);

        list = _list(1, 2);
        list[1].authenticator = address(0);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, address(0), list[1].id));
        vm.prank(alice);
        keystore.setSigners(list);

        // one id has one row, also under another authenticator
        list = _list(1, 2);
        list[1].id = list[0].id;
        list[1].authenticator = address(leanSphincsVerifier);
        vm.expectRevert(abi.encodeWithSelector(Core.DuplicateSigner.selector, address(leanSphincsVerifier), list[0].id));
        vm.prank(alice);
        keystore.setSigners(list);
        assertEq(keystore.signers(alice).length, 0);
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
