// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DefaultVerifiers} from "../src/libraries/DefaultVerifiers.sol";

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Counter, Setup} from "./utils/Setup.sol";

contract RevertingVerifier is IAuthenticator, IFrameVerifier {
    function authenticate(bytes32, bytes calldata) external pure returns (bytes32) {
        revert("the second verifier was called");
    }

    function frameClaims(bytes calldata, bytes calldata) external pure returns (Claim[] memory claims) {
        claims = new Claim[](1);
        claims[0] = Claim(address(0x81a3), abi.encode(uint256(1)));
    }
}

/// LeanAccountWith4337 under the EntryPoint v0.9. The user operations are signed in the test: ECDSA by
/// the cheatcode, leanSphincs by test/utils/LeanSphincsSigner.sol.
contract LeanAccountTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// ERC-1967: where a proxy keeps the address of its implementation.
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function _refused(IPortableAccountCore.Signer[] memory signers, bytes memory err) internal {
        vm.expectRevert(err);
        implementation.checkSigners(signers);
    }

    function test_checkSignersRejectsInvalidMigrationPolicy() public {
        bytes memory good = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](0);
        _refused(signers, abi.encodeWithSelector(IPortableAccountCore.NoSigners.selector));

        signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));

        // a verifier without code
        IAuthenticator nothing = IAuthenticator(makeAddr("no verifier"));
        signers[1] = _signer(nothing, good);
        _refused(signers, abi.encodeWithSelector(IPortableAccountCore.NotAVerifier.selector, nothing));

        // a contract that is no verifier
        signers[1] = _signer(IAuthenticator(address(counter)), good);
        _refused(signers, abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, counter, keccak256(good)));

        // a zero id
        signers[1] = _signer(leanSphincsVerifier, "");
        _refused(signers, abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, leanSphincsVerifier, 0));

        // a config, which this account does not define
        signers[1] = _signer(leanSphincsVerifier, good);
        signers[1].config = bytes12(uint96(1));
        _refused(
            signers,
            abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, leanSphincsVerifier, keccak256(good))
        );

        // an ECDSA id that is the zero address, an address at the start of the word, a hash
        signers[1] = _signer(leanSphincsVerifier, good);
        bytes32[3] memory badOwner = [bytes32(0), bytes32(bytes20(alice)), keccak256(good)];
        for (uint256 i = 0; i < badOwner.length; i++) {
            signers[0] = _signer(ecdsaVerifier, abi.encodePacked(badOwner[i]));
            _refused(
                signers, abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, ecdsaVerifier, badOwner[i])
            );
        }

        // the same signer twice
        signers[0] = _signer(leanSphincsVerifier, good);
        _refused(
            signers,
            abi.encodeWithSelector(IPortableAccountCore.DuplicateSigner.selector, leanSphincsVerifier, keccak256(good))
        );

        // The Keystore files a row under the id, so the same id under a second authenticator is refused too.
        signers[0] = _signer(new_LeanSphincsVerifier(), good);
        _refused(
            signers,
            abi.encodeWithSelector(IPortableAccountCore.DuplicateSigner.selector, leanSphincsVerifier, keccak256(good))
        );

        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(implementation.checkSigners(signers), address(keystore));
    }

    function new_LeanSphincsVerifier() internal returns (IAuthenticator) {
        return IAuthenticator(
            deployCode("LeanSphincsVerifier.sol:LeanSphincsVerifier", abi.encode(leanSphincs, leanSphincsProof))
        );
    }

    /// An account gets its signers once, during creation; the implementation gets none.
    function test_initialize_onlyOnceAndNotTheImplementation() public {
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, _key("alice"));
        IPortableAccountCore.Signer[] memory mallory =
            _leanSphincsSigners(bytes18(keccak256("m")), bytes18(keccak256("m")));
        LeanAccountWith4337 account = _create(signers);

        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        _assertSigners(account, signers);

        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        implementation.initialize4337(mallory);
        assertEq(implementation.signers().length, 0);

        // a proxy takes its signers as it is made: one made without them never has any
        LeanAccountWith4337 bare = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        bare.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        bare.initialize4337(mallory);
    }

    // ------------------------------------------------------------------ the default account, through the EntryPoint

    function test_handleOps_erc7821SingleAndMultipleCalls() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);

        PackedUserOperation memory op =
            _op(address(account), "", _singleCall(address(counter), 0, abi.encodeCall(Counter.increment, ())));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _logGas("handleOps, one call from a default account", op);
        assertEq(counter.count(), 1);

        Execution[] memory calls = new Execution[](3);
        calls[0] = Execution(address(counter), 0, abi.encodeCall(Counter.increment, ()));
        calls[1] = Execution(address(counter), 1 wei, abi.encodeCall(Counter.increment, ()));
        calls[2] = Execution(recipient, 2 ether, "");
        op = _op(address(account), "", _batch(calls));
        assertEq(op.nonce, 1);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(counter.count(), 3);
        assertEq(address(counter).balance, 1 wei);
        assertEq(recipient.balance, 2 ether);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    /// A default account has one signer, which needs both signatures, each of its own key, in the order of its
    /// members.
    function test_handleOps_needsBothSignatures() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory members = _members(alice, key);
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory pq = _sphincs(key, hash);

        bytes[11] memory refused = [
            _by(allOf, _allOf(members, _pack(pq))), // no ECDSA signature
            _by(allOf, _allOf(members, _pack(ecdsa))), // no leanSphincs signature
            _by(allOf, _allOf(members, _pack(ecdsa, ""))), // an empty leanSphincs signature
            _by(allOf, _allOf(members, _pack("", pq))), // an empty ECDSA signature
            _by(allOf, _allOf(members, _pack(pq, ecdsa))), // the other order
            _by(allOf, _allOf(members, _pack(_ecdsa(malloryKey, hash), pq))), // ECDSA of another key
            _by(allOf, _allOf(members, _pack(ecdsa, _sphincs(_key("mallory"), hash)))), // leanSphincs of another key
            _by(allOf, _allOf(members, _pack(ecdsa, pq, ecdsa))), // a signature too many
            _by(ecdsaVerifier, _allOf(members, _pack(ecdsa, pq))), // an authenticator that is not the signer's
            _allOf(members, _pack(ecdsa, pq)), // no authenticator in front
            _by(allOf, _pack(ecdsa, pq)) // no members
        ];
        for (uint256 i = 0; i < refused.length; i++) {
            op.signature = refused[i];
            _expectFailedOp("AA24 signature error");
            _handle(op);
        }
        assertEq(recipient.balance, 0);

        op.signature = _by(allOf, _allOf(members, _pack(ecdsa, pq)));
        _handle(op);
        _logGas("handleOps, one payment from a default account", op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_erc7821OnlySupportsAtomicBatchesWithoutOpData() public {
        bytes32 withOpData = hex"01000000000078210001";
        assertTrue(implementation.supportsExecutionMode(BATCH_MODE));
        assertFalse(implementation.supportsExecutionMode(withOpData));
        assertFalse(implementation.supportsExecutionMode(hex"01000000000078210002"));
        assertFalse(implementation.supportsExecutionMode(bytes32(0)));
        assertTrue(implementation.supportsExecution4337(address(entryPoint), IERC7821.execute.selector));
        assertFalse(implementation.supportsExecution4337(alice, IERC7821.execute.selector));

        vm.prank(address(entryPoint));
        vm.expectRevert(ERC7821.UnsupportedExecutionMode.selector);
        implementation.execute(withOpData, abi.encode(new Execution[](0), hex"1234"));
    }

    function test_legacyExecutionSelectorsRemoved() public {
        bytes[2] memory legacy = [
            abi.encodeCall(BaseAccount.execute, (recipient, 0, "")),
            abi.encodeCall(BaseAccount.executeBatch, (new BaseAccount.Call[](0)))
        ];
        for (uint256 i; i < legacy.length; ++i) {
            assertFalse(implementation.supportsExecution4337(address(entryPoint), bytes4(legacy[i])));
            vm.prank(address(entryPoint));
            (bool ok,) = address(implementation).call(legacy[i]);
            assertFalse(ok);
        }
    }

    function test_erc7821BubblesFailureAndRollsBackEarlierCalls() public {
        LeanAccountWith4337 account = _aliceAccount(_key("alice"));
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(recipient, 1 ether, "");
        calls[1] = Execution(
            address(0),
            0,
            abi.encodeCall(account.setSigners4337, (new IPortableAccountCore.Signer[](0), new bytes[](0)))
        );
        vm.prank(address(entryPoint));
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 0);
    }

    function test_validateUserOp_checksAllAfterBadFirstSignature() public {
        IAuthenticator second = new RevertingVerifier();
        bytes memory members = bytes.concat(_member(ecdsaVerifier, abi.encodePacked(alice)), _member(second, hex"01"));
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](1);
        list[0] = _allOfSigner(members);
        LeanAccountWith4337 account = _create(list);

        PackedUserOperation memory op = _op(address(account), "", "");
        op.signature = _by(allOf, _allOf(members, _pack(new bytes(65), hex"00")));
        vm.expectCall(address(second), abi.encodePacked(IAuthenticator.authenticate.selector), 1);
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, bytes32(0), 0), SIG_VALIDATION_FAILED);
    }

    /// The authenticator has to answer with one word, and the word has to be the id of a signer.
    function test_validateUserOp_requiresOneWordWithTheIdOfASigner() public {
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccountWith4337 account = _create(list);
        bytes32 hash = keccak256("an operation");
        bytes memory signature = _by(ecdsaVerifier, _ecdsa(aliceKey, hash));
        assertEq(_validate(account, hash, signature), SIG_VALIDATION_SUCCESS);

        bytes4 selector = IAuthenticator.authenticate.selector;
        bytes32 id = list[0].id;
        bytes[5] memory invalid = [
            abi.encode(true), // a bool: the id 1, which is no signer
            abi.encode(bytes32(0)), // no key signed
            abi.encodePacked(alice), // the address without its word
            abi.encode(id | bytes32(uint256(1) << 255)), // another id
            abi.encode(id, bytes32(0)) // two words
        ];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(ecdsaVerifier), selector, invalid[i]);
            assertEq(_validate(account, hash, signature), SIG_VALIDATION_FAILED);
        }
        vm.mockCallRevert(address(ecdsaVerifier), selector, abi.encode(id));
        assertEq(_validate(account, hash, signature), SIG_VALIDATION_FAILED);
        vm.mockCall(address(ecdsaVerifier), selector, abi.encode(id));
        assertEq(_validate(account, hash, signature), SIG_VALIDATION_SUCCESS);
    }

    function test_handleOps_refusesAChangedOperation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        op.callData = _singleCall(recipient, 2 ether, "");
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    function test_handleOps_refusesAReplay() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// Signatures are of one account on one EntryPoint: the same operation has another hash under another.
    function test_handleOps_refusesSignaturesMadeForAnotherEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        EntryPoint other = new EntryPoint();
        PackedUserOperation memory op = _pay(account, 1 ether);
        assertNotEq(other.getUserOpHash(op), entryPoint.getUserOpHash(op));
        op.signature = _hybrid(aliceKey, key, other.getUserOpHash(op));
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    // ------------------------------------------------------------------ changing the signers

    /// The option to drop ECDSA: a user operation, signed by both keys, by which the account replaces its signer
    /// of both keys with the leanSphincs key alone. From then on a user operation carries that signature alone.
    function test_dropEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(key, account.setSignersHash(signers));

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertSigners(account, signers);

        // the signer of both keys is gone, and ECDSA alone is nothing
        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory pq = _sphincs(key, hash);
        op.signature = _hybrid(aliceKey, key, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _by(ecdsaVerifier, _ecdsa(aliceKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);

        op.signature = _by(leanSphincsVerifier, pq);
        // the authenticator of the signer, the public key, the signature
        assertEq(op.signature.length, 20 + 36 + LEAN_SPHINCS_SIGNATURE);
        _handle(op);
        _logGas("handleOps, one payment from an account without ECDSA", op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_handleOps_accountWithOnlyPqKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccountWith4337 account = _create(signers);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _by(leanSphincsVerifier, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        _assertSigners(account, signers);
        assertEq(recipient.balance, 1 ether);
    }

    /// Three signers replace the one of a default account. Each proves itself as it joins, and from then on
    /// each signs alone, under its own index.
    function test_setSigners4337_replacesTheList() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](3);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(guardian));
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        signers[2] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes32 digest = account.setSignersHash(signers);
        bytes[] memory proofs = new bytes[](3);
        proofs[0] = _ecdsa(guardianKey, digest);
        proofs[1] = _sphincs(key, digest);
        proofs[2] = _ecdsa(aliceKey, digest);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertSigners(account, signers);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        // the guardian's signature under an authenticator that is not its own, then the signer that was replaced
        op.signature = _by(leanSphincsVerifier, _ecdsa(guardianKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, key, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _by(ecdsaVerifier, _ecdsa(guardianKey, hash));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        op = _pay(account, 1 ether);
        op.signature = _by(leanSphincsVerifier, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        op = _pay(account, 1 ether);
        op.signature = _by(ecdsaVerifier, _ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 3 ether);
    }

    /// A signer that joins proves itself. A signer that stays does not: its proof is left empty.
    function test_setSigners4337_aSignerThatStaysNeedsNoProof() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _hybridSigners(alice, key)[0];
        signers[1] = _signer(ecdsaVerifier, abi.encodePacked(guardian));
        bytes[] memory proofs = new bytes[](2);

        vm.prank(address(account));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, proofs);

        proofs[1] = _ecdsa(guardianKey, account.setSignersHash(signers));
        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertSigners(account, signers);
        assertEq(account.updateNonce(), 1);

        // The guardian alone now removes the first signer, and proves nothing: it stays.
        IPortableAccountCore.Signer[] memory last = new IPortableAccountCore.Signer[](1);
        last[0] = signers[1];
        op = _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (last, new bytes[](1))));
        op.signature = _by(ecdsaVerifier, _ecdsa(guardianKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        _assertSigners(account, last);

        // Registered ahead of the operation, every proposed signer proves, also one that is in the list.
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.proveSigners4337(last, new bytes[](1));
    }

    function test_setSigners4337_rotatesTheLeanSphincsKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanSphincsSigner.Key memory next = _key("alice, second key");
        LeanAccountWith4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, next);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _hybridProof(aliceKey, next, account.setSignersHash(signers));

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        // Direct EntryPoint submission works on a pre-Frames EVM, even above the ERC-7562 mempool size limit.
        assertGt(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigners(account, signers);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _hybrid(aliceKey, key, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, next, hash);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_proveSigners4337_keepsTheRotationWithinTheUserOpSizeLimit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanSphincsSigner.Key memory next = _key("alice, second key");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccountWith4337 account = _create(initial);
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(next.pkSeed, next.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(next, account.setSignersHash(signers));

        vm.prank(bundler);
        account.proveSigners4337(signers, proofs);
        _assertSigners(account, initial);

        bytes[] memory noProofs = new bytes[](0);
        vm.prank(address(account));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(initial, noProofs);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (signers, noProofs)));
        op.signature = _by(leanSphincsVerifier, _sphincs(key, entryPoint.getUserOpHash(op)));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigners(account, signers);

        vm.prank(address(account));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, noProofs);

        op = _pay(account, 1 ether);
        op.signature = _by(leanSphincsVerifier, _sphincs(next, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_onlyTheAccountChangesItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(key, account.setSignersHash(signers));

        address[3] memory callers = [address(this), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(IPortableAccountCore.NotSelf.selector);
            account.setSigners4337(signers, proofs);
        }
        _assertSigners(account, _hybridSigners(alice, key));
    }

    function test_setSigners4337_requiresProofFromEverySignerThatJoins() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 other = _aliceAccount(_key("another account"));
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(guardian, key);
        bytes memory members = _members(guardian, key);
        bytes32 digest = account.setSignersHash(signers);
        bytes[] memory proofs = new bytes[](1);

        vm.startPrank(address(account));
        // no proof registered, one proof too many, an empty proof
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, new bytes[](0));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, new bytes[](2));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, proofs);
        // one member of the two, then the other member's signature made for another account
        proofs[0] = _allOf(members, _pack(_ecdsa(guardianKey, digest)));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, proofs);
        proofs[0] = _allOf(members, _pack(_ecdsa(guardianKey, digest), _sphincs(key, other.setSignersHash(signers))));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(signers, proofs);
        vm.stopPrank();
        _assertSigners(account, _hybridSigners(alice, key));

        proofs[0] = _allOf(members, _pack(_ecdsa(guardianKey, digest), _sphincs(key, digest)));
        vm.prank(address(account));
        account.setSigners4337(signers, proofs);
        _assertSigners(account, signers);
    }

    function test_setSigners4337_refusesAnEmptyList() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        vm.prank(address(account));
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        account.setSigners4337(new IPortableAccountCore.Signer[](0), new bytes[](0));
        _assertSigners(account, _hybridSigners(alice, key));
    }

    /// Compare the account's digest with an independent EIP-712 encoder using the wallet's JSON format.
    function test_setSignersHash_matchesWalletTypedData() public {
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](2);
        list[0] = _hybridSigners(alice, _key("alice"))[0];
        list[1] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        LeanAccountWith4337 account = _create(list);
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"id","type":"bytes32"},{"name":"config","type":"bytes12"},',
            '{"name":"authenticator","type":"address"}],',
            '"SetSigners":[{"name":"signers","type":"Signer[]"}]},"primaryType":"SetSigners",',
            '"domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(account)),
            '"},"message":{"signers":[',
            '{"id":"',
            vm.toString(list[0].id),
            '","config":"0x000000000000000000000000","authenticator":"',
            vm.toString(list[0].authenticator),
            '"},',
            '{"id":"',
            vm.toString(list[1].id),
            '","config":"0x000000000000000000000000","authenticator":"',
            vm.toString(list[1].authenticator),
            '"}]}}'
        );
        assertEq(account.setSignersHash(list), vm.eip712HashTypedData(typedData));
    }

    function test_setSignersHash_bindsTheAccountChainAndOrderedSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 other = _aliceAccount(_key("another account"));
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _hybridSigners(alice, key)[0];
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        bytes32 digest = account.setSignersHash(signers);
        assertNotEq(digest, other.setSignersHash(signers), "another account");
        assertNotEq(digest, account.setSignersHash(_hybridSigners(alice, key)), "one signer");
        signers[0] = _hybridSigners(makeAddr("other signer"), key)[0];
        assertNotEq(digest, account.setSignersHash(signers), "another key");
        signers[0] = _hybridSigners(alice, key)[0];
        (signers[0], signers[1]) = (signers[1], signers[0]);
        assertNotEq(digest, account.setSignersHash(signers), "another order");
        (signers[0], signers[1]) = (signers[1], signers[0]);
        signers[1].config = bytes12(uint96(1));
        assertNotEq(digest, account.setSignersHash(signers), "another config");
        signers[1].config = 0;
        signers[1].authenticator = address(ecdsaVerifier);
        assertNotEq(digest, account.setSignersHash(signers), "another authenticator");
        signers[1].authenticator = address(leanSphincsVerifier);
        assertEq(digest, account.setSignersHash(signers));
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, account.setSignersHash(signers), "another chain");
    }

    // ------------------------------------------------------------------ the code of an account

    /// The account leaves its code for other code, by a user operation one of its signers has signed. It keeps
    /// its address and its signers.
    function test_upgrade() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        // other code: LeanAccountWith4337 again, of another EntryPoint
        EntryPoint otherEntryPoint = new EntryPoint();
        LeanAccountWith4337 other = new LeanAccountWith4337(otherEntryPoint, frameHelper, keystore);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(IPortableAccountCore.migrate, (address(other), "")));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        vm.expectEmit(address(account));
        emit IERC1967.Upgraded(address(other));
        _handle(op);

        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(other));
        assertEq(address(account.entryPoint()), address(otherEntryPoint), "the new code runs");
        _assertSigners(account, signers);
        // and it validates for the same signers
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory next;
        next.sender = address(account);
        next.signature = _hybrid(aliceKey, key, userOpHash);
        vm.prank(address(otherEntryPoint));
        assertEq(account.validateUserOp(next, userOpHash, 0), SIG_VALIDATION_SUCCESS);
    }

    /// Only an authorized call can migrate to a compatible implementation.
    function test_upgrade_refusesOthersAndWhatIsNotAnImplementation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper, keystore);

        address[3] memory callers = [address(this), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(IPortableAccountCore.NotSelf.selector);
            account.migrate(address(other), "");
        }

        vm.startPrank(address(account));
        // a contract that is not an implementation; an address without code
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, address(counter)));
        account.migrate(address(counter), "");
        vm.expectRevert();
        account.migrate(makeAddr("nothing"), "");
        vm.stopPrank();
        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(implementation));

        // the implementation is not a proxy: it has no code to change
        vm.prank(address(implementation));
        vm.expectRevert(IPortableAccountCore.NotPortableAccount.selector);
        implementation.migrate(address(other), "");
    }

    // ------------------------------------------------------------------ the account alone

    function test_validateUserOp_rejectsAnUninitializedAccount() public {
        LeanAccountWith4337 bare = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        assertEq(_validate(bare, keccak256("an operation"), ""), SIG_VALIDATION_FAILED);
    }

    function test_onlyTheEntryPointValidatesAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _hybrid(aliceKey, key, userOpHash);
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(recipient, 1 ether, "");

        address[4] memory callers = [address(this), address(account), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            bytes memory denied = abi.encodeWithSelector(
                LeanAccountWith4337.NotFromEntryPoint.selector, callers[i], address(account), address(entryPoint)
            );
            vm.expectRevert(denied);
            vm.prank(callers[i]);
            account.validateUserOp(op, userOpHash, 0);
            vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, callers[i]));
            vm.prank(callers[i]);
            account.execute(BATCH_MODE, abi.encode(calls));
        }
        assertEq(recipient.balance, 0);

        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0), SIG_VALIDATION_SUCCESS);
        vm.prank(address(entryPoint));
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 1 ether);
    }

    /// What is not the signature of the default signer fails validation, and does not revert it: one bit changed
    /// (one byte in 11, the index, the count and the two lengths among them), bytes cut or added, another hash,
    /// other keys.
    function test_validateUserOp_failsOnBadSignaturesWithoutReverting() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _hybrid(aliceKey, key, userOpHash);
        uint256 length = signatures.length;
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);

        for (uint256 at = 0; at < length; at += 11) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, at, at % 8)), SIG_VALIDATION_FAILED, "a bit");
        }
        // the index of the signer and the number of members (bytes 0 and 1), then the two lengths: after the
        // 104 bytes of the two members, and after the ECDSA signature
        for (uint256 bit = 0; bit < 16; bit++) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, bit / 8, bit % 8)), SIG_VALIDATION_FAILED);
            assertEq(
                _validate(account, userOpHash, _flipped(signatures, 106 + bit / 8, bit % 8)), SIG_VALIDATION_FAILED
            );
            assertEq(
                _validate(account, userOpHash, _flipped(signatures, 108 + ECDSA_SIGNATURE + bit / 8, bit % 8)),
                SIG_VALIDATION_FAILED
            );
        }
        assertEq(
            _validate(account, userOpHash, _flipped(signatures, length - 1, 0)), SIG_VALIDATION_FAILED, "the last bit"
        );

        assertEq(_validate(account, userOpHash, ""), SIG_VALIDATION_FAILED, "nothing");
        assertEq(_validate(account, userOpHash, hex"00"), SIG_VALIDATION_FAILED, "an index and no signature");
        assertEq(_validate(account, userOpHash, hex"0000"), SIG_VALIDATION_FAILED, "no members");
        assertEq(_validate(account, userOpHash, hex"0002"), SIG_VALIDATION_FAILED, "a count and no members");
        assertEq(_validate(account, userOpHash, hex"ffff"), SIG_VALIDATION_FAILED, "a signer it does not have");
        assertEq(_validate(account, userOpHash, new bytes(length)), SIG_VALIDATION_FAILED, "zeros");
        assertEq(
            _validate(account, userOpHash, bytes.concat(signatures, hex"00")), SIG_VALIDATION_FAILED, "a byte more"
        );
        for (uint256 cut = 1; cut < length; cut += 397) {
            bytes memory shorter = bytes.concat(signatures);
            assembly ("memory-safe") {
                mstore(shorter, sub(mload(shorter), cut))
            }
            assertEq(_validate(account, userOpHash, shorter), SIG_VALIDATION_FAILED, "bytes less");
        }

        assertEq(_validate(account, keccak256("another operation"), signatures), SIG_VALIDATION_FAILED, "another hash");
        assertEq(
            _validate(
                account,
                userOpHash,
                _by(
                    allOf,
                    _allOf(
                        _members(alice, key),
                        _pack(
                            _ecdsa(aliceKey, userOpHash),
                            bytes.concat(_publicKey(key), key.sign(userOpHash, 0x00000001))
                        )
                    )
                )
            ),
            SIG_VALIDATION_FAILED,
            "a leanSphincs signature of another end of message"
        );
    }

    function testFuzz_validateUserOp_failsOnAnyBytes(
        address owner,
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        bytes memory junk
    ) public {
        vm.assume(owner != address(0) && pkRoot != 0);
        LeanAccountWith4337 account = _create(DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot));
        assertEq(_validate(account, userOpHash, junk), SIG_VALIDATION_FAILED);
    }

    /// The account passes correctly framed random bytes to both verifiers and refuses the operation.
    function testFuzz_validateUserOp_failsOnAnyBytesOfTheRightShape(
        address owner,
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        uint256 salt
    ) public {
        vm.assume(owner != address(0) && pkRoot != 0);
        LeanAccountWith4337 account = _create(DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot));
        bytes memory ecdsa = abi.encodePacked(
            keccak256(abi.encode(salt, "r")), keccak256(abi.encode(salt, "s")) >> 1, uint8(27 + salt % 2)
        );
        bytes memory pq;
        for (uint256 i = 0; pq.length < LEAN_SPHINCS_SIGNATURE; i++) {
            pq = bytes.concat(pq, keccak256(abi.encode(salt, i)));
        }
        assembly ("memory-safe") {
            mstore(pq, 5646)
        }
        bytes memory members = DefaultVerifiers.hybridMembers(owner, pkSeed, pkRoot);
        bytes memory signature = _by(allOf, _allOf(members, _pack(ecdsa, abi.encodePacked(pkSeed, pkRoot, pq))));
        assertEq(_validate(account, userOpHash, signature), SIG_VALIDATION_FAILED);
    }

    function test_validateUserOp_paysTheEntryPointWhatIsMissing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _hybrid(aliceKey, key, userOpHash);

        uint256 before = address(entryPoint).balance;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0.25 ether), SIG_VALIDATION_SUCCESS);
        assertEq(address(entryPoint).balance - before, 0.25 ether);
        assertEq(address(account).balance, 9.75 ether);
    }

    /// Plain signature validation with no update or application reads one slot of the Keystore: the row of
    /// the signer that signed.
    function test_plainValidationReadsTheSignersAndWritesNothing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _hybrid(aliceKey, key, userOpHash);

        vm.record();
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        // in the account, one slot: the implementation of the proxy
        assertEq(_distinct(reads), 1, "slots read in the account");
        assertEq(writes.length, 0, "writes");
        // in the Keystore, one slot: the config and the authenticator of the signer, under its id
        (reads, writes) = vm.accesses(address(keystore));
        assertEq(_distinct(reads), 1, "slots read in the Keystore");
        assertEq(writes.length, 0, "writes in the Keystore");
        address[6] memory others = [
            address(implementation),
            address(ecdsaVerifier),
            address(leanSphincsVerifier),
            address(leanSphincs),
            address(allOf),
            address(factory)
        ];
        for (uint256 i = 0; i < others.length; i++) {
            (reads, writes) = vm.accesses(others[i]);
            assertEq(reads.length + writes.length, 0, "storage of another contract");
        }
    }

    function _distinct(bytes32[] memory slots) private pure returns (uint256 count) {
        for (uint256 i = 0; i < slots.length; i++) {
            uint256 j = 0;
            while (j < i && slots[j] != slots[i]) j++;
            if (j == i) count++;
        }
    }

    function test_receivesEtherAndTokens() public {
        LeanAccountWith4337 account = _create(_hybridSigners(alice, _key("alice")));
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(account).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(account).balance, 11 ether);

        assertTrue(account.supportsInterface(type(IERC165).interfaceId));
        assertTrue(account.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertFalse(account.supportsInterface(0xffffffff));
        assertEq(account.onERC721Received(address(0), address(0), 0, ""), IERC721Receiver.onERC721Received.selector);
        assertEq(
            account.onERC1155Received(address(0), address(0), 0, 0, ""), IERC1155Receiver.onERC1155Received.selector
        );
    }

    /// The account can move its deposit at the EntryPoint like anything else it owns: by a user operation.
    function test_handleOps_withdrawsItsDeposit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _aliceAccount(key);
        entryPoint.depositTo{value: 3 ether}(address(account));

        PackedUserOperation memory op = _op(
            address(account),
            "",
            _singleCall(address(entryPoint), 0, abi.encodeCall(entryPoint.withdrawTo, (recipient, 1 ether)))
        );
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 10 ether, "the fees came from the deposit");
        assertLt(entryPoint.balanceOf(address(account)), 2 ether);
    }

    // ------------------------------------------------------------------ the reference signer

    function _referenceVector(string memory json, uint256 index)
        private
        pure
        returns (bytes18 pkSeed, bytes18 pkRoot, bytes32 hash, bytes memory signature)
    {
        string memory at = string.concat(".vectors[", vm.toString(index), "].");
        pkSeed = bytes18(vm.parseJsonBytes(json, string.concat(at, "pkSeed")));
        pkRoot = bytes18(vm.parseJsonBytes(json, string.concat(at, "pkRoot")));
        hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
        signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
    }

    function test_validateUserOp_dummySignaturesTrackValidGasForReferenceVector() public {
        (bytes18 pkSeed, bytes18 pkRoot, bytes32 hash, bytes memory pq) = _referenceVector(vm.readFile(KAT), 0);
        LeanAccountWith4337 account = _create(DefaultVerifiers.hybridSigners(alice, pkSeed, pkRoot));
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory dummyPq = bytes.concat(abi.encodePacked(pkSeed, pkRoot), _dummyLeanSphincsSignature());
        pq = bytes.concat(abi.encodePacked(pkSeed, pkRoot), pq);
        bytes memory members = DefaultVerifiers.hybridMembers(alice, pkSeed, pkRoot);

        // Check each dummy on its own. The first call also warms both verifiers outside --isolate.
        assertEq(_validate(account, hash, _by(allOf, _allOf(members, _pack(ecdsa, dummyPq)))), SIG_VALIDATION_FAILED);
        assertEq(
            _validate(account, hash, _by(allOf, _allOf(members, _pack(DUMMY_ECDSA_SIG, pq)))), SIG_VALIDATION_FAILED
        );
        uint256 dummyEcdsaGas = vm.lastCallGas().gasTotalUsed;
        assertEq(
            _validate(account, hash, _by(allOf, _allOf(members, _pack(DUMMY_ECDSA_SIG, dummyPq)))),
            SIG_VALIDATION_FAILED
        );
        uint256 dummyGas = vm.lastCallGas().gasTotalUsed;
        assertEq(_validate(account, hash, _by(allOf, _allOf(members, _pack(ecdsa, pq)))), SIG_VALIDATION_SUCCESS);
        uint256 validGas = vm.lastCallGas().gasTotalUsed;

        bytes memory zeros = new bytes(LEAN_SPHINCS_SIGNATURE);
        vm.expectCall(address(leanSphincs), abi.encodeCall(leanSphincs.verify, (pkSeed, pkRoot, hash, 0, zeros)), 1);
        assertEq(
            _validate(
                account,
                hash,
                _by(allOf, _allOf(members, _pack(ecdsa, bytes.concat(abi.encodePacked(pkSeed, pkRoot), zeros))))
            ),
            SIG_VALIDATION_FAILED
        );
        uint256 zeroGas = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("validateUserOp, valid ECDSA and zero PQ", zeroGas);

        vm.expectCall(
            address(leanSphincs), abi.encodeCall(leanSphincs.verify, (bytes18(0), bytes18(0), hash, 0, zeros)), 1
        );
        assertEq(
            _validate(account, hash, _by(allOf, _allOf(members, _pack(ecdsa, new bytes(36 + LEAN_SPHINCS_SIGNATURE))))),
            SIG_VALIDATION_FAILED
        );
        uint256 allZeroGas = vm.lastCallGas().gasTotalUsed;
        emit log_named_uint("validateUserOp, valid ECDSA and all-zero PQ", allZeroGas);

        emit log_named_uint("validateUserOp, dummy ECDSA", dummyEcdsaGas);
        emit log_named_uint("validateUserOp, two dummy signatures", dummyGas);
        emit log_named_uint("validateUserOp, two valid signatures", validGas);
        assertApproxEqRel(dummyEcdsaGas, validGas, 0.02e18);
        assertApproxEqRel(dummyGas, validGas, 0.02e18);
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of the message
    /// userOpHash || 0x00000000 under a key of the standard profile: an account of that key alone accepts them,
    /// and a default account accepts them with Alice's ECDSA signature.
    function test_kat_theAccountAcceptsTheReferenceSigner() public {
        string memory json = vm.readFile(KAT);
        assertEq(vm.parseJsonBytes(json, ".messageSuffix"), hex"00000000");
        uint256 count;
        for (; vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(count), "]")); count++) {
            (bytes18 pkSeed, bytes18 pkRoot, bytes32 userOpHash, bytes memory signature) = _referenceVector(json, count);
            assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
            bytes memory publicKey = abi.encodePacked(pkSeed, pkRoot);
            bytes memory proof = bytes.concat(publicKey, signature);

            LeanAccountWith4337 account = _create(_leanSphincsSigners(pkSeed, pkRoot));
            assertEq(
                _validate(account, userOpHash, _by(leanSphincsVerifier, proof)),
                SIG_VALIDATION_SUCCESS,
                "the reference signer"
            );
            emit log_named_uint("validateUserOp, leanSphincs alone: gas of the call", vm.lastCallGas().gasTotalUsed);
            assertEq(
                _validate(account, userOpHash, _by(leanSphincsVerifier, _flipped(proof, 1000 * (count + 1), 0))),
                SIG_VALIDATION_FAILED
            );
            assertEq(
                _validate(account, bytes32(uint256(userOpHash) ^ (1 << 255)), _by(leanSphincsVerifier, proof)),
                SIG_VALIDATION_FAILED
            );

            account = _create(DefaultVerifiers.hybridSigners(alice, pkSeed, pkRoot));
            bytes memory both = _by(
                allOf,
                _allOf(
                    DefaultVerifiers.hybridMembers(alice, pkSeed, pkRoot), _pack(_ecdsa(aliceKey, userOpHash), proof)
                )
            );
            assertEq(_validate(account, userOpHash, both), SIG_VALIDATION_SUCCESS, "with ECDSA");
            emit log_named_uint("validateUserOp, ECDSA and leanSphincs: gas of the call", vm.lastCallGas().gasTotalUsed);
        }
        assertEq(count, 3, "vectors");
    }
}
