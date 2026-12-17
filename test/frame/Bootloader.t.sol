// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {EcdsaVerifier} from "../../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {DifferentKeystore, SetupWallet} from "../GenericBootloader.t.sol";
import {LeanAccountHarness, ModeledFrameHelper} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract FrameBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    LeanAccount frames;
    uint256 deadline;
    address relay;
    uint256 relayKey;

    function setUp() public override {
        super.setUp();
        frames = new LeanAccountHarness(new Core.Signer[](0), frameHelper, model, keystore);
        deadline = block.timestamp + 1 hours;

        address owner;
        (owner, relayKey) = makeAddrAndKey("independent relay");
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
        relay = address(new LeanAccountHarness(list, frameHelper, model, keystore));
        vm.deal(relay, 1 ether);

        // Constructors check the deployed helper's runtime before we substitute the instruction model.
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
    }

    function _approveRelay() private {
        _proveEcdsa(relayKey, 0, model.sigHash());
        _verify(relay, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), relay);
    }

    function _single() private view returns (Core.Signer[] memory initial) {
        initial = new Core.Signer[](1);
        initial[0] = _signer(ecdsaVerifier, aliceBytes);
    }

    function _proveInstallation(address account, address target, bytes memory initData)
        private
        returns (bytes32 digest)
    {
        _begin(relay);
        digest = initialImplementation.migrationHash(account, target, initData, deadline);
        _proveEcdsa(aliceKey, digest, digest);
    }

    function _proveHybrid(address sender, LeanSphincsSigner.Key memory key) private returns (bytes32 hash) {
        hash = _begin(sender);
        _proveEcdsa(aliceKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
    }

    function test_prefundedAccountApprovesPaymentBeforeStoringItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("self-funded");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        uint256 deploymentNonce = 42;
        address sender = factory.getAddress(initial, deploymentNonce);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);
        assertEq(sender.code.length, 0);

        // PROOF, DEFAULT deployment and VERIFY precede the SENDER call that writes the list.
        _proveHybrid(sender, key);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.deploy(keccak256(abi.encode(initial, deploymentNonce))), sender);
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.signers().length, 0);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.record();
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, deploymentNonce, 0, _first(initial));
        (, bytes32[] memory writes) = vm.accesses(sender);
        assertEq(writes.length, 0);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), sender);
        assertEq(account.signers().length, 0);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.initializeProxy, (initial, deploymentNonce))));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        // Subsequent transactions can use the stored signer list directly.
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 1 wei);
        assertEq(account.implementation(), address(initialImplementation));
    }

    function test_initialApprovalNeedsTheCommittedListAndEveryClaim() public {
        LeanSphincsSigner.Key memory key = _key("required");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        bytes memory members = _rememberHybrid(alice, key);
        address sender = factory.getAddress(initial, 0);
        LeanAccount account = LeanAccount(payable(sender));
        vm.prank(FRAME_ENTRY_POINT);
        factory.deploy(keccak256(abi.encode(initial, uint256(0))));
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
        account.verifyInitialFrame(initial, 0, 0, _first(initial));

        // This list of one member has a valid proof but commits to a different address.
        Core.Signer[] memory partialList = new Core.Signer[](1);
        partialList[0] = _signer(ecdsaVerifier, aliceBytes);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        account.verifyInitialFrame(partialList, 0, 0, "");
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        account.initializeProxy(partialList, 0);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        account.verifyInitialFrame(initial, 0, 0, _first(initial));
        // Without the members the signer names no claim, and the list has one signer only.
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, address(allOf), initial[0].id));
        account.verifyInitialFrame(initial, 0, 0, "");
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.NoSigners.selector);
        account.verifyInitialFrame(initial, 0, 1, members);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, Core.NoSigners.selector);
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));
        assertEq(account.signers().length, 0);
    }

    function test_sponsoredInitialFrameAcceptsPreviouslyStoredKeys() public {
        _sponsoredInitialFrame(0, true);
    }

    function test_sponsoredInitialFrameStoresKeysOnAPredeployedProxy() public {
        _sponsoredInitialFrame(7, false);
    }

    function _sponsoredInitialFrame(uint256 deploymentNonce, bool initialized) private {
        Core.Signer[] memory initial = _single();
        address sender = factory.getAddress(initial, deploymentNonce);
        LeanAccount account = LeanAccount(payable(sender));
        if (initialized) {
            assertEq(factory.create(initial, deploymentNonce), sender);
            _assertSigners(account, initial);
        } else {
            assertEq(factory.deploy(keccak256(abi.encode(initial, deploymentNonce))), sender);
            assertEq(account.signers().length, 0);
        }

        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveEcdsa(relayKey, 0, digest);
        model.verifyFrame(APPROVE_EXECUTION);
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, deploymentNonce, 0, _first(initial));
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(0));
        _verify(relay, APPROVE_PAYMENT);
        assertEq(model.payer(), relay);
        assertEq(account.signers().length, initialized ? 1 : 0);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.initializeProxy, (initial, deploymentNonce))));
        _assertSigners(account, initial);
        assertEq(sender.balance, 0);
        assertEq(account.updateNonce(), 0);
    }

    function test_delegatedEoaUsesSelfInitializationAndMigrationWithClaimsOnly() public {
        _delegate(address(initialImplementation));
        LeanAccount account = LeanAccount(payable(alice));
        LeanSphincsSigner.Key memory key = _key("delegated");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        _rememberHybrid(alice, key);
        bytes memory missing = _missing(1, leanSphincsProof, keccak256(_publicKey(key)));
        _proveEcdsa(aliceKey, 0, _begin(alice));
        vm.prank(alice);
        vm.expectRevert(missing);
        account.initialize(initial, _each(initial));
        _proveHybrid(alice, key);
        vm.expectRevert(Core.NotSelf.selector);
        account.initialize(initial, _each(initial));
        vm.prank(alice);
        account.initialize(initial, _each(initial));
        _assertSigners(account, initial);

        // A delegated EOA never derives its authority from a CREATE2 address.
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.initializeProxy(initial, 0);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.verifyInitialFrame(initial, 0, 0, _first(initial));
        bytes32 digest = initialImplementation.migrationHash(alice, address(frames), "", deadline);
        bytes memory proofs = _hybrid(aliceKey, key, digest);
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.migrateSigned(address(frames), "", deadline, proofs);
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.migrateWithClaim(address(frames), "", deadline, _each(initial));

        // Outside a frame transaction the EOA's own call halts. Inside one, the account approves first.
        model.end();
        vm.prank(alice, alice);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.migrate(address(frames), "");
        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, missing);
        assertEq(model.pendingDelegate(alice), address(0));
        _proveHybrid(alice, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(Core.migrate, (address(frames), ""))));
        assertEq(model.pendingDelegate(alice), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
    }

    function test_existingFrameSenderInstallsTheSignedWalletForAnUnfundedAccount() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.getAddress(initial, 0);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _pack(_hybrid(aliceKey, key, digest));
        _rememberHybrid(alice, key);

        _begin(relay);
        _approveRelay();
        bytes memory install =
            abi.encodeCall(factory.createAndMigrateWithSig, (initial, 0, address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(address(factory), 0, install));
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
        assertEq(sender.balance, 0);

        // A new transaction needs the installed account's own claims, including its PQ proof.
        vm.deal(sender, 1 ether);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), sender);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 1 wei);
    }

    function test_relayInstallsWithNativeClaimsOverTheMigrationHash() public {
        LeanSphincsSigner.Key memory key = _key("claim installation");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        uint256 deploymentNonce = 42;
        address sender = factory.getAddress(initial, deploymentNonce);
        vm.deal(sender, 1 ether);
        SetupWallet wallet = new SetupWallet(keystore);
        bytes memory setup = abi.encodeCall(wallet.setup, (123));

        // The relay approves its transaction. Alice's proofs authorize only this installation.
        bytes32 digest = _proveInstallation(sender, address(wallet), setup);
        _proveLeanSphincs(key, digest, digest);
        _approveRelay();
        bytes memory install = abi.encodeCall(
            factory.createAndMigrateWithClaim,
            (initial, deploymentNonce, address(wallet), setup, deadline, _each(initial))
        );
        assertTrue(_senderFrame(address(factory), 0, install));
        SetupWallet account = SetupWallet(payable(sender));
        assertEq(account.implementation(), address(wallet));
        assertEq(account.setting(), 123);
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
        assertEq(sender.balance, 1 ether);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrateWithClaim(initial, deploymentNonce, address(wallet), setup, deadline, _each(initial));
    }

    function test_installationNeedsEveryClaimForTheSameExplicitMessage() public {
        LeanSphincsSigner.Key memory key = _key("required installation claims");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.getAddress(initial, 0);

        _proveHybrid(relay, key);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        factory.createAndMigrateWithClaim(initial, 0, address(frames), "", deadline, _each(initial));
        _proveInstallation(sender, address(frames), "");
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        factory.createAndMigrateWithClaim(initial, 0, address(frames), "", deadline, _each(initial));
        assertEq(sender.code.length, 0);
    }

    function test_installationClaimBindsAccountChainTargetSetupAndDeadline() public {
        Core.Signer[] memory initial = _single();
        address sender = factory.getAddress(initial, 7);
        address target = address(frames);
        _proveInstallation(sender, target, "");
        bytes memory missing = _missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash);
        vm.expectRevert(missing);
        factory.createAndMigrateWithClaim(initial, 0, target, "", deadline, _each(initial));
        vm.expectRevert(missing);
        factory.createAndMigrateWithClaim(initial, 7, address(frameCode), "", deadline, _each(initial));
        vm.expectRevert(missing);
        factory.createAndMigrateWithClaim(initial, 7, target, hex"01", deadline, _each(initial));
        vm.expectRevert(missing);
        factory.createAndMigrateWithClaim(initial, 7, target, "", deadline + 1, _each(initial));
        uint256 chain = block.chainid;
        vm.chainId(chain + 1);
        vm.expectRevert(missing);
        factory.createAndMigrateWithClaim(initial, 7, target, "", deadline, _each(initial));
        vm.chainId(chain);
        vm.warp(deadline + 1);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithClaim(initial, 7, target, "", deadline, _each(initial));
        assertEq(sender.code.length, 0);
    }

    function test_failedClaimInstallationRollsBackCreationAndCanRetry() public {
        Core.Signer[] memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        address incompatible = address(new DifferentKeystore());
        _proveInstallation(sender, incompatible, "");
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, incompatible));
        factory.createAndMigrateWithClaim(initial, 0, incompatible, "", deadline, _each(initial));
        assertEq(sender.code.length, 0);

        SetupWallet wallet = new SetupWallet(keystore);
        bytes memory setup = abi.encodeCall(wallet.changePolicy, ());
        _proveInstallation(sender, address(wallet), setup);
        vm.expectRevert(Core.SignersChanged.selector);
        factory.createAndMigrateWithClaim(initial, 0, address(wallet), setup, deadline, _each(initial));
        assertEq(sender.code.length, 0);

        _proveInstallation(sender, address(frames), "");
        assertEq(factory.createAndMigrateWithClaim(initial, 0, address(frames), "", deadline, _each(initial)), sender);
        assertEq(Core(sender).updateNonce(), 1);
        _assertSigners(Core(sender), initial);
    }

    function testFuzz_predeployedProxyCanUseTheSameInstallationClaimsDirectly(uint256 deploymentNonce) public {
        Core.Signer[] memory initial = _single();
        address sender = factory.deploy(keccak256(abi.encode(initial, deploymentNonce)));
        LeanAccount account = LeanAccount(payable(sender));
        _proveInstallation(sender, address(frames), "");
        _approveRelay();
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrateWithClaim(initial, deploymentNonce, address(frames), "", deadline, _each(initial));
        vm.expectRevert(Core.NoSigners.selector);
        account.migrateWithClaim(address(frames), "", deadline, _each(initial));
        account.initializeProxy(initial, deploymentNonce);
        bytes memory install = abi.encodeCall(account.migrateWithClaim, (address(frames), "", deadline, _each(initial)));
        assertTrue(_senderFrame(sender, 0, install));
        assertEq(account.implementation(), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
    }

    function test_relayCannotChooseTheWalletOfAPredeployedAccount() public {
        LeanSphincsSigner.Key memory key = _key("predeploy");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.create(initial, 0);
        LeanAccount account = LeanAccount(payable(sender));
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _pack(_hybrid(aliceKey, key, digest));
        _begin(relay);
        _approveRelay();
        assertFalse(_senderFrame(sender, 0, abi.encodeCall(account.migrate, (address(frameCode), ""))));
        bytes memory changed =
            abi.encodeCall(initialImplementation.migrateSigned, (address(frameCode), "", deadline, signatures));
        assertFalse(_senderFrame(sender, 0, changed));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 0);

        bytes memory install =
            abi.encodeCall(initialImplementation.migrateSigned, (address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(sender, 0, install));
        assertEq(account.implementation(), address(frames));
        _assertSigners(account, initial);
    }

    /// Two verifiers for one native claim are no two members of an AllOf signer: such a signer never signs.
    function test_allOfSignerOfTwoVerifiersForOneNativeClaimNeverSigns() public {
        bytes memory members =
            bytes.concat(_member(ecdsaVerifier, aliceBytes), _member(new EcdsaVerifier(), aliceBytes));
        Core.Signer[] memory initial = new Core.Signer[](1);
        initial[0] = _allOfSigner(members);
        address sender = factory.create(initial, 0);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signature = _ecdsa(aliceKey, digest);
        bytes memory invalid = abi.encodeWithSelector(Core.InvalidKey.selector, address(allOf), initial[0].id);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(invalid);
        LeanAccount(payable(sender)).verifyInitialFrame(initial, 0, 0, members);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, initial[0].id, members, invalid);
        assertFalse(model.senderApproved());
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        LeanAccount(payable(sender))
            .migrateSigned(address(frames), "", deadline, _by(allOf, _allOf(members, _pack(signature, signature))));
        assertEq(LeanAccount(payable(sender)).implementation(), address(initialImplementation));
    }

    /// Even the claims of the original signer and an unexpired installation signature lose their
    /// special authority after the first update, including when both keys and code are restored.
    function _assertActivationClosed(
        LeanAccount account,
        Core.Signer[] memory initial,
        uint256 deploymentNonce,
        bytes memory unusedAuthorization
    ) private {
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.verifyInitialFrame(initial, 0, 0, _first(initial));
        assertFalse(model.senderApproved());
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.initializeProxy(initial, deploymentNonce);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.migrateSigned(address(frames), "", deadline, unusedAuthorization);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.migrateWithClaim(address(frames), "", deadline, _each(initial));
        assertEq(account.implementation(), address(initialImplementation));
    }

    function test_initialAccountRotatesDirectlyAndRestoringTheKeysCannotReopenActivation() public {
        LeanSphincsSigner.Key memory key = _key("shared PQ key");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        (address bob, uint256 bobKey) = makeAddrAndKey("replacement ECDSA key");
        Core.Signer[] memory next = _hybridSigners(bob, key);
        address sender = factory.create(initial, 0);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory unusedAuthorization = _hybrid(aliceKey, key, digest);

        // The new signer cannot replace the old one without Alice's claim: the account does not approve the
        // transaction. Outside a frame transaction its own call halts.
        _rememberHybrid(bob, key);
        bytes32 hash = _begin(sender);
        _proveEcdsa(bobKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        model.end();
        vm.prank(sender);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.setSigners(next, _each(next));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        // Alice's approval alone cannot install a key whose possession has not been proved.
        bytes memory rotate = abi.encodeCall(account.setSigners, (next, _each(next)));
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(sender, 0, rotate));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        _proveEcdsa(bobKey, 0, _proveHybrid(sender, key));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, rotate));
        _assertSigners(account, next);
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 1);
        assertEq(factory.getAddress(initial, 0), sender);
        _proveHybrid(sender, key);
        _assertActivationClosed(account, initial, 0, unusedAuthorization);
        _verifyReverts(
            sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, keccak256(abi.encode(bob)))
        );

        _proveEcdsa(bobKey, 0, _proveHybrid(sender, key));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.setSigners, (initial, _each(initial)))));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 2);
        _proveHybrid(sender, key);
        _assertActivationClosed(account, initial, 0, unusedAuthorization);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_initialAccountCanRetryAnAtomicRotationAndMigrationAfterRejection() public {
        LeanSphincsSigner.Key memory key = _key("retain PQ");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        Core.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address sender = factory.create(initial, 0);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);

        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory rejected = abi.encodeCall(account.setSignersAndMigrate, (next, _each(next), address(counter), ""));
        assertFalse(_senderFrame(sender, 0, rejected));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, initial);

        // A failed batch has not consumed the original authority. The retained PQ claim serves both lists.
        _proveHybrid(sender, key);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, 0, 0, _first(initial));
        bytes memory retry = abi.encodeCall(account.setSignersAndMigrate, (next, _each(next), address(frameCode), ""));
        assertTrue(_senderFrame(sender, 0, retry));
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
    }

    function test_framesOnlyRotationThenMigrationTo4337AndBackKeepsTheLivePolicy() public {
        LeanSphincsSigner.Key memory key = _key("rotation");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        uint256 deploymentNonce = 42;
        address sender = factory.create(initial, deploymentNonce);
        LeanAccount primary = LeanAccount(payable(factory.create(initial, 0)));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        assertEq(account.updateNonce(), 0);
        vm.deal(sender, 10 ether);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory unusedAuthorization = _hybrid(aliceKey, key, digest);

        Core.Signer[] memory current = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.setSigners, (current, _each(current)))));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, current);
        assertEq(factory.getAddress(initial, deploymentNonce), sender);

        // Only the current authority is needed to move again and submit an operation through the EntryPoint.
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(Core.migrate, (address(frameCode), ""))));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, current);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _by(leanSphincsVerifier, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        // Returning to the initial implementation must not revive the initial signer policy.
        op = _op(sender, "", abi.encodeCall(Core.migrate, (address(initialImplementation), "")));
        op.signature = _by(leanSphincsVerifier, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 3);
        _proveHybrid(sender, key);
        _assertActivationClosed(LeanAccount(payable(sender)), initial, deploymentNonce, unusedAuthorization);
        assertEq(factory.create(initial, deploymentNonce), sender);
        assertEq(account.updateNonce(), 3);
        _assertSigners(account, current);
        _assertSigners(primary, initial);
        assertEq(primary.updateNonce(), 0);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }
}
