// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";

contract DigestDomainsTest is FrameSetup {
    function test_signaturesCannotCrossEntryPoints() public {
        Core.Signer[] memory rows = new Core.Signer[](1);
        rows[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccount boot = LeanAccount(payable(factory.create(rows, 0)));
        uint256 deadline = block.timestamp + 1 days;
        bytes32[7] memory digests;
        bytes32 appHash = keccak256("application");
        digests[0] = boot.messageHash(appHash);
        digests[1] = keccak256("user operation");
        digests[4] = boot.migrationHash(address(boot), address(frameCode), "", deadline);
        digests[5] = keccak256("frame transaction");
        digests[6] = frameCode.sponsoredSetupHash(alice, rows);
        vm.signAndAttachDelegation(address(frameCode), aliceKey);
        uint256 bootState = vm.snapshotState();
        vm.prank(address(boot));
        boot.migrate(address(frameCode), "");
        LeanAccountWith4337 account = LeanAccountWith4337(payable(address(boot)));
        bytes memory update = abi.encodePacked(address(frameCode));
        digests[2] = account.validationUpdateHash(address(account), account.updateNonce(), rows, digests[1], update);
        digests[3] = account.setSignersHash(rows);
        for (uint256 i; i < digests.length; ++i) {
            for (uint256 j; j < i; ++j) {
                assertNotEq(digests[i], digests[j]);
            }
            bytes memory raw = _ecdsa(aliceKey, digests[i]);
            bytes memory proof = _by(ecdsaVerifier, raw);
            assertEq(
                account.isValidSignature(appHash, proof),
                i == 0 ? IERC1271.isValidSignature.selector : bytes4(0xffffffff)
            );
            assertEq(_validate(account, digests[1], proof), i == 1 ? 0 : 1);
            uint256 snapshot = vm.snapshotState();
            assertEq(_validate(account, digests[1], _updateSignature(update, proof)), i == 2 ? 0 : 1);
            assertTrue(vm.revertToState(snapshot));
            bytes[] memory proofs = new bytes[](1);
            proofs[0] = raw;
            snapshot = vm.snapshotState();
            (bool ok,) = address(account).call(abi.encodeCall(account.proveSigners4337, (rows, proofs)));
            assertEq(ok, i == 3);
            assertTrue(vm.revertToState(snapshot));
            snapshot = vm.snapshotState();
            vm.prank(address(entryPoint.senderCreator()));
            (ok,) = alice.call(abi.encodeCall(account.initializeSponsored4337, (rows, raw)));
            assertEq(ok, i == 6);
            assertTrue(vm.revertToState(snapshot));
        }
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        for (uint256 i; i < digests.length; ++i) {
            model.begin(address(account), digests[5]);
            _proveEcdsa(aliceKey, digests[i], digests[i]);
            model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
            vm.prank(FRAME_ENTRY_POINT);
            (bool ok,) = address(account).call(abi.encodeCall(account.verifyFrame, (rows[0].id, "")));
            assertEq(ok, i == 5);
        }
        assertTrue(vm.revertToState(bootState));
        for (uint256 i; i < digests.length; ++i) {
            bytes memory proof = _by(ecdsaVerifier, _ecdsa(aliceKey, digests[i]));
            uint256 snapshot = vm.snapshotState();
            (bool ok,) =
                address(boot).call(abi.encodeCall(boot.migrateSigned, (address(frameCode), "", deadline, _pack(proof))));
            assertEq(ok, i == 4);
            assertTrue(vm.revertToState(snapshot));
        }
    }
}
