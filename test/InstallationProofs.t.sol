// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountBase} from "../src/LeanAccountBase.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";

contract InstallationProofsTest is FrameSetup {
    function _rows(address bob) private view returns (Core.Signer[] memory rows) {
        rows = new Core.Signer[](2);
        rows[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        rows[1] = _signer(ecdsaVerifier, abi.encodePacked(bob));
    }

    function test_signedInstallationRequiresProofForEachRow() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory rows = _rows(bob);
        address account = factory.getAddress(rows, 0);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = initialImplementation.migrationHash(account, address(implementation), "", deadline);
        bytes memory aliceProof = _by(ecdsaVerifier, _ecdsa(aliceKey, digest));
        bytes memory bobProof = _by(ecdsaVerifier, _ecdsa(bobKey, digest));

        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(rows, 0, address(implementation), "", deadline, _pack(aliceProof));
        assertEq(account.code.length, 0);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(rows, 0, address(implementation), "", deadline, _pack(aliceProof, aliceProof));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(rows, 0, address(implementation), "", deadline, _pack(bobProof, aliceProof));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(
            rows, 0, address(implementation), "", deadline, _pack(aliceProof, bobProof, aliceProof)
        );
        assertEq(
            factory.createAndMigrateWithSig(
                rows, 0, address(implementation), "", deadline, _pack(aliceProof, bobProof)
            ),
            account
        );
        _assertSigners(Core(account), rows);
    }

    function test_claimInstallationRequiresClaimForEachRow() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory rows = _rows(bob);
        address account = factory.getAddress(rows, 0);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = initialImplementation.migrationHash(account, address(implementation), "", deadline);
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);

        vm.expectRevert(LeanAccountBase.InvalidData.selector);
        factory.createAndMigrateWithClaim(rows, 0, address(implementation), "", deadline, new bytes[](1));
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, keccak256(abi.encode(bob))));
        factory.createAndMigrateWithClaim(rows, 0, address(implementation), "", deadline, new bytes[](2));
        assertEq(account.code.length, 0);
        _proveEcdsa(bobKey, digest, digest);
        assertEq(
            factory.createAndMigrateWithClaim(rows, 0, address(implementation), "", deadline, new bytes[](2)), account
        );
        _assertSigners(Core(account), rows);
    }

    function test_validateUserOpPaysNonzeroPrefund() public {
        Core.Signer[] memory rows = new Core.Signer[](1);
        rows[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccountWith4337 account = _create(rows);
        bytes32 digest = keccak256("prefund");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _by(ecdsaVerifier, _ecdsa(aliceKey, digest));
        uint256 missing = 1234567;
        uint256 entryBalance = address(entryPoint).balance;
        uint256 accountBalance = address(account).balance;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, digest, missing), 0);
        assertEq(address(entryPoint).balance, entryBalance + missing);
        assertEq(address(account).balance, accountBalance - missing);
    }
}
