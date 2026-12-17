// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

contract ERC1271EdgesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 constant VALID = IERC1271.isValidSignature.selector;
    bytes4 constant INVALID = 0xffffffff;
    bytes32 constant HASH = keccak256("application");

    function _single() private view returns (Core.Signer[] memory rows) {
        rows = new Core.Signer[](1);
        rows[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function _claim(bytes32 id, bytes memory data) private pure returns (bytes memory) {
        return abi.encodePacked(address(0), id, data);
    }

    function test_shortSignaturesAndUnknownClaim() public {
        Core.Signer[] memory rows = _single();
        LeanAccountWith4337 account = _create(rows);
        for (uint256 i; i < 20; ++i) {
            bytes memory data = new bytes(i);
            if (i != 0) data[0] = 0x01;
            assertEq(account.isValidSignature(HASH, data), INVALID);
        }
        for (uint256 i = 20; i < 52; ++i) {
            assertEq(account.isValidSignature(HASH, new bytes(i)), INVALID);
        }
        assertEq(account.isValidSignature(HASH, _claim(bytes32(uint256(99)), "")), INVALID);
    }

    function test_nonzeroConfigFailsBothModes() public {
        Core.Signer[] memory rows = _single();
        LeanAccountWith4337 account = _create(rows);
        bytes memory proof = _by(ecdsaVerifier, _ecdsa(aliceKey, account.messageHash(HASH)));
        rows[0].config = bytes12(uint96(1));
        vm.prank(address(account));
        keystore.setSigners(rows);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
        assertEq(account.isValidSignature(HASH, _claim(rows[0].id, "")), INVALID);
    }

    function test_claimAdaptersRevertingMalformedOrEmptyFail() public {
        Core.Signer[] memory rows = _single();
        LeanAccountWith4337 account = _create(rows);
        bytes memory query = abi.encodeCall(IFrameVerifier.frameClaims, (abi.encodePacked(rows[0].id), bytes("")));
        bytes memory claim = _claim(rows[0].id, "");
        vm.mockCallRevert(address(ecdsaVerifier), query, hex"deadbeef");
        assertEq(account.isValidSignature(HASH, claim), INVALID);
        vm.clearMockedCalls();
        vm.mockCall(address(ecdsaVerifier), query, hex"1234");
        assertEq(account.isValidSignature(HASH, claim), INVALID);
        vm.clearMockedCalls();
        vm.mockCall(address(ecdsaVerifier), query, abi.encode(uint256(32), type(uint256).max));
        assertEq(account.isValidSignature(HASH, claim), INVALID);
        vm.clearMockedCalls();
        vm.mockCall(address(ecdsaVerifier), query, abi.encode(new IFrameVerifier.Claim[](0)));
        assertEq(account.isValidSignature(HASH, claim), INVALID);
        vm.clearMockedCalls();
    }

    function test_inlineAuthenticatorRevertingOrMalformedFails() public {
        LeanAccountWith4337 account = _create(_single());
        bytes memory proof = _by(ecdsaVerifier, _ecdsa(aliceKey, account.messageHash(HASH)));
        bytes memory query = abi.encodeWithSelector(IAuthenticator.authenticate.selector);
        vm.mockCallRevert(address(ecdsaVerifier), query, hex"deadbeef");
        assertEq(account.isValidSignature(HASH, proof), INVALID);
        vm.clearMockedCalls();
        vm.mockCall(address(ecdsaVerifier), query, hex"1234");
        assertEq(account.isValidSignature(HASH, proof), INVALID);
        vm.clearMockedCalls();
    }

    function test_allOfClaimsRequireEveryMemberInsideFramesAndFailOutside() public {
        LeanSphincsSigner.Key memory key = _key("message claims");
        Core.Signer[] memory rows = _hybridSigners(alice, key);
        LeanAccountWith4337 account = _create(rows);
        bytes[] memory memberData = new bytes[](2);
        memberData[1] = _publicKey(key);
        bytes memory claim = _claim(rows[0].id, abi.encode(_members(alice, key), memberData));
        uint256 beforeCall = gasleft();
        assertEq(account.isValidSignature{gas: 250_000}(HASH, claim), INVALID);
        assertLt(beforeCall - gasleft(), 150_000);

        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        bytes32 digest = account.messageHash(HASH);
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);
        assertEq(account.isValidSignature(HASH, claim), INVALID);
        _proveLeanSphincs(key, digest, digest);
        assertEq(account.isValidSignature(HASH, claim), VALID);
        _begin(bundler);
        _proveLeanSphincs(key, digest, digest);
        assertEq(account.isValidSignature(HASH, claim), INVALID);
    }

    function test_sphincsClaimUsesFullPublicKey() public {
        LeanSphincsSigner.Key memory key = _key("message pq");
        Core.Signer[] memory rows = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccountWith4337 account = _create(rows);
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        bytes32 digest = account.messageHash(HASH);
        _begin(bundler);
        _proveLeanSphincs(key, digest, digest);
        assertEq(account.isValidSignature(HASH, _claim(rows[0].id, "")), INVALID);
        assertEq(account.isValidSignature(HASH, _claim(rows[0].id, _publicKey(key))), VALID);
    }

    function test_initializationRejectsDifferentDeploymentNonce() public {
        Core.Signer[] memory rows = _single();
        uint256 nonce = 7;
        address sender = factory.deploy(keccak256(abi.encode(rows, nonce)));
        LeanAccount boot = LeanAccount(payable(sender));
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(rows, 0);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.verifyInitialFrame(rows, 0, 0, "");
        boot.initializeProxy(rows, nonce);
        _assertSigners(boot, rows);
    }
}
