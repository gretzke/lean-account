// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";

contract ReviewClaims is IAuthenticator, IFrameVerifier {
    address private immutable verifier;
    bytes private key;
    bool private immutable useData;

    constructor(address verifier_, bytes memory key_, bool useData_) {
        verifier = verifier_;
        key = key_;
        useData = useData_;
    }

    function authenticate(bytes32, bytes calldata) external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function frameClaims(bytes calldata, bytes calldata data) external view returns (Claim[] memory claims) {
        claims = new Claim[](1);
        if (useData) claims[0] = Claim(verifier, data);
        else claims[0] = Claim(verifier, key);
    }
}

contract ReviewRegressionsTest is FrameSetup {
    function _rows() private view returns (Core.Signer[] memory rows) {
        rows = new Core.Signer[](1);
        rows[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function test_activationRejectsDirectReplacement() public {
        Core.Signer[] memory initial = _rows();
        uint256 nonce = 7;
        address sender = factory.deploy(keccak256(abi.encode(initial, nonce)));
        LeanAccount account = LeanAccount(payable(sender));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, nonce, 0, "");
        Core.Signer[] memory next = _rows();
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        assertTrue(_senderFrame(address(keystore), 0, abi.encodeCall(keystore.setSigners, (next))));
        assertEq(account.updateNonce(), 0);
        digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert();
        account.verifyInitialFrame(initial, nonce, 0, "");
        vm.expectRevert();
        account.initializeProxy(initial, nonce);
    }

    function test_factoryRejectsNonzeroInitialConfig() public {
        Core.Signer[] memory rows = _rows();
        rows[0].config = bytes12(uint96(1));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(rows, 0);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.create(rows, 0);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.createAndMigrateWithSig(rows, 0, address(frameCode), "", block.timestamp, "");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.createAndMigrateWithClaim(rows, 0, address(frameCode), "", block.timestamp, new bytes[](1));
    }

    function test_allOfRejectsRepeatedMemberWithDistinctClaims() public {
        ReviewClaims adapter = new ReviewClaims(address(1), "", true);
        bytes memory member = abi.encodePacked(address(adapter), bytes32(uint256(1)));
        bytes memory members = bytes.concat(member, member);
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encode(uint256(1));
        data[1] = abi.encode(uint256(2));
        assertEq(
            IFrameVerifier(address(allOf))
            .frameClaims(abi.encodePacked(keccak256(members)), abi.encode(members, data))
            .length,
            0
        );
    }

    function test_allOfRejectsMoreThan255Members() public {
        ReviewClaims adapter = new ReviewClaims(address(1), "", true);
        bytes memory members;
        bytes[] memory data = new bytes[](256);
        for (uint256 i; i < data.length; ++i) {
            members = bytes.concat(members, abi.encodePacked(address(adapter), bytes32(i + 1)));
            data[i] = abi.encode(i + 1);
        }
        assertEq(
            IFrameVerifier(address(allOf))
            .frameClaims(abi.encodePacked(keccak256(members)), abi.encode(members, data))
            .length,
            0
        );
    }

    function test_checkSignersRejectsInvalidResolvedClaims() public {
        Core.Signer[] memory rows = _rows();
        ReviewClaims noVerifier = new ReviewClaims(address(0), abi.encode(uint256(1)), false);
        ReviewClaims zeroKey = new ReviewClaims(address(1), new bytes(32), false);
        rows[0] = Core.Signer(bytes32(uint256(1)), 0, address(noVerifier));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        implementation.checkSigners(rows);
        rows[0].authenticator = address(zeroKey);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        implementation.checkSigners(rows);
    }

    function test_requireClaimsRejectsInvalidResolvedClaims() public {
        ReviewClaims adapter = new ReviewClaims(address(0), "", true);
        Core.Signer[] memory rows = new Core.Signer[](1);
        rows[0] = Core.Signer(bytes32(uint256(1)), 0, address(adapter));
        address sender = factory.deploy(keccak256(abi.encode(rows, uint256(0))));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _begin(sender);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        LeanAccount(payable(sender)).verifyInitialFrame(rows, 0, 0, abi.encode(uint256(1)));

        adapter = new ReviewClaims(address(1), "", true);
        rows[0].authenticator = address(adapter);
        sender = factory.deploy(keccak256(abi.encode(rows, uint256(0))));
        _begin(sender);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        LeanAccount(payable(sender)).verifyInitialFrame(rows, 0, 0, new bytes(32));
    }
}
