// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../../src/interfaces/IAuthenticator.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract SizedClaimVerifier is IAuthenticator, IFrameVerifier {
    uint256 private immutable size;

    constructor(uint256 size_) {
        size = size_;
    }

    function authenticate(bytes32, bytes calldata) external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function frameClaims(bytes calldata, bytes calldata data) external view returns (Claim[] memory claims) {
        if (data.length == 0) return claims;
        claims = new Claim[](1);
        claims[0] = Claim(address(0x81a1), new bytes(size));
    }
}

contract ClaimLengthTest is FrameSetup {
    function test_claimKeysOutsideProtocolBoundsAreRejected() public {
        uint256[2] memory sizes = [uint256(31), 65];
        for (uint256 i; i < sizes.length; ++i) {
            SizedClaimVerifier verifier = new SizedClaimVerifier(sizes[i]);
            Core.Signer[] memory rows = new Core.Signer[](1);
            rows[0] = Core.Signer(bytes32(uint256(1)), 0, address(verifier));
            LeanAccountWith4337 account = _createAs(rows, address(frameCode));
            _begin(address(account));
            _verifyReverts(
                address(account),
                APPROVE_EXECUTION_AND_PAYMENT,
                rows[0].id,
                hex"01",
                abi.encodeWithSelector(Core.InvalidKey.selector, address(verifier), rows[0].id)
            );
        }
    }
}
