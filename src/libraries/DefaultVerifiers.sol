// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IAuthenticator internal constant ECDSA = IAuthenticator(0xe54503d0e325b048C566aCb98b44E2Eb9f6967AB);
    IAuthenticator internal constant LEAN_SPHINCS = IAuthenticator(0x70Ecbf7265b32fA68a220A89E612abe8Ddd4dD3e);
    address internal constant LEAN_SPHINCS_EVM = 0x7d958f195d9198f6C7baEd30e4b440Afa33aC80e;
    IAuthenticator internal constant ALL_OF = IAuthenticator(0xEF8D37F49840A8c23dB0Cb16B54e23e64F8B388e);

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional wallet-side profiles. The factory has no dependency on any verifier.
    ///      The hybrid profile is one signer: the ECDSA key and the leanSPHINCS key together, under AllOf.
    function hybridSigners(address owner, bytes18 seed, bytes18 root)
        internal
        view
        returns (Core.Signer[] memory list)
    {
        checkAllOf();
        list = new Core.Signer[](1);
        list[0] = _checked(ALL_OF, keccak256(hybridMembers(owner, seed, root)));
    }

    /// @dev The members of the hybrid signer, which its signatures and its Frames checks carry.
    function hybridMembers(address owner, bytes18 seed, bytes18 root) internal view returns (bytes memory) {
        checkEcdsa();
        Core.Signer memory ecdsa = _checked(ECDSA, bytes32(uint256(uint160(owner))));
        Core.Signer memory leanSphincs = _leanSphincs(seed, root);
        return abi.encodePacked(ecdsa.authenticator, ecdsa.id, leanSphincs.authenticator, leanSphincs.id);
    }

    function leanSphincsSigners(bytes18 seed, bytes18 root) internal view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _leanSphincs(seed, root);
    }

    /// @dev A zero root is not a public key: it is an argument left unset.
    function _leanSphincs(bytes18 seed, bytes18 root) private view returns (Core.Signer memory) {
        checkLeanSphincs();
        return _checked(LEAN_SPHINCS, root == 0 ? bytes32(0) : keccak256(abi.encodePacked(seed, root)));
    }

    function _checked(IAuthenticator verifier, bytes32 id) private pure returns (Core.Signer memory) {
        require(id != 0, Core.InvalidKey(address(verifier), id));
        return Core.Signer(id, 0, address(verifier));
    }

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
        checkAllOf();
    }

    function checkAllOf() internal view {
        _check(address(ALL_OF), 0xc27ab89e605ab0b13eedc780f5f6b607b1f5e7de807fff9f5898b4f10f3816e2);
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0xa66ac4fe43fa0f5beae886087dfcfad0b9d1d50a92eb345ef88055f3d8a3c952);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0x610360e4392722bb77d9a8f78c23f4d2de20de4c76d2208554d99a40c75882bc);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
