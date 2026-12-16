// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IAuthenticator internal constant ECDSA = IAuthenticator(0xCF749998F23C183CB4718cA715aF6639a9Bb9B40);
    IAuthenticator internal constant LEAN_SPHINCS = IAuthenticator(0xE50039Cc8b9e6fe6D48F6e053DB6517e03a6717c);
    address internal constant LEAN_SPHINCS_EVM = 0x385d97C2528f33Dd0b069Ef7b48201AcF932EFf5;
    IAuthenticator internal constant ALL_OF = IAuthenticator(0xa4f9b2c0a39dC719814dE64a9389fd90eAe96F4e);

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
        _check(address(ALL_OF), 0x635f019b0c6c02f2856d33ce70dbaf9c5a2bcb3dd3421a407b35b37f5a39df5d);
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0xaf7c20a18eac345b2a77ffa44d973f99c7f78a035682e6ae1c9a7fa22205d185);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0xe08991ef559a30aaad63cf5ac000169789f8489782f01821c6216d411b9a7aa4);
        _check(LEAN_SPHINCS_EVM, 0x28f81569257ca8e2e8f37bf63a4c6e4e92aa00bacdadf6b932650fdc2c8e5125);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
