// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";

library SignerValidation {
    /// @dev The id of the key that signed `hash`, as `authenticator` answers it. Zero when it answers zero,
    ///      when it reverts and when its answer is not one word.
    function authenticate(address authenticator, bytes32 hash, bytes calldata data) internal view returns (bytes32) {
        return _ask(authenticator, abi.encodeCall(IAuthenticator.authenticate, (hash, data)));
    }

    function validate(IPortableAccountCore.Signer[] memory list, bytes calldata signatures, bytes32 hash)
        internal
        view
        returns (uint256)
    {
        if (list.length == 0) return 1;
        bool valid = true;
        uint256 offset;
        for (uint256 i; i < list.length; ++i) {
            if (signatures.length < offset + 2) return 1;
            uint256 end = offset + 2 + uint16(bytes2(signatures[offset:offset + 2]));
            if (signatures.length < end) return 1;
            bytes calldata proof = signatures[offset + 2:end];
            if (proof.length < 20) {
                valid = false;
            } else if (
                address(bytes20(proof[:20])) != list[i].authenticator || !verifyCalldata(list[i], hash, proof[20:])
            ) {
                valid = false;
            }
            offset = end;
        }
        return valid && offset == signatures.length ? 0 : 1;
    }

    /// @dev Whether `signer` signed `hash`: its authenticator answers `proof` with the signer's id.
    function verify(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes memory proof)
        internal
        view
        returns (bool)
    {
        return _is(signer, _ask(signer.authenticator, abi.encodeCall(IAuthenticator.authenticate, (hash, proof))));
    }

    /// @dev The same for a proof in calldata, which goes to the authenticator without a copy in between.
    function verifyCalldata(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes calldata proof)
        internal
        view
        returns (bool)
    {
        return _is(signer, _ask(signer.authenticator, abi.encodeCall(IAuthenticator.authenticate, (hash, proof))));
    }

    /// @dev A signer with a `config` this code does not define never signs.
    function _is(IPortableAccountCore.Signer memory signer, bytes32 id) private pure returns (bool) {
        return id != 0 && id == signer.id && signer.config == 0;
    }

    /// @dev Accept only one ABI-encoded word. A revert or malformed response is no key.
    function _ask(address authenticator, bytes memory input) private view returns (bytes32 id) {
        (bool ok, bytes memory result) = authenticator.staticcall(input);
        if (ok && result.length == 32) id = bytes32(result);
    }
}
