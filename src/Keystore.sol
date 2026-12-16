// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystore} from "./interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";

/// @notice The keys of every account, in one contract. An account is the caller of setSigners, and nobody
///         else can write its list. The Keystore checks no signature and calls no other contract.
contract Keystore is IKeystore {
    struct State {
        uint128 count;
        uint128 updateNonce;
    }

    /// @dev The account is the last key of both mappings, so every slot is `keccak256(account || x) + n`.
    ///      ERC-7562 associates such a slot with the account and lets the account's validation use it.
    mapping(address account => State) private _state;
    mapping(uint256 index => mapping(address account => Core.Signer)) private _signer;

    function signers(address account) external view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](_state[account].count);
        for (uint256 i; i < list.length; ++i) {
            list[i] = _signer[i][account];
        }
    }

    function updateNonce(address account) external view returns (uint256) {
        return _state[account].updateNonce;
    }

    function setSigners(Core.Signer[] calldata list) external {
        require(list.length != 0, Core.NoSigners());
        State storage state = _state[msg.sender];
        uint256 count = state.count;
        if (count != 0) ++state.updateNonce;
        for (uint256 i; i < count; ++i) {
            Core.Signer storage old = _signer[i][msg.sender];
            emit SignerRemoved(msg.sender, old.id, old.authenticator, old.config);
            if (i >= list.length) delete _signer[i][msg.sender];
        }
        for (uint256 i; i < list.length; ++i) {
            _signer[i][msg.sender] = list[i];
            emit SignerAdded(msg.sender, list[i].id, list[i].authenticator, list[i].config);
        }
        // forge-lint: disable-next-line(unsafe-typecast): a list of that length does not fit in a transaction
        state.count = uint128(list.length);
    }

    function increaseUpdateNonce() external returns (uint256) {
        return ++_state[msg.sender].updateNonce;
    }
}
