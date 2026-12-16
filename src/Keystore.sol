// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeystore} from "./interfaces/IKeystore.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// @title Keystore
/// @notice The keys of every account, as rows. A row is
///
///             id (32 bytes) | config (12 bytes) | authenticator (20 bytes)
///
///         The Keystore files a row under the account and the id, so what it stores for a key is one slot
///         with the config and the authenticator. A signature is
///
///             authenticator (20 bytes) || data
///
///         The Keystore asks that authenticator which key signed, and reads the row of that key: one slot.
///         It gives `config` no meaning. The account reads it.
/// @dev    Only the account writes its rows: the caller is the account. The one call to another contract is
///         the STATICCALL to the authenticator, which can change nothing. No owner, no upgrade.
contract Keystore is IKeystore {
    /// @dev One slot: the config in the high 12 bytes, the authenticator in the low 20.
    struct Row {
        address authenticator;
        bytes12 config;
    }

    struct State {
        uint128 count;
        uint128 updateNonce;
    }

    /// @dev The account is the last key of every mapping, so every slot is `keccak256(account || x)`.
    ///      ERC-7562 associates such a slot with the account and lets the account's validation use it.
    mapping(address account => State) private _state;
    /// @dev The ids of the account's rows in the order of its list. Validation does not read them.
    mapping(uint256 index => mapping(address account => bytes32)) private _ids;
    mapping(bytes32 id => mapping(address account => Row)) private _rows;

    /// @inheritdoc IKeystore
    function authenticate(address account, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (signature.length < 20) return (0, 0);
        address authenticator = address(bytes20(signature[:20]));
        id = SignerValidation.authenticate(authenticator, hash, signature[20:]);
        Row storage row = _rows[id][account];
        // The authenticator vouches only for the rows that name it.
        if (id == 0 || row.authenticator != authenticator) return (0, 0);
        config = row.config;
    }

    /// @inheritdoc IKeystore
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    /// @inheritdoc IKeystore
    function signers(address account) external view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](_state[account].count);
        for (uint256 i; i < list.length; ++i) {
            bytes32 id = _ids[i][account];
            Row storage row = _rows[id][account];
            list[i] = Core.Signer(id, row.config, row.authenticator);
        }
    }

    /// @inheritdoc IKeystore
    function updateNonce(address account) external view returns (uint256) {
        return _state[account].updateNonce;
    }

    /// @inheritdoc IKeystore
    function setSigners(Core.Signer[] calldata list) external {
        require(list.length != 0, Core.NoSigners());
        State storage state = _state[msg.sender];
        uint256 count = state.count;
        if (count != 0) ++state.updateNonce;
        for (uint256 i; i < count; ++i) {
            bytes32 id = _ids[i][msg.sender];
            Row storage old = _rows[id][msg.sender];
            emit SignerRemoved(msg.sender, id, old.authenticator, old.config);
            delete _rows[id][msg.sender];
            if (i >= list.length) delete _ids[i][msg.sender];
        }
        for (uint256 i; i < list.length; ++i) {
            Core.Signer calldata next = list[i];
            // An id of zero never signs, and a row without an authenticator reads as no row.
            require(next.id != 0 && next.authenticator != address(0), Core.InvalidKey(next.authenticator, next.id));
            Row storage row = _rows[next.id][msg.sender];
            require(row.authenticator == address(0), Core.DuplicateSigner(next.authenticator, next.id));
            row.authenticator = next.authenticator;
            row.config = next.config;
            _ids[i][msg.sender] = next.id;
            emit SignerAdded(msg.sender, next.id, next.authenticator, next.config);
        }
        // forge-lint: disable-next-line(unsafe-typecast): a list of that length does not fit in a transaction
        state.count = uint128(list.length);
    }

    /// @inheritdoc IKeystore
    function increaseUpdateNonce() external returns (uint256) {
        return ++_state[msg.sender].updateNonce;
    }
}
