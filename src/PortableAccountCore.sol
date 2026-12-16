// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IKeystore} from "./interfaces/IKeystore.sol";
import {IPortableAccountCore} from "./interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";

/// @notice The account keeps its keys and its update nonce in the Keystore. It holds neither in its own storage.
abstract contract PortableAccountCore is IPortableAccountCore {
    address internal immutable IMPLEMENTATION = address(this);
    IKeystore internal immutable KEYSTORE;

    constructor(IKeystore keystore_) {
        require(address(keystore_).code.length != 0, NoKeystore());
        KEYSTORE = keystore_;
    }

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    /// @inheritdoc IPortableAccountCore
    function keystore() external view returns (address) {
        return address(KEYSTORE);
    }

    /// @inheritdoc IPortableAccountCore
    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    /// @inheritdoc IPortableAccountCore
    function updateNonce() public view returns (uint256) {
        return KEYSTORE.updateNonce(address(this));
    }

    function _signers() internal view returns (Signer[] memory) {
        return KEYSTORE.signers(address(this));
    }

    /// @dev Whether one key of this account signed `hash`. `signature` is authenticator (20 bytes) || data.
    ///      A key with a `config` this code does not define never signs.
    function _signed(bytes32 hash, bytes calldata signature) internal view returns (bool) {
        (bytes32 id, bytes12 config) = KEYSTORE.authenticate(address(this), hash, signature);
        return id != 0 && config == 0;
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && _signers().length == 0, AlreadyInitialized());
    }

    /// @dev The Keystore adds one to the update nonce when it replaces a list, and emits the events.
    function _replaceSigners(Signer[] memory list) internal {
        KEYSTORE.setSigners(list);
    }

    function _authorizeMigration() internal virtual;

    /// @inheritdoc IPortableAccountCore
    function migrate(address target, bytes calldata initData) external {
        _authorizeMigration();
        _migrate(target, initData);
    }

    /// @dev The caller must authorize the entire operation with one signer of the original list.
    ///      An explicit rotation may have already installed a new list for the destination.
    function _migrate(address target, bytes calldata initData) internal virtual {
        require(ERC1967Utils.getImplementation() == IMPLEMENTATION, NotPortableAccount());
        _prepareMigration(target, initData);
        ERC1967Utils.upgradeToAndCall(target, "");
    }

    /// @dev Check and configure the destination while the current implementation is still active.
    function _prepareMigration(address target, bytes calldata initData) internal {
        // Reject delegation designators without loading the entire destination runtime into memory.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(target.code.length != 0 && prefix != 0xef, InvalidImplementation(target));

        Signer[] memory current = _signers();
        require(current.length != 0, NoSigners());
        try IPortableImplementation(target).checkSigners(current) returns (address keystore_) {
            require(keystore_ == address(KEYSTORE), InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }

        // Consume the migration before setup can call out. Reject nested updates even if they restore the list.
        uint256 nonce = KEYSTORE.increaseUpdateNonce();
        if (initData.length != 0) {
            Address.functionDelegateCall(target, initData);
            require(keccak256(abi.encode(current)) == keccak256(abi.encode(_signers())), SignersChanged());
            require(updateNonce() == nonce, UpdateNonceChanged());
        }
        emit Migrated(target);
    }

    receive() external payable virtual {}
}
