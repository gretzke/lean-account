// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {Keystore} from "../src/Keystore.sol";
import {FrameCode} from "../src/libraries/FrameCode.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

abstract contract FrameDeployment is DeterministicDeploy {
    function _deployFrames()
        internal
        returns (address factory, address account, address frameHelper, address keystore)
    {
        vm.startBroadcast();
        frameHelper = _create2(FrameCode.FRAME_HELPER);
        keystore = _create2(type(Keystore).creationCode);
        factory =
            _create2(abi.encodePacked(type(UniversalAccountFactory).creationCode, abi.encode(frameHelper, keystore)));
        vm.stopBroadcast();
        account = address(UniversalAccountFactory(factory).initialImplementation());
        console.log("FrameHelper            ", frameHelper);
        console.log("Keystore               ", keystore);
        console.log("UniversalAccountFactory", factory);
        console.log("LeanAccount            ", account);
    }
}

/// Deploys or reuses the Frame helper, the Keystore and the factory. Its LeanAccount also serves as the EOA
/// delegation target.
contract DeployFrames is FrameDeployment {
    function run() external returns (address account) {
        (, account,,) = _deployFrames();
    }
}
