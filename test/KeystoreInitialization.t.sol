// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {KeystoreAccount} from "../src/KeystoreAccount.sol";

contract KeystoreInitializationTest is Test {
    function test_delegatedEoaCannotInitialize() public {
        vm.setEvmVersion("prague");
        KeystoreAccount implementation = new KeystoreAccount();
        uint256 key = 0x1234;
        address delegated = vm.addr(key);
        vm.attachDelegation(vm.signDelegation(address(implementation), key));
        vm.prank(address(0xBEEF));
        vm.expectRevert(KeystoreAccount.NotProxy.selector);
        KeystoreAccount(payable(delegated)).initialize(address(0xBEEF));
    }
}
