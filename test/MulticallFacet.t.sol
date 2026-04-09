// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

import {Test} from "forge-std/Test.sol";
import {MulticallFacet} from "../../src/MulticallFacet.sol";
import {IMulticallFacet} from "../../src/IMulticallFacet.sol";
import {LibDiamond} from "../../src/Libraries/LibDiamond.sol";

// ─── Minimal stubs ────────────────────────────────────────────────────────────

/// @dev A minimal Diamond stub that routes any call to MulticallFacet via
///      delegatecall, simulating the real Diamond fallback.
contract MockDiamond {
    MulticallFacet public immutable facet;

    constructor() {
        facet = new MulticallFacet();
    }

    fallback() external payable {
        address f = address(facet);
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), f, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 {
                revert(0, returndatasize())
            }
            default {
                return(0, returndatasize())
            }
        }
    }

    receive() external payable {}
}

/// @dev A simple target facet we add sub-calls to.
contract CounterFacet {
    // Uses Diamond storage slot — no conflict risk.
    bytes32 private constant SLOT = keccak256("test.counter.storage");

    struct CounterStorage {
        uint256 value;
    }

    function _s() private pure returns (CounterStorage storage s) {
        bytes32 slot = SLOT;
        assembly {
            s.slot := slot
        }
    }

    function increment() external returns (uint256) {
        return ++_s().value;
    }

    function getCount() external view returns (uint256) {
        return _s().value;
    }

    function revertAlways() external pure {
        revert("CounterFacet: always reverts");
    }
}

// ─── Test suite ───────────────────────────────────────────────────────────────

contract MulticallFacetTest is Test {
    MockDiamond diamond;
    IMulticallFacet multicall;
    CounterFacet counter;
    address owner = address(0xBEEF);

    function setUp() public {
        // Deploy and wire up
        vm.prank(owner);
        diamond = new MockDiamond();
        multicall = IMulticallFacet(address(diamond));
        counter = new CounterFacet();
    }

    // ─── multicall: basic ────────────────────────────────────────────────────

    function test_multicall_executesMultipleCalls() public {
        bytes[] memory data = new bytes[](3);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);
        data[1] = abi.encodeWithSelector(CounterFacet.increment.selector);
        data[2] = abi.encodeWithSelector(CounterFacet.increment.selector);

        bytes[] memory results = multicall.multicall(data);
        assertEq(results.length, 3);

        // Each sub-call returns the new counter value: 1, 2, 3
        assertEq(abi.decode(results[0], (uint256)), 1);
        assertEq(abi.decode(results[1], (uint256)), 2);
        assertEq(abi.decode(results[2], (uint256)), 3);
    }

    function test_multicall_revertsIfAnySubcallFails() public {
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);
        data[1] = abi.encodeWithSelector(CounterFacet.revertAlways.selector);

        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__SubcallFailed.selector,
                uint256(1),
                abi.encodeWithSignature(
                    "Error(string)",
                    "CounterFacet: always reverts"
                )
            )
        );
        multicall.multicall(data);
    }

    function test_multicall_emitsEvent() public {
        bytes[] memory data = new bytes[](1);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);

        vm.expectEmit(true, false, false, true);
        emit IMulticallFacet.MulticallExecuted(address(this), 1);
        multicall.multicall(data);
    }

    // ─── multicall: recursive call protection ───────────────────────────────

    function test_multicall_blocksRecursiveCall() public {
        // Encode a multicall inside a multicall — should revert.
        bytes[] memory inner = new bytes[](1);
        inner[0] = abi.encodeWithSelector(CounterFacet.increment.selector);

        bytes[] memory outer = new bytes[](1);
        outer[0] = abi.encodeWithSelector(
            IMulticallFacet.multicall.selector,
            inner
        );

        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__SubcallFailed.selector,
                uint256(0),
                abi.encodeWithSelector(
                    IMulticallFacet.MulticallFacet__RecursiveMulticall.selector
                )
            )
        );
        multicall.multicall(outer);
    }

    // ─── multicallPayable: value accounting ─────────────────────────────────

    function test_multicallPayable_revertsOnValueMismatch() public {
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);
        data[1] = abi.encodeWithSelector(CounterFacet.increment.selector);

        uint256[] memory values = new uint256[](2);
        values[0] = 0.5 ether;
        values[1] = 0.5 ether;

        // Send only 0.9 ether but values sum to 1 ether — should revert.
        vm.deal(address(this), 1 ether);
        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__ValueMismatch.selector,
                1 ether,
                0.9 ether
            )
        );
        multicall.multicallPayable{value: 0.9 ether}(data, values);
    }

    function test_multicallPayable_revertsOnArrayLengthMismatch() public {
        bytes[] memory data = new bytes[](2);
        uint256[] memory values = new uint256[](1); // wrong length

        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__ArrayLengthMismatch.selector
            )
        );
        multicall.multicallPayable{value: 0}(data, values);
    }

    function test_multicallPayable_zeroValueUsesdelegatecall() public {
        // Zero-value payable sub-calls should still share Diamond storage.
        bytes[] memory data = new bytes[](2);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);
        data[1] = abi.encodeWithSelector(CounterFacet.increment.selector);

        uint256[] memory values = new uint256[](2);
        values[0] = 0;
        values[1] = 0;

        bytes[] memory results = multicall.multicallPayable{value: 0}(
            data,
            values
        );
        assertEq(abi.decode(results[0], (uint256)), 1);
        assertEq(abi.decode(results[1], (uint256)), 2);
    }

    // ─── Allowlist ───────────────────────────────────────────────────────────

    function test_allowlist_blocksDisallowedSelector() public {
        vm.prank(owner);
        multicall.setAllowlistEnabled(true);
        // increment is NOT in the allowlist

        bytes[] memory data = new bytes[](1);
        data[0] = abi.encodeWithSelector(CounterFacet.increment.selector);
        bytes4 sel = CounterFacet.increment.selector;

        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__SelectorNotAllowed.selector,
                sel
            )
        );
        multicall.multicall(data);
    }

    function test_allowlist_permitsAllowedSelector() public {
        bytes4 sel = CounterFacet.increment.selector;

        vm.startPrank(owner);
        multicall.setAllowlistEnabled(true);
        multicall.setAllowedSelector(sel, true);
        vm.stopPrank();

        bytes[] memory data = new bytes[](1);
        data[0] = abi.encodeWithSelector(sel);

        bytes[] memory results = multicall.multicall(data);
        assertEq(abi.decode(results[0], (uint256)), 1);
    }

    function test_allowlist_batchUpdate() public {
        bytes4[] memory sels = new bytes4[](2);
        sels[0] = CounterFacet.increment.selector;
        sels[1] = CounterFacet.getCount.selector;

        bool[] memory flags = new bool[](2);
        flags[0] = true;
        flags[1] = true;

        vm.prank(owner);
        multicall.setAllowedSelectors(sels, flags);

        assertTrue(multicall.isSelectorAllowed(sels[0]));
        assertTrue(multicall.isSelectorAllowed(sels[1]));
    }

    function test_allowlist_onlyOwner() public {
        vm.prank(address(0xDEAD));
        vm.expectRevert(
            abi.encodeWithSelector(
                IMulticallFacet.MulticallFacet__OnlyOwner.selector
            )
        );
        multicall.setAllowlistEnabled(true);
    }

    // ─── View helpers ────────────────────────────────────────────────────────

    function test_isInMulticall_falseOutsideBatch() public view {
        assertFalse(multicall.isInMulticall());
    }
}
