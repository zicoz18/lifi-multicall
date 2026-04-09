// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

/// @title IMulticallFacet
/// @author LI.FI (https://li.fi)
/// @notice Interface for MulticallFacet — use this ABI for off-chain encoding.
interface IMulticallFacet {
    // ─── Events ──────────────────────────────────────────────────────────────
    event MulticallExecuted(address indexed caller, uint256 callCount);
    event AllowlistEnabled(bool enabled);
    event AllowlistUpdated(bytes4 indexed selector, bool allowed);

    // ─── Errors ──────────────────────────────────────────────────────────────
    error MulticallFacet__RecursiveMulticall();
    error MulticallFacet__SelectorNotAllowed(bytes4 selector);
    error MulticallFacet__ValueMismatch(uint256 sumOfValues, uint256 msgValue);
    error MulticallFacet__ArrayLengthMismatch();
    error MulticallFacet__SubcallFailed(uint256 index, bytes returnData);
    error MulticallFacet__OnlyOwner();

    // ─── Core ─────────────────────────────────────────────────────────────────

    /// @notice Batch multiple Diamond calls into a single transaction.
    function multicall(bytes[] calldata data) external returns (bytes[] memory results);

    /// @notice Payable batch — each sub-call receives its explicit ETH allocation.
    function multicallPayable(
        bytes[] calldata data,
        uint256[] calldata values
    ) external payable returns (bytes[] memory results);

    // ─── Admin ────────────────────────────────────────────────────────────────

    function setAllowlistEnabled(bool enabled) external;
    function setAllowedSelector(bytes4 selector, bool allowed) external;
    function setAllowedSelectors(bytes4[] calldata selectors, bool[] calldata allowed) external;

    // ─── Views ────────────────────────────────────────────────────────────────

    function isInMulticall() external view returns (bool);
    function isSelectorAllowed(bytes4 selector) external view returns (bool);
    function allowlistEnabled() external view returns (bool);
}
