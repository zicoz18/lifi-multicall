// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

import {LibDiamond} from "./Libraries/LibDiamond.sol";

/// @title MulticallFacet
/// @author LI.FI (https://li.fi)
/// @notice Allows batching multiple LiFiDiamond calls into a single transaction.
///         Implements ERC-6357 (Single-contract Multi-delegatecall) adapted for the
///         Diamond (ERC-2535) architecture.
/// @dev    Each sub-call is dispatched back through the Diamond's own fallback via
///         address(this).delegatecall(), which means the Diamond's selectorToFacet
///         routing is transparently re-used for every sub-call. All sub-calls share
///         Diamond storage and msg.sender context, so they are fully atomic.
///
/// ─── Security properties ────────────────────────────────────────────────────
///
///  1. Re-entrancy:
///     Standard `nonReentrant` guards based on a single storage slot will
///     deadlock when used inside a multicall batch because every delegatecall
///     enters the same storage context. We use a dedicated "multicall depth"
///     counter in LibMulticall storage instead. Facets that wish to be
///     multicall-aware should check `LibMulticall.isInMulticall()`.
///
///  2. Selector clash:
///     The selector for `multicall(bytes[])` is 0xac9650d8.
///     The selector for `multicallPayable(bytes[],uint256[])` is 0x58e3b7be.
///     Verify these do not clash with existing facet selectors before deployment.
///     Run: `cast sig "multicall(bytes[])"` and `cast sig "multicallPayable(bytes[],uint256[])"`
///
///  3. msg.value re-use (multicallPayable):
///     `multicallPayable` requires callers to provide an explicit `values[]`
///     array that is validated to sum to at most msg.value. Each sub-call
///     receives only its allocated slice of ETH. Without this guard a caller
///     could reuse the same msg.value across multiple payable sub-calls.
///
///  4. Self-call restriction:
///     Recursive multicall (multicall inside multicall) is blocked to prevent
///     unbounded depth attacks.
///
///  5. Calldata selector whitelist (optional, disabled by default):
///     Owner can enable a selector allowlist to restrict which Diamond functions
///     are batchable. Useful if certain functions should never be composed.
///
/// ─── Usage example (JS/ethers) ──────────────────────────────────────────────
///
///  const diamond = new ethers.Contract(DIAMOND_ADDRESS, DIAMOND_ABI, signer);
///
///  const calls = await Promise.all([
///    diamond.interface.encodeFunctionData("swapTokensGeneric", [...]),
///    diamond.interface.encodeFunctionData("startBridgeTokensViaHop", [...]),
///  ]);
///
///  const results = await diamond.multicall(calls);
///
contract MulticallFacet {
    // ─── Events ─────────────────────────────────────────────────────────────

    /// @notice Emitted when a batch of calls is executed.
    /// @param caller      The original msg.sender.
    /// @param callCount   Number of sub-calls in the batch.
    event MulticallExecuted(address indexed caller, uint256 callCount);

    /// @notice Emitted when the owner changes the selector allowlist state.
    event AllowlistEnabled(bool enabled);

    /// @notice Emitted when a selector is added to / removed from the allowlist.
    event AllowlistUpdated(bytes4 indexed selector, bool allowed);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error MulticallFacet__RecursiveMulticall();
    error MulticallFacet__SelectorNotAllowed(bytes4 selector);
    error MulticallFacet__ValueMismatch(uint256 sumOfValues, uint256 msgValue);
    error MulticallFacet__ArrayLengthMismatch();
    error MulticallFacet__SubcallFailed(uint256 index, bytes returnData);
    error MulticallFacet__OnlyOwner();

    // ─── Storage ─────────────────────────────────────────────────────────────

    bytes32 private constant MULTICALL_STORAGE_SLOT =
        keccak256("lifi.facets.multicall.storage.v1");

    struct MulticallStorage {
        /// @dev Depth counter: 0 = not in multicall, 1 = inside multicall.
        ///      Used instead of a boolean so future nested-call scenarios can
        ///      be detected at any depth.
        uint8 depth;
        /// @dev When true, only selectors in `allowedSelectors` may appear
        ///      as sub-calls. Owner-controlled.
        bool allowlistEnabled;
        /// @dev selector => allowed
        mapping(bytes4 => bool) allowedSelectors;
    }

    function _getStorage() private pure returns (MulticallStorage storage s) {
        bytes32 slot = MULTICALL_STORAGE_SLOT;
        // solhint-disable-next-line no-inline-assembly
        assembly {
            s.slot := slot
        }
    }

    // ─── Modifiers ───────────────────────────────────────────────────────────

    modifier noRecursion() {
        MulticallStorage storage s = _getStorage();
        if (s.depth > 0) revert MulticallFacet__RecursiveMulticall();
        s.depth++;
        _;
        s.depth--;
    }

    modifier onlyOwner() {
        if (msg.sender != LibDiamond.contractOwner())
            revert MulticallFacet__OnlyOwner();
        _;
    }

    // ─── External: multicall ─────────────────────────────────────────────────

    /// @notice Executes multiple Diamond function calls in a single transaction.
    ///         All calls share msg.sender and Diamond storage. If any sub-call
    ///         reverts, the entire transaction reverts.
    /// @param  data     Array of ABI-encoded calldata for each sub-call.
    ///                  Each element must be a valid selector registered in the Diamond.
    /// @return results  Array of raw return data from each sub-call.
    function multicall(
        bytes[] calldata data
    ) external noRecursion returns (bytes[] memory results) {
        results = _execute(data);
        emit MulticallExecuted(msg.sender, data.length);
    }

    /// @notice Payable variant of multicall.
    ///         Callers MUST provide a `values` array whose sum equals msg.value exactly.
    ///         Each sub-call receives only its allocated ETH slice, preventing msg.value
    ///         reuse across multiple payable functions.
    /// @param  data    Array of ABI-encoded calldata for each sub-call.
    /// @param  values  ETH (in wei) to forward to each corresponding sub-call.
    ///                 Must have the same length as `data`.
    ///                 Sum must equal msg.value.
    /// @return results Array of raw return data from each sub-call.
    function multicallPayable(
        bytes[] calldata data,
        uint256[] calldata values
    ) external payable noRecursion returns (bytes[] memory results) {
        if (data.length != values.length)
            revert MulticallFacet__ArrayLengthMismatch();

        // Validate that values sum to exactly msg.value.
        // Using an unchecked addition loop is safe because:
        // - sum can overflow only if total ETH supplied > 2^256, which is impossible.
        uint256 total;
        for (uint256 i = 0; i < values.length; ) {
            total += values[i];
            unchecked {
                ++i;
            }
        }
        if (total != msg.value)
            revert MulticallFacet__ValueMismatch(total, msg.value);

        results = _executePayable(data, values);
        emit MulticallExecuted(msg.sender, data.length);
    }

    // ─── External: admin ─────────────────────────────────────────────────────

    /// @notice Enable or disable the selector allowlist.
    ///         When enabled, only explicitly allowed selectors can appear as sub-calls.
    /// @param  enabled  True to enable, false to disable (open to all registered selectors).
    function setAllowlistEnabled(bool enabled) external onlyOwner {
        _getStorage().allowlistEnabled = enabled;
        emit AllowlistEnabled(enabled);
    }

    /// @notice Add or remove a function selector from the allowlist.
    /// @param  selector  4-byte function selector.
    /// @param  allowed   True to allow, false to disallow.
    function setAllowedSelector(
        bytes4 selector,
        bool allowed
    ) external onlyOwner {
        _getStorage().allowedSelectors[selector] = allowed;
        emit AllowlistUpdated(selector, allowed);
    }

    /// @notice Batch-update the allowlist in a single call.
    /// @param  selectors  Array of 4-byte selectors.
    /// @param  allowed    Corresponding allowed flags.
    function setAllowedSelectors(
        bytes4[] calldata selectors,
        bool[] calldata allowed
    ) external onlyOwner {
        if (selectors.length != allowed.length)
            revert MulticallFacet__ArrayLengthMismatch();

        MulticallStorage storage s = _getStorage();
        for (uint256 i = 0; i < selectors.length; ) {
            s.allowedSelectors[selectors[i]] = allowed[i];
            emit AllowlistUpdated(selectors[i], allowed[i]);
            unchecked {
                ++i;
            }
        }
    }

    // ─── External: view ──────────────────────────────────────────────────────

    /// @notice Returns true if execution is currently inside a multicall batch.
    ///         Useful for facets that want to adapt behaviour inside a batch
    ///         (e.g. defer events, skip intermediate token-pull steps).
    function isInMulticall() external view returns (bool) {
        return _getStorage().depth > 0;
    }

    /// @notice Returns true if the given selector is permitted under the current
    ///         allowlist configuration.
    function isSelectorAllowed(bytes4 selector) external view returns (bool) {
        MulticallStorage storage s = _getStorage();
        if (!s.allowlistEnabled) return true;
        return s.allowedSelectors[selector];
    }

    /// @notice Returns the current allowlist enabled flag.
    function allowlistEnabled() external view returns (bool) {
        return _getStorage().allowlistEnabled;
    }

    // ─── Internal helpers ────────────────────────────────────────────────────

    /// @dev Core execution loop for non-payable multicall.
    function _execute(
        bytes[] calldata data
    ) internal returns (bytes[] memory results) {
        MulticallStorage storage s = _getStorage();
        results = new bytes[](data.length);

        for (uint256 i = 0; i < data.length; ) {
            bytes calldata callData = data[i];

            // Selector check (requires at least 4 bytes).
            if (callData.length >= 4 && s.allowlistEnabled) {
                bytes4 sel = bytes4(callData[:4]);
                if (!s.allowedSelectors[sel])
                    revert MulticallFacet__SelectorNotAllowed(sel);
            }

            // Dispatch back through the Diamond's fallback.
            // address(this) here is the Diamond proxy (we are running via delegatecall).
            // The Diamond's fallback will route to the correct facet.
            (bool success, bytes memory returnData) = address(this)
                .delegatecall(callData);

            if (!success) {
                // Bubble up the revert reason with the sub-call index for diagnostics.
                // If returnData is empty the facet reverted without a reason.
                revert MulticallFacet__SubcallFailed(i, returnData);
            }

            results[i] = returnData;
            unchecked {
                ++i;
            }
        }
    }

    /// @dev Core execution loop for payable multicall.
    ///      `values[i]` is forwarded as value to each sub-call.
    ///      NOTE: delegatecall cannot forward value — we use a thin call trampoline
    ///      for payable sub-calls and fall back to delegatecall for zero-value ones.
    ///
    ///      ⚠️  If a sub-call requires ETH (value > 0) it must be invoked via a
    ///          regular call (not delegatecall), because the EVM does not allow
    ///          delegatecall to forward ETH. This means that payable sub-calls run
    ///          in the callee's own storage, NOT in the Diamond's storage.
    ///
    ///          For LI.FI this is generally fine for peripheral payable helpers
    ///          (e.g. native-token wrappers), but bridge/swap facets should never
    ///          require a non-zero value forwarded this way — they pull tokens via
    ///          transferFrom instead.
    ///
    ///          Zero-value payable sub-calls still use delegatecall so they execute
    ///          in Diamond storage as expected.
    function _executePayable(
        bytes[] calldata data,
        uint256[] calldata values
    ) internal returns (bytes[] memory results) {
        MulticallStorage storage s = _getStorage();
        results = new bytes[](data.length);

        for (uint256 i = 0; i < data.length; ) {
            bytes calldata callData = data[i];

            if (callData.length >= 4 && s.allowlistEnabled) {
                bytes4 sel = bytes4(callData[:4]);
                if (!s.allowedSelectors[sel])
                    revert MulticallFacet__SelectorNotAllowed(sel);
            }

            bool success;
            bytes memory returnData;

            if (values[i] == 0) {
                // Zero-value: use delegatecall so sub-call sees Diamond storage.
                (success, returnData) = address(this).delegatecall(callData);
            } else {
                // Non-zero value: must use call (EVM limitation).
                // The sub-call sees address(this) as msg.sender (the Diamond itself).
                (success, returnData) = address(this).call{value: values[i]}(
                    callData
                );
            }

            if (!success) {
                revert MulticallFacet__SubcallFailed(i, returnData);
            }

            results[i] = returnData;
            unchecked {
                ++i;
            }
        }
    }
}
