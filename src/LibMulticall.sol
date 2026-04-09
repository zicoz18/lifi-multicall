// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;

/// @title LibMulticall
/// @author LI.FI (https://li.fi)
/// @notice Library for other facets to check whether execution is currently
///         inside a MulticallFacet batch. This lets facets optionally adapt
///         their behaviour (e.g. skip intermediate token-pull steps if the
///         previous sub-call already deposited funds).
///
/// @dev    Reads directly from the same Diamond storage slot used by
///         MulticallFacet. Any facet can import this library and call
///         `LibMulticall.isInMulticall()` without adding a dependency on the
///         full facet contract.
library LibMulticall {
    bytes32 private constant MULTICALL_STORAGE_SLOT =
        keccak256("lifi.facets.multicall.storage.v1");

    struct MulticallStorage {
        uint8 depth;
        bool allowlistEnabled;
        // Note: the mapping is present in the struct for ABI-compatibility but
        // cannot be read from a library without an assembly slot calculation.
        // Access the mapping directly from MulticallFacet if needed.
    }

    function _getStorage()
        internal
        pure
        returns (MulticallStorage storage s)
    {
        bytes32 slot = MULTICALL_STORAGE_SLOT;
        // solhint-disable-next-line no-inline-assembly
        assembly {
            s.slot := slot
        }
    }

    /// @notice Returns true if the calling context is inside a MulticallFacet batch.
    function isInMulticall() internal view returns (bool) {
        return _getStorage().depth > 0;
    }

    /// @notice Returns the current multicall nesting depth.
    ///         0 = top-level call, 1 = inside one multicall batch.
    function multicallDepth() internal view returns (uint8) {
        return _getStorage().depth;
    }
}
