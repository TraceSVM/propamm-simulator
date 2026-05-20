"""Orderbook parser for SolFi V2 baseSpread extraction."""

import struct


def get_base_spread(orderbook_data, use_jupiter=False):
    """Read baseSpread from orderbook account data.

    The orderbook tree has a node_count (u32 at offset 88) followed by
    `21 * node_count` bytes of nodes, then the post-vec region containing
    the baseSpread fields.

    The post-vec region holds two baseSpread copies:
      sub-offset 4303: arb-path spread (used when caller is the arb wrapper)
      sub-offset 4934: jupiter-path spread (used when caller is Jupiter v6)

    The on-chain SolFi V2 program selects which one to read based on the
    caller: production routes via Jupiter (`needs_jupiter_wrapped == true`),
    so `use_jupiter=True` is the production path.

    Returns: int (the baseSpread value)
    """
    node_count = struct.unpack_from("<I", orderbook_data, 88)[0]
    vec_bytes = 21 * node_count
    sub_offset = 4934 if use_jupiter else 4303
    offset = 92 + vec_bytes + sub_offset
    f32_val = struct.unpack_from("<f", orderbook_data, offset)[0]
    return int(f32_val)
